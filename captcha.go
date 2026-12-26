// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

// The pow solver and the captcha page, embedded.
var (
	//go:embed assets/pow.js
	powScript string
	//go:embed assets/captcha.html
	captchaPage     string
	captchaTemplate = template.Must(template.New("captcha").Parse(captchaPage))
)

// Captcha configures how captcha remediations are served. By default, a
// built-in proof of work challenge is used, which needs no third party.
type Captcha struct {
	// Provider is one of pow (the default), altcha, turnstile, hcaptcha,
	// recaptcha, friendlycaptcha, cap, yandex, prosopo, anubis or custom.
	Provider string `json:"provider,omitempty"`
	// SiteKey and SecretKey are the keys given by the provider.
	SiteKey   string `json:"site_key,omitempty"`
	SecretKey string `json:"secret_key,omitempty"`
	// Endpoint is the URL of the Cap or Anubis instance, or the verification
	// URL of a custom provider.
	Endpoint string `json:"endpoint,omitempty"`
	// ScriptURL replaces the provider's script; a custom provider needs it.
	ScriptURL string `json:"script_url,omitempty"`
	// WidgetClass and ResponseField describe the widget of a custom
	// provider: the class of its element, which also carries the site key in
	// a data-sitekey attribute, and the form field it fills with the token.
	// The token is verified like reCAPTCHA does: by posting the secret,
	// response and remoteip form fields to the endpoint, which answers with
	// a JSON object whose success field is true.
	WidgetClass   string `json:"widget_class,omitempty"`
	ResponseField string `json:"response_field,omitempty"`
	// Difficulty is the work asked by pow and altcha, in bits: solving takes
	// about 2^difficulty hashes. It defaults to 18.
	Difficulty int `json:"difficulty,omitempty"`
	// GracePeriod is how long solving lets an address through. It defaults
	// to an hour.
	GracePeriod caddy.Duration `json:"grace_period,omitempty"`
	// StatusCode is the status of the captcha page, 403 by default.
	StatusCode int `json:"status_code,omitempty"`
	// Template is the path of an html/template file replacing the captcha
	// page. It must render {{.Script}} in the head and {{.Widget}} first in a
	// form with the id "captcha"; the page must also define the solved function,
	// which submits that form.
	Template string `json:"template,omitempty"`
	// SigningKey signs the cookies proving a solved captcha, so that they're
	// valid on every instance sharing it, whatever their API key. It must be
	// 32 bytes long at least. By default, the key derives from the secret
	// key of the provider and the API key.
	SigningKey string `json:"signing_key,omitempty"`
}

// provider describes a captcha service verified like reCAPTCHA: the widget
// fills a form field with a token, which the server sends to the provider.
// In the strings, {site}, {endpoint} and {class} are replaced by the
// escaped configuration values.
type provider struct {
	script string // script tags
	widget string // widget elements
	field  string // form field holding the token
	verify string // verification URL
	json   bool   // whether the verification takes JSON instead of a form
	secret string // field of the secret key, empty to send it as X-API-Key
	token  string // field of the token
	ip     string // field of the client address, empty if not sent
	site   string // field of the site key, empty if not sent
	ok     string // response field that is true, or "ok", on success
}

// solvedButton submits the form, for the widgets that can't do it themselves.
const solvedButton = `<button type="submit">Continue</button>`

// providers are the captcha services, by name.
var providers = map[string]provider{
	"turnstile": {
		script: `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>`,
		widget: `<div class="cf-turnstile" data-sitekey="{site}" data-callback="solved"></div>`,
		field:  "cf-turnstile-response",
		verify: "https://challenges.cloudflare.com/turnstile/v0/siteverify",
		secret: "secret", token: "response", ip: "remoteip", ok: "success",
	},
	"hcaptcha": {
		script: `<script src="https://js.hcaptcha.com/1/api.js" async defer></script>`,
		widget: `<div class="h-captcha" data-sitekey="{site}" data-callback="solved"></div>`,
		field:  "h-captcha-response",
		verify: "https://api.hcaptcha.com/siteverify",
		secret: "secret", token: "response", ip: "remoteip", site: "sitekey", ok: "success",
	},
	"recaptcha": {
		script: `<script src="https://www.google.com/recaptcha/api.js" async defer></script>`,
		widget: `<div class="g-recaptcha" data-sitekey="{site}" data-callback="solved"></div>`,
		field:  "g-recaptcha-response",
		verify: "https://www.google.com/recaptcha/api/siteverify",
		secret: "secret", token: "response", ip: "remoteip", ok: "success",
	},
	"friendlycaptcha": {
		script: `<script type="module" src="https://cdn.jsdelivr.net/npm/@friendlycaptcha/sdk@1.1.5/site.min.js" integrity="sha384-IjnkVA1tUgynJOJBJQu1X2RV8yNA63EfkLBhBVPo6wwESzkb/zGH1dX2r3wxjgNg" crossorigin="anonymous" async defer></script>` +
			`<script nomodule src="https://cdn.jsdelivr.net/npm/@friendlycaptcha/sdk@1.1.5/site.compat.min.js" integrity="sha384-qLx6bp+i1AL11vTZQPURIwNd01JOJn/EVk85XIMxJSV/GtOVQ0EgFAO89N553SMu" crossorigin="anonymous" async defer></script>`,
		widget: `<div class="frc-captcha" data-sitekey="{site}"></div>` + solvedButton,
		field:  "frc-captcha-response",
		verify: "https://global.frcapi.com/api/v2/captcha/siteverify",
		json:   true, token: "response", site: "sitekey", ok: "success",
	},
	"cap": {
		script: `<script src="https://cdn.jsdelivr.net/npm/@cap.js/widget@0.1.69/cap.min.js" integrity="sha384-rUhgADsCWGL/OZbESx5emY1HFSQQ0XjeitUhXJi7xgRGT5u0tKKQ3jaxc3Lnfwq8" crossorigin="anonymous" async defer></script>`,
		widget: `<cap-widget data-cap-api-endpoint="{endpoint}/{site}/"></cap-widget>` + solvedButton,
		field:  "cap-token",
		verify: "{endpoint}/{site}/siteverify",
		json:   true, secret: "secret", token: "response", ok: "success",
	},
	"yandex": {
		script: `<script src="https://smartcaptcha.cloud.yandex.ru/captcha.js" defer></script>`,
		widget: `<div class="smart-captcha" data-sitekey="{site}"></div>` + solvedButton,
		field:  "smart-token",
		verify: "https://smartcaptcha.cloud.yandex.ru/validate",
		secret: "secret", token: "token", ip: "ip", ok: "status",
	},
	"prosopo": {
		script: `<script type="module" src="https://js.prosopo.io/js/procaptcha.bundle.js" async defer></script>`,
		widget: `<div class="procaptcha" data-sitekey="{site}"></div>` + solvedButton,
		field:  "procaptcha-response",
		verify: "https://api.prosopo.io/siteverify",
		json:   true, secret: "secret", token: "token", ok: "verified",
	},
	"custom": {
		widget: `<div class="{class}" data-sitekey="{site}"></div>` + solvedButton,
		verify: "{endpoint}",
		secret: "secret", token: "response", ip: "remoteip", ok: "success",
	},
	// the providers below are handled apart
	"pow": {
		widget: `<p>Checking your browser…</p><input type="hidden" name="challenge" value="{challenge}" data-bits="{bits}"><input type="hidden" name="nonce"><script>{pow}</script>`,
	},
	"altcha": {
		script: `<script type="module" src="https://cdn.jsdelivr.net/npm/altcha@3.9.2/dist/main/altcha.min.js" integrity="sha384-ibuhil/jXPTy7uEgKfNq/V7oFGC2wxxWjqRUzB16tgE5iPVEpJxaAy8GRqsufYKz" crossorigin="anonymous" async defer></script>`,
		widget: `<altcha-widget challenge="{challenge}" auto="onload" configuration='{"hideFooter":true,"minDuration":0}'></altcha-widget><script>document.querySelector("altcha-widget").addEventListener("verified", solved)</script>`,
	},
	"anubis": {},
}

// Where the values of a request go in a page.
const (
	proofMarker     = "{proof}"
	challengeMarker = "{challenge}"
)

// cookieName starts the name of the cookie proving a solved captcha, named
// after this module so as not to collide with the cookies of CrowdSec
// components.
const cookieName = "__ccb_captcha"

// anubisPrefix is the path prefix of the Anubis pages, routed to Anubis.
const anubisPrefix = "/.within.website/"

// Content types of the pages served.
const (
	htmlType = "text/html; charset=utf-8"
	textType = "text/plain; charset=utf-8"
)

// captchaRequired answers the clients which can't render the captcha page.
var captchaRequired = []byte("Captcha required\n")

// captchaClient verifies tokens with the providers, and asks Anubis about
// each request: its transport keeps the connections of concurrent ones.
var captchaClient = &http.Client{
	Transport: func() http.RoundTripper {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.MaxIdleConnsPerHost = verifySlots
		return t
	}(),
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// verifySlots bounds the verifications in flight of a captcha, which a flood
// of forged tokens would otherwise multiply, using up the provider's quota;
// answers taking a fraction of a second, they let hundreds of captchas a
// second through.
const verifySlots = 32

// tokenLife is how long an accepted token is remembered: the providers accept
// it once, but may do so again until its redemption has propagated.
const tokenLife = 5 * time.Minute

// captcha serves captcha remediations.
type captcha struct {
	cfg    Captcha
	p      provider
	verify string
	// exemptPath is the path prefix of the provider's pages served by the
	// protected site, which the captcha lets through, on the exemptHost
	// host if set.
	exemptHost, exemptPath string
	// cookie is the name of the cookie, and of the first field of the captcha
	// form, which holds a proof, solution being how its body starts.
	cookie   string
	solution []byte
	// page is the captcha page, cut where the proof goes, then the challenge
	// for pow and altcha.
	page  [3][]byte
	hmacs sync.Pool
	slots chan struct{}
	// busy holds the addresses with a verification in flight, each with a
	// channel closed at its end, and the hashes of the tokens in flight or
	// accepted lately.
	busy sync.Map
}

// newCaptcha prepares a captcha. Cookies are signed with a key derived from
// a secret, so that they survive reloads and work across instances sharing
// it and the same settings: the signing key, or else the secret key of the
// provider and the API key, or a random one without any.
func newCaptcha(cfg Captcha, apiKey string) (*captcha, error) {
	if cfg.Provider == "" {
		cfg.Provider = "pow"
	}
	p, ok := providers[cfg.Provider]
	if !ok {
		return nil, fmt.Errorf("unknown captcha provider %q", cfg.Provider)
	}
	if cfg.Difficulty == 0 {
		cfg.Difficulty = 18
	}
	if cfg.StatusCode == 0 {
		cfg.StatusCode = http.StatusForbidden
	}
	if cfg.GracePeriod == 0 {
		cfg.GracePeriod = caddy.Duration(time.Hour)
	}
	cfg.Endpoint = strings.TrimSuffix(cfg.Endpoint, "/")
	if cfg.Provider == "custom" {
		p.field = cfg.ResponseField
		if cfg.ScriptURL == "" || cfg.WidgetClass == "" || p.field == "" {
			return nil, errors.New("custom captcha provider needs script_url, widget_class and response_field")
		}
	}
	switch {
	case cfg.Difficulty < 1 || cfg.Difficulty > 32:
		return nil, errors.New("captcha difficulty must be between 1 and 32")
	case cfg.GracePeriod < 0 || time.Duration(cfg.GracePeriod) > 400*24*time.Hour:
		// 400 days, the most browsers keep a cookie
		return nil, errors.New("captcha grace period must be positive, 400 days at most")
	case cfg.StatusCode < 200 || cfg.StatusCode > 599:
		return nil, errors.New("invalid captcha status code")
	case p.verify != "" && (cfg.SiteKey == "" || cfg.SecretKey == ""):
		return nil, fmt.Errorf("captcha provider %s needs a site key and a secret key", cfg.Provider)
	case cfg.Endpoint == "" && (cfg.Provider == "anubis" || strings.Contains(p.verify+p.widget, "{endpoint}")):
		return nil, fmt.Errorf("captcha provider %s needs an endpoint", cfg.Provider)
	case cfg.SigningKey != "" && len(cfg.SigningKey) < 32:
		return nil, errors.New("captcha signing key must be 32 bytes long at least")
	}
	c := &captcha{cfg: cfg, p: p, slots: make(chan struct{}, verifySlots)}
	// the Anubis pages, or the endpoint the widget calls, unless at the root
	// of its host, which would exempt the whole site
	switch {
	case cfg.Provider == "anubis":
		c.exemptPath = anubisPrefix
	case strings.Contains(p.widget, "{endpoint}"):
		u, err := url.Parse(cfg.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("invalid captcha endpoint: %w", err)
		}
		if prefix := strings.TrimSuffix(u.Path, "/"); prefix != "" {
			c.exemptHost, c.exemptPath = u.Hostname(), prefix+"/"
		}
	}

	secret := cfg.SigningKey
	if secret == "" {
		secret = cfg.SecretKey + "\x00" + apiKey
	}
	if secret == "\x00" {
		var b [32]byte
		_, _ = rand.Read(b[:])
		secret = string(b[:])
	}
	// the key also covers the settings deciding what a cookie proves, so that
	// one obtained under easier settings isn't accepted under others
	key := sha256.Sum256([]byte("caddy-crowdsec captcha\x00" + secret + "\x00" + cfg.Provider + "\x00" + cfg.SiteKey +
		"\x00" + cfg.Endpoint + "\x00" + strconv.Itoa(cfg.Difficulty) + "\x00" + strconv.FormatInt(int64(cfg.GracePeriod), 10)))
	c.hmacs.New = func() any { return hmac.New(sha256.New, key[:]) }
	// a name per key: the cookies of two captchas on a host don't replace each
	// other, and each only takes its solutions
	c.cookie = cookieName + "_" + hex.EncodeToString(c.sign('n', nil, netip.Addr{})[:4])
	c.solution = []byte(c.cookie + "=")

	r := strings.NewReplacer(
		"{site}", html.EscapeString(cfg.SiteKey),
		"{endpoint}", html.EscapeString(cfg.Endpoint),
		"{class}", html.EscapeString(cfg.WidgetClass),
		"{bits}", strconv.Itoa(cfg.Difficulty),
		"{pow}", powScript,
	)
	c.verify = strings.NewReplacer("{site}", url.PathEscape(cfg.SiteKey), "{endpoint}", cfg.Endpoint).Replace(p.verify)
	script := p.script
	if cfg.ScriptURL != "" {
		script = `<script src="` + html.EscapeString(cfg.ScriptURL) + `" async defer></script>`
	}
	if cfg.Provider == "anubis" {
		return c, nil
	}
	tpl := captchaTemplate
	if cfg.Template != "" {
		b, err := os.ReadFile(cfg.Template)
		if err != nil {
			return nil, err
		}
		if tpl, err = template.New("captcha").Parse(string(b)); err != nil {
			return nil, err
		}
	}
	var buf bytes.Buffer
	err := tpl.Execute(&buf, struct{ Script, Widget template.HTML }{
		template.HTML(script), template.HTML(`<input type="hidden" name="` + c.cookie + `" value="` + proofMarker + `">` + r.Replace(p.widget)),
	})
	if err != nil {
		return nil, err
	}
	start, rest, ok := bytes.Cut(buf.Bytes(), []byte(proofMarker))
	if !ok {
		return nil, errors.New("captcha template doesn't render {{.Widget}}")
	}
	middle, end, _ := bytes.Cut(rest, []byte(challengeMarker))
	c.page = [3][]byte{start, middle, end}
	return c, nil
}

// sign returns the HMAC of a domain byte, data and ip.
func (c *captcha) sign(domain byte, data []byte, ip netip.Addr) []byte {
	a := ip.As16()
	m := c.hmacs.Get().(hash.Hash)
	m.Write([]byte{domain})
	m.Write(data)
	m.Write(a[:])
	sum := m.Sum(nil)
	m.Reset()
	c.hmacs.Put(m)
	return sum
}

// passed reports whether the request carries a valid cookie for ip: its
// expiry and the truncated HMAC of the expiry and the address, in base64.
func (c *captcha) passed(r *http.Request, ip netip.Addr) bool {
	// a sibling domain may have set another cookie of that name, sent first
	for _, ck := range r.CookiesNamed(c.cookie) {
		var b [20]byte
		if len(ck.Value) != base64.RawURLEncoding.EncodedLen(len(b)) {
			continue
		}
		if _, err := base64.RawURLEncoding.Decode(b[:], []byte(ck.Value)); err != nil {
			continue
		}
		if binary.BigEndian.Uint32(b[:4]) > uint32(time.Now().Unix()) && hmac.Equal(b[4:], c.sign('c', b[:4], ip)[:16]) {
			return true
		}
	}
	return false
}

// grant sets the cookie letting ip through for the grace period.
func (c *captcha) grant(w http.ResponseWriter, r *http.Request, ip netip.Addr) {
	grace := time.Duration(c.cfg.GracePeriod)
	var b [20]byte
	binary.BigEndian.PutUint32(b[:4], uint32(time.Now().Add(grace).Unix()))
	copy(b[4:], c.sign('c', b[:4], ip))
	http.SetCookie(w, &http.Cookie{
		Name:     c.cookie,
		Value:    base64.RawURLEncoding.EncodeToString(b[:]),
		Path:     "/",
		MaxAge:   int(grace.Seconds()),
		Secure:   overTLS(r),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// challenge handles a request from an address under a captcha remediation,
// and reports whether it may go on: when it goes to the provider's pages, or
// when the captcha was solved. Clients which can't render the captcha page,
// such as scripts fetching data, get a short text instead.
func (c *captcha) challenge(w http.ResponseWriter, r *http.Request, ip netip.Addr) (bool, error) {
	if c.exempt(r) {
		return true, nil
	}
	passed := c.passed(r, ip)
	if passed && !c.posted(r, ip) {
		return true, nil
	}
	if c.cfg.Provider == "anubis" {
		return c.anubis(w, r, ip)
	}
	if r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		// the form has a few fields; parsing thousands takes milliseconds
		if err == nil && bytes.Count(body, []byte{'&'}) < 16 {
			r.PostForm, _ = url.ParseQuery(string(body))
		}
		// passed if solved in another tab too: this solution isn't for the site
		if passed || c.solved(r, ip) {
			if !passed {
				c.grant(w, r, ip)
			}
			w.Header().Set("Location", sameURL(r))
			w.WriteHeader(http.StatusSeeOther)
			return false, nil
		}
	}
	if !acceptsHTML(r) {
		writePage(w, c.cfg.StatusCode, textType, captchaRequired)
		return false, nil
	}
	var ch string
	switch c.cfg.Provider {
	case "pow":
		ch = c.powChallenge(ip)
	case "altcha":
		ch = html.EscapeString(c.altchaChallenge(ip))
	}
	// set by a header directive for the site, before appsec, it would block the
	// scripts of the page
	w.Header().Del("Content-Security-Policy")
	writePage(w, c.cfg.StatusCode, htmlType, slices.Concat(c.page[0], c.proof(ip), c.page[1], []byte(ch), c.page[2]))
	return false, nil
}

// proof returns the first value of the captcha form served to ip, in hex.
func (c *captcha) proof(ip netip.Addr) []byte {
	return hex.AppendEncode(nil, c.sign('f', nil, ip)[:16])
}

// isSolution reports whether body is the captcha form served to ip. Without
// the proof, clients never asked for a captcha could post one, and have the
// provider verify their tokens.
func (c *captcha) isSolution(body []byte, ip netip.Addr) bool {
	v, ok := bytes.CutPrefix(body, c.solution)
	return ok && len(v) > 32 && v[32] == '&' && hmac.Equal(v[:32], c.proof(ip))
}

// posted reports whether r posts the captcha form, leaving its body to read.
func (c *captcha) posted(r *http.Request, ip netip.Addr) bool {
	if r.Method != http.MethodPost || r.Body == nil {
		return false
	}
	b := make([]byte, len(c.solution)+33)
	n, _ := io.ReadFull(r.Body, b)
	r.Body = &replay{r.Body, b[:n]}
	return c.isSolution(b[:n], ip)
}

// exempt reports whether r goes to the provider's pages. The path is cleaned
// as Caddy's path matcher does, so that a path like /.within.website/../x,
// which the routes send to the site, isn't exempt; backslashes, separators
// on Windows, aren't allowed.
func (c *captcha) exempt(r *http.Request) bool {
	p := r.URL.Path
	return c.exemptPath != "" && strings.HasPrefix(p, c.exemptPath) && !strings.Contains(p, `\`) &&
		strings.HasPrefix(caddyhttp.NormalizedPath(p, true), c.exemptPath) &&
		(c.exemptHost == "" || strings.EqualFold((&url.URL{Host: r.Host}).Hostname(), c.exemptHost))
}

// acceptsHTML reports whether the client may render a page: browsers accept
// HTML when navigating, while scripts and API clients usually ask for other
// types.
func acceptsHTML(r *http.Request) bool {
	a := r.Header.Get("Accept")
	return a == "" || strings.Contains(a, "text/html") || strings.Contains(a, "*/*")
}

// writePage writes a page that must not be cached, the remediation changing
// as soon as a decision does. Its write only fails once the client left, which
// Caddy would log as an error for each request of a flood.
func writePage(w http.ResponseWriter, status int, ctype string, page []byte) {
	// values allocated at once, per response: other handlers may edit them
	v := &[3]string{ctype, "no-store", strconv.Itoa(len(page))}
	h := w.Header()
	h["Content-Type"] = v[0:1:1]
	h["Cache-Control"] = v[1:2:2]
	h["Content-Length"] = v[2:3:3]
	w.WriteHeader(status)
	_, _ = w.Write(page)
}

// sameURL returns the path and query of the original request, without a
// leading double slash which would make it a URL to another host.
func sameURL(r *http.Request) string {
	u := r.URL
	if orig, ok := r.Context().Value(caddyhttp.OriginalRequestCtxKey).(http.Request); ok {
		u = orig.URL
	}
	loc := "/" + strings.TrimLeft(u.EscapedPath(), "/\\")
	if u.RawQuery != "" {
		loc += "?" + u.RawQuery
	}
	return loc
}

// solved verifies the solution posted with the captcha form.
func (c *captcha) solved(r *http.Request, ip netip.Addr) bool {
	switch c.cfg.Provider {
	case "pow":
		return c.powSolved(r.PostForm.Get("challenge"), r.PostForm.Get("nonce"), ip)
	case "altcha":
		return c.altchaSolved(r.PostForm.Get("altcha"), ip)
	}
	token := r.PostForm.Get(c.p.field)
	if token == "" {
		return false
	}
	// a token is for a single address, even when several post it at once
	hash := sha256.Sum256([]byte(token))
	if _, used := c.busy.LoadOrStore(hash, nil); used {
		return false
	}
	ok := false
	defer func() {
		if ok {
			time.AfterFunc(tokenLife, func() { c.busy.Delete(hash) })
		} else {
			c.busy.Delete(hash)
		}
	}()
	// one verification at a time per client, a /64 in IPv6, so that none holds
	// the slots of the others; those behind a shared address take turns
	client := ip
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		client = p.Addr()
	}
	// its turn and a slot must both come within 5 seconds: the requests of a
	// single client would otherwise pile up, each holding its form
	wait, stop := context.WithTimeout(r.Context(), 5*time.Second)
	defer stop()
	done := make(chan struct{})
	for {
		other, busy := c.busy.LoadOrStore(client, done)
		if !busy {
			break
		}
		select {
		case <-other.(chan struct{}):
		case <-wait.Done():
			return false
		}
	}
	defer func() {
		c.busy.Delete(client)
		close(done)
	}()
	if !c.acquire(wait) {
		return false
	}
	defer func() { <-c.slots }()
	ctx, cancel := context.WithTimeout(r.Context(), captchaClient.Timeout)
	defer cancel()
	var err error
	if ok, err = c.siteverify(ctx, token, ip); err != nil && r.Context().Err() == nil {
		caddy.Log().Named("crowdsec").Warn("captcha verification failed", zap.String("provider", c.cfg.Provider), zap.Error(err))
	}
	return ok
}

// acquire takes a slot, and reports whether one was free in time. The requests
// queue for 5 seconds at most: refused at once, visitors would never get one
// during a flood of forged tokens from many addresses.
func (c *captcha) acquire(ctx context.Context) bool {
	select {
	case c.slots <- struct{}{}:
		return true
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
	}
	return false
}

// siteverify sends a token to the provider for verification.
func (c *captcha) siteverify(ctx context.Context, token string, ip netip.Addr) (bool, error) {
	p := c.p
	fields := map[string]string{p.token: token}
	if p.secret != "" {
		fields[p.secret] = c.cfg.SecretKey
	}
	if p.ip != "" {
		fields[p.ip] = ip.String()
	}
	if p.site != "" {
		fields[p.site] = c.cfg.SiteKey
	}
	var body []byte
	ctype := "application/json"
	if p.json {
		var err error
		if body, err = json.Marshal(fields); err != nil {
			return false, err
		}
	} else {
		form := url.Values{}
		for k, v := range fields {
			form.Set(k, v)
		}
		body, ctype = []byte(form.Encode()), "application/x-www-form-urlencoded"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.verify, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", ctype)
	if p.secret == "" {
		req.Header.Set("X-Api-Key", c.cfg.SecretKey)
	}
	resp, err := captchaClient.Do(req)
	if err != nil {
		return false, err
	}
	defer drain(resp)
	var res map[string]json.RawMessage
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&res); err != nil {
		return false, fmt.Errorf("status %d: %w", resp.StatusCode, err)
	}
	// answers given without a verdict: Prosopo's to its public test key or past
	// its timeout, and Yandex's without a host, when it fails
	if string(res["testKey"]) == "true" || string(res["timedOut"]) == "true" || string(res["host"]) == `""` {
		return false, errNoVerdict
	}
	v := string(res[p.ok])
	return v == "true" || v == `"ok"`, nil
}

// powChallenge returns a pow challenge for ip: 64 hex characters, a single
// SHA-256 block, encoding its expiry, random bytes and the truncated HMAC of
// both and the address. Being signed, it needs no server state.
func (c *captcha) powChallenge(ip netip.Addr) string {
	var b [32]byte
	binary.BigEndian.PutUint32(b[:4], uint32(time.Now().Add(10*time.Minute).Unix()))
	_, _ = rand.Read(b[4:16])
	copy(b[16:], c.sign('p', b[:16], ip))
	return hex.EncodeToString(b[:])
}

// powSolved checks that the challenge was issued to ip and hasn't expired,
// and that its SHA-256 followed by the nonce, in decimal, starts with
// difficulty zero bits.
func (c *captcha) powSolved(challenge, nonce string, ip netip.Addr) bool {
	var b [32]byte
	if len(challenge) != 64 || len(nonce) == 0 || len(nonce) > 16 || strings.Trim(nonce, "0123456789") != "" {
		return false
	}
	if _, err := hex.Decode(b[:], []byte(challenge)); err != nil {
		return false
	}
	if binary.BigEndian.Uint32(b[:4]) <= uint32(time.Now().Unix()) || !hmac.Equal(b[16:], c.sign('p', b[:16], ip)[:16]) {
		return false
	}
	sum := sha256.Sum256([]byte(challenge + nonce))
	return binary.BigEndian.Uint32(sum[:4])>>(32-c.cfg.Difficulty) == 0
}

// altchaPayload is an ALTCHA solution.
type altchaPayload struct {
	Algorithm string `json:"algorithm"`
	Challenge string `json:"challenge"`
	Salt      string `json:"salt"`
	Signature string `json:"signature"`
	Number    int64  `json:"number"`
}

// altchaChallenge returns an ALTCHA challenge for ip, as JSON: the SHA-256 of
// a salt carrying the expiry and of a random number to find, below 2 to the
// difficulty, signed with the address. The salt ends with a delimiter, so that
// digits of the number can't pass for the end of the expiry
// (CVE-2025-68113). Its values need no escaping in JSON.
func (c *captcha) altchaChallenge(ip netip.Addr) string {
	var b [20]byte
	_, _ = rand.Read(b[:])
	maxNumber := uint64(1) << c.cfg.Difficulty
	salt := hex.EncodeToString(b[:12]) + "?expires=" + strconv.FormatInt(time.Now().Add(10*time.Minute).Unix(), 10) + "&"
	number := binary.BigEndian.Uint64(b[12:]) & (maxNumber - 1)
	sum := sha256.Sum256([]byte(salt + strconv.FormatUint(number, 10)))
	ch := hex.EncodeToString(sum[:])
	return `{"algorithm":"SHA-256","challenge":"` + ch + `","maxnumber":` + strconv.FormatUint(maxNumber, 10) +
		`,"salt":"` + salt + `","signature":"` + hex.EncodeToString(c.sign('a', []byte(ch), ip)) + `"}`
}

// altchaSolved verifies an ALTCHA solution, a JSON payload in base64.
func (c *captcha) altchaSolved(payload string, ip netip.Addr) bool {
	b, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return false
	}
	var p altchaPayload
	if json.Unmarshal(b, &p) != nil || p.Algorithm != "SHA-256" {
		return false
	}
	_, exp, _ := strings.Cut(p.Salt, "?expires=")
	exp, ok := strings.CutSuffix(exp, "&")
	if t, err := strconv.ParseInt(exp, 10, 64); !ok || err != nil || t <= time.Now().Unix() {
		return false
	}
	sig, err := hex.DecodeString(p.Signature)
	if err != nil || !hmac.Equal(sig, c.sign('a', []byte(p.Challenge), ip)) {
		return false
	}
	sum := sha256.Sum256([]byte(p.Salt + strconv.FormatInt(p.Number, 10)))
	return hex.EncodeToString(sum[:]) == p.Challenge
}

// errAnubisBusy signals a request which found no slot to ask Anubis.
var errAnubisBusy = errors.New("too many requests waiting for anubis")

// anubis asks Anubis whether the client passed its challenge, and sends it
// to the challenge otherwise. Anubis accepts as well the clients its policy
// allows unchallenged, by user agent or path for instance, which proves
// nothing: only a client refused without its cookies has solved a challenge.
func (c *captcha) anubis(w http.ResponseWriter, r *http.Request, ip netip.Addr) (bool, error) {
	if !c.acquire(r.Context()) {
		return false, refuse(w, http.StatusServiceUnavailable, errAnubisBusy)
	}
	defer func() { <-c.slots }()
	scheme := "http"
	if overTLS(r) {
		scheme = "https"
	}
	uri := sameURL(r)
	status, loc, err := c.anubisCheck(r, scheme, uri, true)
	if status == http.StatusOK {
		status, _, err = c.anubisCheck(r, scheme, uri, false)
		if status/100 == 3 || status == http.StatusUnauthorized || status == http.StatusForbidden {
			c.grant(w, r, ip)
			return true, nil
		}
		status = http.StatusForbidden
	}
	switch {
	case r.Context().Err() != nil:
		return false, refuse(w, statusClientClosed, r.Context().Err())
	case err != nil:
		return false, refuse(w, http.StatusServiceUnavailable, err)
	case status == http.StatusUnauthorized:
		loc = anubisPrefix + "?redir=" + url.QueryEscape(scheme+"://"+r.Host+uri)
	case status/100 != 3 || loc == "":
		return false, refuse(w, http.StatusForbidden, errBlocked)
	}
	if !acceptsHTML(r) {
		writePage(w, c.cfg.StatusCode, textType, captchaRequired)
		return false, nil
	}
	w.Header().Set("Location", loc)
	w.Header().Set("Cache-Control", "no-store")
	// not a 307, which would send the body of a POST to Anubis
	w.WriteHeader(http.StatusSeeOther)
	return false, nil
}

// anubisCheck sends the subrequest of Anubis's authentication for r, with its
// cookies or not, and returns the status and the location of the answer.
func (c *captcha) anubisCheck(r *http.Request, scheme, uri string, cookies bool) (int, string, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.Endpoint+anubisPrefix+"x/cmd/anubis/api/check", nil)
	if err != nil {
		return 0, "", err
	}
	for k, v := range r.Header {
		if forwardable(k) && (cookies || k != "Cookie") {
			req.Header[k] = v
		}
	}
	// as {client_ip} on the route to Anubis, whose cookie is tied to this text:
	// a proxy in front of Caddy may write ::ffff:192.0.2.1
	addr, _ := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string)
	req.Header.Set("X-Real-IP", addr)
	req.Header.Set("X-Forwarded-For", addr)
	req.Header.Set("X-Forwarded-Proto", scheme)
	req.Header.Set("X-Forwarded-Host", r.Host)
	req.Header.Set("X-Forwarded-Uri", uri)
	req.Header.Set("X-Original-Uri", uri) // which Anubis prefers, from anyone
	req.Header.Set("X-Forwarded-Method", r.Method)
	resp, err := captchaClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	drain(resp)
	return resp.StatusCode, resp.Header.Get("Location"), nil
}
