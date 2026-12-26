// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"golang.org/x/net/http/httpguts"
)

//go:embed assets/ban.html
var banPage []byte

// errBlocked is the error of the blocks returned as Caddy errors.
var errBlocked = errors.New("blocked by crowdsec")

// challengePrefix is the path prefix of the pages AppSec serves for its bot
// detection challenge, which must never reach the site.
const challengePrefix = "/crowdsec-internal/challenge/"

// errChallengePath is the error of a challenge page AppSec doesn't serve.
var errChallengePath = errors.New("crowdsec challenge path not served by appsec")

// challengeNotFound replaces the site for the challenge pages.
var challengeNotFound = caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
	return caddyhttp.Error(http.StatusNotFound, errChallengePath)
})

// errNoClientIP signals a request without a client address, as on a unix
// socket without trusted proxies, which can't be checked.
var errNoClientIP = errors.New("no client address to check")

// errMalformed is the error of the requests AppSec can't check as the site
// would understand them.
var errMalformed = errors.New("malformed request")

// statusClientClosed is the status logged for the clients that left, as
// Caddy's reverse proxy does.
const statusClientClosed = 499

// handler is the configuration and the state shared by the HTTP handlers.
type handler struct {
	// Captcha replaces the app's captcha configuration for this handler,
	// for instance to use site keys valid for its domains only.
	Captcha *Captcha `json:"captcha,omitempty"`
	app     *App
	captcha *captcha
}

// Handler blocks the requests from the addresses CrowdSec has decisions for.
type Handler struct{ handler }

// AppSec submits the requests to the CrowdSec AppSec component and enforces
// its verdicts.
type AppSec struct{ handler }

// CaddyModule returns the Caddy module information.
func (*Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.crowdsec", New: func() caddy.Module { return new(Handler) }}
}

// CaddyModule returns the Caddy module information.
func (*AppSec) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.appsec", New: func() caddy.Module { return new(AppSec) }}
}

// Provision sets the handler up.
func (h *handler) Provision(ctx caddy.Context) error {
	v, err := ctx.App("crowdsec")
	if err != nil {
		return err
	}
	h.app, h.captcha = v.(*App), v.(*App).captcha
	if h.Captcha != nil && !h.app.Disabled {
		var c Captcha
		if c, err = replaceCaptcha(caddy.NewReplacer(), *h.Captcha); err == nil {
			h.captcha, err = newCaptcha(c, h.app.APIKey)
		}
	}
	return err
}

// Provision sets the handler up. Without the URL of AppSec, it would let
// every request through uninspected.
func (h *AppSec) Provision(ctx caddy.Context) error {
	if err := h.handler.Provision(ctx); err != nil {
		return err
	}
	if h.app.appsec == nil && !h.app.Disabled {
		return errors.New("appsec needs the appsec_url option of crowdsec")
	}
	return nil
}

// clientIP returns the client address as determined by Caddy, which takes
// the trusted proxies into account.
func clientIP(r *http.Request) (netip.Addr, bool) {
	s, _ := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string)
	return parseIP(s)
}

// parseIP parses an address, unmapped. Dotted IPv4 addresses, the most
// common, are parsed in a single pass, three times as fast as
// netip.ParseAddr, which handles the other forms.
func parseIP(s string) (netip.Addr, bool) {
	var a [4]byte
	n, v, digits := 0, 0, 0
	for i := range len(s) {
		switch c := s[i]; {
		case c >= '0' && c <= '9' && (digits == 0 || v > 0) && v < 26:
			v, digits = v*10+int(c-'0'), digits+1
		case c == '.' && digits > 0 && v < 256 && n < 3:
			a[n], n, v, digits = byte(v), n+1, 0, 0
		default:
			ip, err := netip.ParseAddr(s)
			return ip.Unmap(), err == nil
		}
	}
	if n != 3 || digits == 0 || v > 255 {
		return netip.Addr{}, false
	}
	a[3] = byte(v)
	return netip.AddrFrom4(a), true
}

// ServeHTTP enforces the decision covering the client address, if any.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	a := h.app
	if a.src == nil {
		return next.ServeHTTP(w, r)
	}
	ip, ok := clientIP(r)
	switch {
	case !ok && a.EnableHardFails:
		return caddyhttp.Error(http.StatusServiceUnavailable, errNoClientIP)
	case !ok:
		a.warn(&a.warnedIP, "client address unknown, letting requests through", errNoClientIP)
		return next.ServeHTTP(w, r)
	}
	e, block, err := a.decide(ip)
	switch {
	case err != nil:
		return caddyhttp.Error(http.StatusServiceUnavailable, err)
	case !block:
		return next.ServeHTTP(w, r)
	}
	return a.remediate(w, r, next, ip, e, 0, h.captcha, "http")
}

// ServeHTTP enforces the verdict of AppSec on the request.
func (h *AppSec) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	a := h.app
	if a.appsec == nil {
		return next.ServeHTTP(w, r)
	}
	if r.URL.Opaque != "" || len(r.Header["Content-Type"]) > 1 || !validMethod(r.Method) || tunnel(r) ||
		httpguts.HeaderValuesContainsToken(r.Header["Connection"], "Content-Type") {
		// no client sends such a target, as in "GET x:y", which AppSec may fail
		// to parse, nor several types, AppSec and the site choosing different
		// ones, nor one for Caddy's reverse proxy to drop, PHP then taking the
		// body for a form
		return refuse(w, http.StatusBadRequest, errMalformed)
	}
	internal := challengePath(r)
	if internal {
		// the challenge pages belong to AppSec: they never reach the site,
		// whatever the verdict
		next = challengeNotFound
	}
	ip, ok := clientIP(r)
	if !ok && a.EnableHardFails {
		return refuse(w, http.StatusServiceUnavailable, errNoClientIP)
	}
	body, err := a.appsec.body(r)
	if err != nil {
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			return refuse(w, http.StatusRequestEntityTooLarge, err)
		case r.Context().Err() != nil:
			return refuse(w, statusClientClosed, err)
		}
		return refuse(w, http.StatusBadRequest, err)
	}
	ctype, ok := contentType(r.Header["Content-Type"])
	// AppSec drops itself a larger body, which is cut here. The type counts even
	// without a body: Django decodes the query with its charset
	if n := int64(len(body)); !ok || n > 0 && n <= a.appsec.maxBody && !validBody(ctype[0], r.Header, body) {
		return refuse(w, http.StatusBadRequest, errMalformed)
	}
	res, err := a.appsec.check(r, ip, body, ctype)
	switch {
	case errors.Is(err, errClientGone):
		return refuse(w, statusClientClosed, err)
	case err != nil && a.AppSecFailOpen && !internal:
		a.warn(&a.warnedAppSec, "appsec unavailable, letting requests through", err)
		return next.ServeHTTP(w, r)
	case err != nil:
		return refuse(w, http.StatusServiceUnavailable, err)
	case res.Action == "allow":
		if r.Method != http.MethodPost || !h.captcha.isSolution(body, ip) {
			return next.ServeHTTP(w, r)
		}
		// the solution of a captcha asked for the body or the method of the
		// previous request is itself allowed: it's for the captcha, not the site
		res.Action = "captcha"
	}
	e := entry{origin: a.originAppSec, kind: uint8(a.src.kinds.id(res.Action)), rank: rankOf(res.Action)}
	if res.Action == "challenge" {
		a.blocked(r, ip, e, "appsec")
		res.serve(w, r)
		return nil
	}
	return a.remediate(w, r, next, ip, e, res.Status, h.captcha, "appsec")
}

// refuse returns the error refusing a request. As with the pages, no cache may
// keep it for everyone, whatever a header directive allows for the site.
func refuse(w http.ResponseWriter, status int, err error) error {
	w.Header().Set("Cache-Control", "no-store")
	return caddyhttp.Error(status, err)
}

// validMethod reports whether AppSec understands the method as the site does.
// Only HTTP/1 ensures that it's a token: over HTTP/2, a client may send any
// text, such as a space, making AppSec fail. And Caddy's FastCGI transport
// turns GET in lower case into a POST.
func validMethod(m string) bool {
	// a header name is a token too
	return m == http.MethodGet || httpguts.ValidHeaderFieldName(m) && !strings.EqualFold(m, http.MethodGet)
}

// validBody reports whether AppSec, given the type known, reads a body as the
// site, given the headers h, does. What it takes for XML may be JSON for a
// site, as in "text/xml; a=/json". Those it parses can't be compressed: it may
// inflate them otherwise than the site, which may even ignore the encoding, or
// not at all, and 10 KB become 10 MB for it to parse. Nor can any be twice, 150
// bytes being enough then.
func validBody(known string, h http.Header, body []byte) bool {
	ctype, encoding := h.Get("Content-Type"), strings.Join(h["Content-Encoding"], ",")
	plain := encoding == "" || strings.EqualFold(encoding, "identity")
	switch {
	case strings.HasPrefix(known, "multipart/form-data"):
		return plain && validMultipart(ctype, body)
	case strings.HasPrefix(known, "application/xml"):
		return plain && (!strings.Contains(strings.ToLower(ctype), "json") || bytes.HasPrefix(bytes.TrimLeft(body, "\ufeff \t\r\n"), []byte("<")))
	case strings.HasPrefix(known, "application/json"):
		return plain && !wideJSON(body)
	case strings.HasPrefix(known, "application/x-www-form-urlencoded"):
		return plain && validForm(body)
	}
	return !strings.Contains(encoding, ",")
}

// validForm reports whether no two names of a form only differ by their case.
// The engine of AppSec, Coraza, ignores it and only keeps one of them, at
// random, up to its version 3.8.1: "q=attack&Q=" would go through. Sites refuse
// far fewer names than the limit, which bounds the memory.
func validForm(body []byte) bool {
	names := map[string]string{}
	for field := range bytes.SplitSeq(body, []byte("&")) {
		raw, _, _ := bytes.Cut(field, []byte("="))
		name := unescape(raw)
		lower := strings.ToLower(name)
		if other, ok := names[lower]; ok && other != name || len(names) > 10_000 {
			return false
		}
		names[lower] = name
	}
	return true
}

// unescape decodes the name of a form field as Coraza and PHP do: they keep an
// invalid escape as it is, and decode the others, unlike [url.QueryUnescape].
func unescape(raw []byte) string {
	var name strings.Builder
	name.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '+' {
			c = ' '
		} else if c == '%' && i+2 < len(raw) {
			var b [1]byte
			if _, err := hex.Decode(b[:], raw[i+1:i+3]); err == nil {
				c, i = b[0], i+2
			}
		}
		name.WriteByte(c)
	}
	return name.String()
}

// wideJSON reports whether body is JSON in UTF-16 or UTF-32, which AppSec can't
// read while Python and Java recognize it by its first bytes: a byte order mark,
// or the zeros around the first character. gRPC messages start with zeros too.
func wideJSON(body []byte) bool {
	const first = "\t\n\r \"-0123456789[fnt{"
	b := [6]byte{1, 1, 1, 1, 1, 1}
	copy(b[:], body)
	switch {
	case b[0] == 0xff && b[1] == 0xfe, b[0] == 0xfe && b[1] == 0xff, b[0] == 0 && b[1] == 0 && b[2] == 0xfe && b[3] == 0xff:
		return true
	case b[0] != 0:
		return b[1] == 0 && strings.IndexByte(first, b[0]) >= 0
	case b[1] != 0:
		return strings.IndexByte(first, b[1]) >= 0
	}
	// Unicode ends at 0x10ffff, while a gRPC message has its first character here
	return b[5] <= 0x10 && strings.IndexByte(first, b[3]) >= 0
}

// validMultipart reports whether AppSec and the site find the same parts in a
// multipart body of the given type. AppSec doesn't inspect the body when it
// can't parse the type, as in "boundary=a; b", which sites may accept. PHP takes
// what follows the first "boundary" in the text, be it in another parameter, up
// to a separator, older versions of Rack the last one, and Django or Tomcat
// rather "boundary*".
func validMultipart(ctype string, body []byte) bool {
	s := strings.Trim(ctype, " \t")
	_, params, _ := mime.ParseMediaType(s) // none on an error
	lower := strings.ToLower(s)
	b := params["boundary"]
	_, first, _ := strings.Cut(s, "boundary")
	end, bare := strings.CutPrefix(first, "="+b)
	if b == "" || strings.ContainsAny(b, " ,;") || strings.Count(lower, "boundary=") > 1 || strings.Contains(lower, "boundary*") ||
		(!bare || end != "" && end[0] != ';') && !strings.HasPrefix(first, `="`+b+`"`) {
		return false
	}
	// each delimiter must be a whole line, and nothing precede the first one nor
	// follow the last one, which must be there. PHP still reads the parts after
	// it, those after a line feed alone, which AppSec leaves in the previous
	// part, maybe a file, and one cut in its headers, which AppSec skips. And
	// Django reads a part before the first one
	delimiter := []byte("--" + b)
	for n := 0; ; n++ {
		before, after, found := bytes.Cut(body, delimiter)
		part, line := bytes.CutSuffix(before, []byte("\r\n"))
		switch {
		case !found, n == 0 && len(part) > 0, n > 0 && (!line || !validPart(part)), n > 4096:
			// the limit of Rack, above those of the other sites: AppSec creates
			// a file for each one sent, 30,000 of 60 bytes taking it 2 seconds
			return false
		case bytes.HasPrefix(after, []byte("--")):
			return len(bytes.TrimSpace(after[2:])) == 0
		case !bytes.HasPrefix(after, []byte("\r\n")):
			return false
		}
		body = after[2:]
	}
}

// disposition matches the Content-Disposition of a form field, or of a file,
// whose names it captures, as usual clients write it. Only the former may have
// a name: PHP and Django read it in others too, which AppSec doesn't.
var disposition = regexp.MustCompile(`^ ?(?:[a-z-]+|form-data; ?name=(?:"(?:[^"\\]|\\[^\\])*"|[\w!#$%&*+.^|~-]+))` +
	`(?:; ?filename=("(?:[^"\\]|\\[^\\])*"|[\w!#$%&*+.^|~-]+)(?:; filename\*=(?i:utf-8|iso-8859-1)'[\w-]*'([\w!#$%&+.^|~-]+))?)?$`)

// validPart reports whether AppSec and the site read a part the same way.
// AppSec gives up the whole body on an invalid header, which PHP skips, and
// doesn't inspect the files: it takes for one a field with a "filename*" alone,
// or with a "filename" that others leave in another parameter, their quotes and
// spaces differing, find in the first of two headers only, or empty, as Rack
// does with "%2F". PHP also cuts the lines of 5 KiB. As for the fields, some
// sites decode their Base64, which AppSec doesn't.
func validPart(part []byte) bool {
	headers, _, ok := strings.Cut(string(part[:min(len(part), 4<<10)]), "\r\n\r\n")
	disposed, file, encoded := false, false, false
	for line := range strings.SplitSeq(headers, "\r\n") {
		k, v, colon := strings.Cut(line, ":")
		if !colon || !httpguts.ValidHeaderFieldName(k) || !httpguts.ValidHeaderFieldValue(v) {
			return false
		}
		switch strings.ToLower(k) {
		case "content-disposition":
			m := disposition.FindStringSubmatch(v)
			if disposed || m == nil {
				return false
			}
			disposed, file = true, m[1] != "" && m[1] != `""` // sent when no file is chosen
			for _, name := range m[1:] {
				if s, err := url.PathUnescape(name); err == nil && file && name != "" && strings.Trim(s, `"\/. `) == "" {
					return false
				}
			}
		case "content-type":
			encoded = encoded || !validCharset(strings.ToLower(strings.Join(strings.Fields(v), "")))
		case "content-transfer-encoding":
			v = strings.ToLower(strings.TrimSpace(v))
			encoded = encoded || v != "7bit" && v != "8bit" && v != "binary"
		}
	}
	return ok && (file || !encoded)
}

// challengePath reports whether r goes to the challenge pages, its path
// cleaned as Caddy's path matcher does, once it's known to hold their first
// segment.
func challengePath(r *http.Request) bool {
	p := r.URL.Path
	return strings.Contains(p, "crowdsec-internal") && strings.HasPrefix(caddyhttp.NormalizedPath(p, true), challengePrefix)
}

// serve writes the challenge response AppSec asks for, with a 200 status by
// default. AppSec can't tell whether the client uses HTTPS, so its cookies
// get the Secure attribute here when it does.
func (res *appsecResult) serve(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	for k, v := range res.Headers {
		h[http.CanonicalHeaderKey(k)] = v
	}
	tls := overTLS(r)
	for _, c := range res.Cookies {
		if tls && !secure(c) {
			c += "; Secure"
		}
		h.Add("Set-Cookie", c)
	}
	h["Content-Length"] = []string{strconv.Itoa(len(res.Body))}
	status := res.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, res.Body)
}

// overTLS reports whether the client uses HTTPS, with Caddy or with a trusted
// proxy in front of it.
func overTLS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	trusted, _ := caddyhttp.GetVar(r.Context(), caddyhttp.TrustedProxyVarKey).(bool)
	return trusted && r.Header.Get("X-Forwarded-Proto") == "https"
}

// secure reports whether a Set-Cookie value has the Secure attribute.
func secure(cookie string) bool {
	for a := range strings.SplitSeq(cookie, ";") {
		if strings.EqualFold(strings.TrimSpace(a), "secure") {
			return true
		}
	}
	return false
}

// blocked counts a blocked request and records why, for matchers and logs
// to use as {http.vars.crowdsec.*} placeholders.
func (a *App) blocked(r *http.Request, ip netip.Addr, e entry, module any) {
	if a.counting {
		a.src.stats.block(e.origin, e.kind, ip)
	}
	ctx := r.Context()
	caddyhttp.SetVar(ctx, "crowdsec.module", module)
	caddyhttp.SetVar(ctx, "crowdsec.remediation", a.src.kinds.value(uint16(e.kind)))
	caddyhttp.SetVar(ctx, "crowdsec.origin", a.src.origins.value(e.origin))
	if e.exp > 0 {
		caddyhttp.SetVar(ctx, "crowdsec.duration", time.Unix(int64(e.exp), 0).Sub(clock()).Round(time.Second).String())
	}
}

// remediate serves a remediation: the captcha, which lets the request go on
// once solved, or a ban or throttle response, with status if not zero, as a
// Caddy error, a bare status or the ban page.
func (a *App) remediate(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler, ip netip.Addr, e entry, status int, c *captcha, module any) error {
	if e.rank == rankCaptcha {
		pass, err := c.challenge(w, r, ip)
		if pass {
			return next.ServeHTTP(w, r)
		}
		a.blocked(r, ip, e, module)
		return err
	}
	a.blocked(r, ip, e, module)
	switch {
	case e.rank == rankThrottle:
		status = http.StatusTooManyRequests
		if e.exp > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(max(int64(e.exp)-int64(unixNow()), 1), 10))
		}
	case status == 0:
		status = http.StatusForbidden
	}
	if a.EnableCaddyError || a.DisableBanPage {
		// as writePage does: a shared cache could keep these blocks too
		w.Header().Set("Cache-Control", "no-store")
	}
	switch {
	case a.EnableCaddyError:
		return caddyhttp.Error(status, errBlocked)
	case a.DisableBanPage:
		w.WriteHeader(status)
		return nil
	}
	writePage(w, status, htmlType, banPage)
	return nil
}

// Interface guards.
var (
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*AppSec)(nil)
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.Provisioner           = (*AppSec)(nil)
)
