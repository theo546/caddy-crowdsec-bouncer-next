// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// Addresses used by the tests.
var (
	ip1 = netip.MustParseAddr("192.0.2.1")
	ip2 = netip.MustParseAddr("192.0.2.2")
)

// TestCookie checks that cookies are bound to the address and the key, and
// can't be forged.
func TestCookie(t *testing.T) {
	c, err := newCaptcha(Captcha{}, "key")
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	c.grant(w, httptest.NewRequest(http.MethodGet, "/", nil), ip1)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Cookie", w.Header().Get("Set-Cookie"))
	if !c.passed(r, ip1) {
		t.Fatal("valid cookie rejected")
	}
	if c.passed(r, ip2) {
		t.Fatal("cookie accepted for another address")
	}
	other, _ := newCaptcha(Captcha{}, "other key")
	if other.passed(r, ip1) {
		t.Fatal("cookie accepted with another key")
	}
	harder, _ := newCaptcha(Captcha{Difficulty: 20}, "key")
	if harder.passed(r, ip1) {
		t.Fatal("cookie accepted with other settings")
	}
	// instances sharing a signing key accept each other's cookies, whatever
	// their API key
	key := strings.Repeat("k", 32)
	a, _ := newCaptcha(Captcha{SigningKey: key}, "key")
	b, _ := newCaptcha(Captcha{SigningKey: key}, "other key")
	w = httptest.NewRecorder()
	a.grant(w, httptest.NewRequest(http.MethodGet, "/", nil), ip1)
	r.Header.Set("Cookie", w.Header().Get("Set-Cookie"))
	if !b.passed(r, ip1) || c.passed(r, ip1) {
		t.Fatal("signing key not shared")
	}
	if _, err := newCaptcha(Captcha{SigningKey: "short"}, ""); err == nil {
		t.Fatal("short signing key accepted")
	}
	// a cookie set by a sibling domain, sent first, doesn't hide the valid one
	w = httptest.NewRecorder()
	c.grant(w, httptest.NewRequest(http.MethodGet, "/", nil), ip1)
	r.Header.Set("Cookie", c.cookie+"=x; "+w.Header().Get("Set-Cookie"))
	if !c.passed(r, ip1) {
		t.Fatal("valid cookie hidden")
	}
	// the endpoint tells captchas apart, and their cookies have their own name
	lax, _ := newCaptcha(Captcha{Provider: "anubis", Endpoint: "http://lax"}, "key")
	strict, _ := newCaptcha(Captcha{Provider: "anubis", Endpoint: "http://strict"}, "key")
	w = httptest.NewRecorder()
	lax.grant(w, httptest.NewRequest(http.MethodGet, "/", nil), ip1)
	r.Header.Set("Cookie", strings.Replace(w.Header().Get("Set-Cookie"), lax.cookie, strict.cookie, 1))
	if lax.cookie == strict.cookie || strict.passed(r, ip1) {
		t.Fatal("cookie accepted with another endpoint")
	}
	for _, v := range []string{"AAAAAAAAAAAAAAAAAAAAAAAAAAA", strings.Repeat("A", 100), "%%%"} {
		r.Header.Set("Cookie", c.cookie+"="+v)
		if c.passed(r, ip1) {
			t.Fatalf("forged cookie %q accepted", v)
		}
	}
}

// TestPow checks the pow challenges, and the page and redirection serving
// them.
func TestPow(t *testing.T) {
	c, err := newCaptcha(Captcha{Difficulty: 12}, "key")
	if err != nil {
		t.Fatal(err)
	}
	ch := c.powChallenge(ip1)
	var nonce string
	for n := 0; nonce == ""; n++ {
		if sum := sha256.Sum256([]byte(ch + strconv.Itoa(n))); binary.BigEndian.Uint32(sum[:4])>>20 == 0 {
			nonce = strconv.Itoa(n)
		}
	}
	if !c.powSolved(ch, nonce, ip1) {
		t.Fatal("solution rejected")
	}
	if c.powSolved(ch, nonce, ip2) {
		t.Fatal("solution accepted for another address")
	}
	if c.powSolved(ch, nonce+"x", ip1) || c.powSolved(strings.Repeat("0", 64), nonce, ip1) {
		t.Fatal("invalid solution accepted")
	}

	// the served page embeds the challenge, and posting the solution grants
	// access with a redirection to the same URL
	w := httptest.NewRecorder()
	if pass, err := c.challenge(w, httptest.NewRequest(http.MethodGet, "/p?q=1", nil), ip1); pass || err != nil || w.Code != http.StatusForbidden {
		t.Fatalf("got %v %v %d", pass, err, w.Code)
	}
	if !strings.Contains(w.Body.String(), `name="challenge" value="`) || strings.Contains(w.Body.String(), challengeMarker) || strings.Contains(w.Body.String(), proofMarker) {
		t.Fatal("challenge not embedded")
	}
	r := httptest.NewRequest(http.MethodPost, "/p?q=1", strings.NewReader(url.Values{"challenge": {ch}, "nonce": {nonce}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	if pass, err := c.challenge(w, r, ip1); pass || err != nil || w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/p?q=1" || w.Header().Get("Set-Cookie") == "" {
		t.Fatalf("got %v %v %d %v", pass, err, w.Code, w.Header())
	}

	// with the cookie, requests go to the site, their body untouched, as the
	// solution of another captcha, but not the one of another tab, which
	// doesn't renew the cookie either
	cookie := w.Header().Get("Set-Cookie")
	form := c.cookie + "=" + string(c.proof(ip1))
	for body, want := range map[string]bool{"a=b": true, form: true, cookieName + "_other" + form[len(c.cookie):] + "&nonce=0": true, c.cookie + "=" + string(c.proof(ip2)) + "&nonce=0": true, form + "&nonce=0": false} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header = http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Cookie": {cookie}}
		w := httptest.NewRecorder()
		pass, err := c.challenge(w, r, ip1)
		if pass != want || err != nil || !pass && w.Code != http.StatusSeeOther || w.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s: got %v %v %d", body, pass, err, w.Code)
		}
		if b, err := io.ReadAll(r.Body); pass && (string(b) != body || err != nil) {
			t.Errorf("%s: the site gets %q %v", body, b, err)
		}
	}
}

// TestAltcha checks the ALTCHA challenges.
func TestAltcha(t *testing.T) {
	c, err := newCaptcha(Captcha{Provider: "altcha", Difficulty: 10}, "key")
	if err != nil {
		t.Fatal(err)
	}
	var ch struct {
		altchaPayload
		MaxNumber int64 `json:"maxnumber"`
	}
	if err := json.Unmarshal([]byte(c.altchaChallenge(ip1)), &ch); err != nil {
		t.Fatal(err)
	}
	if ch.MaxNumber != 1<<10 {
		t.Fatalf("got maxnumber %d", ch.MaxNumber)
	}
	p := ch.altchaPayload
	p.Number = -1
	for n := range ch.MaxNumber {
		sum := sha256.Sum256([]byte(p.Salt + strconv.FormatInt(n, 10)))
		if hex.EncodeToString(sum[:]) == p.Challenge {
			p.Number = n
			break
		}
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if p.Number < 0 || !c.altchaSolved(base64.StdEncoding.EncodeToString(b), ip1) {
		t.Fatal("solution rejected")
	}
	if c.altchaSolved(base64.StdEncoding.EncodeToString(b), ip2) {
		t.Fatal("solution accepted for another address")
	}
	// digits of the number don't pass for the end of the expiry
	// (CVE-2025-68113), nor does the delimiter go missing
	n := strconv.FormatInt(p.Number, 10)
	for _, salt := range []string{p.Salt + n[:1], strings.TrimSuffix(p.Salt, "&") + n[:1] + "&", strings.TrimSuffix(p.Salt, "&")} {
		spliced := p
		spliced.Salt = salt
		spliced.Number, _ = strconv.ParseInt("0"+n[1:], 10, 64)
		if b, err = json.Marshal(spliced); err != nil {
			t.Fatal(err)
		}
		if c.altchaSolved(base64.StdEncoding.EncodeToString(b), ip1) {
			t.Fatalf("salt %q accepted", salt)
		}
	}
	p.Number++
	if b, err = json.Marshal(p); err != nil {
		t.Fatal(err)
	}
	if c.altchaSolved(base64.StdEncoding.EncodeToString(b), ip1) {
		t.Fatal("wrong solution accepted")
	}
}

// TestSiteverify checks the token verification, as a form and as JSON, and
// the provider settings.
func TestSiteverify(t *testing.T) {
	var got url.Values
	var gotJSON map[string]string
	var gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") == "application/json" {
			_ = json.NewDecoder(r.Body).Decode(&gotJSON)
			gotKey = r.Header.Get("X-Api-Key")
			_, _ = w.Write([]byte(`{"success":true}`))
			return
		}
		_ = r.ParseForm()
		got = r.PostForm
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	providers["test-form"] = provider{verify: srv.URL, field: "token", secret: "secret", token: "token", ip: "ip", ok: "status"}
	providers["test-json"] = provider{verify: srv.URL, json: true, token: "response", site: "sitekey", ok: "success"}
	defer delete(providers, "test-form")
	defer delete(providers, "test-json")

	c, err := newCaptcha(Captcha{Provider: "test-form", SiteKey: "site", SecretKey: "secret"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := c.siteverify(t.Context(), "tok", ip1); !ok || err != nil || got.Get("secret") != "secret" || got.Get("token") != "tok" || got.Get("ip") != ip1.String() {
		t.Fatalf("got %v %v %v", ok, err, got)
	}
	// no verification beyond the slots, for which the requests wait
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("token=tok"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_ = r.ParseForm()
	for range cap(c.slots) {
		c.slots <- struct{}{}
	}
	got = nil
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if c.solved(r.WithContext(ctx), ip1) || got != nil {
		t.Fatal("verified beyond the slots")
	}
	if end, _ := ctx.Deadline(); time.Since(end) > 2*time.Second {
		t.Fatal("still waiting once the client left")
	}
	time.AfterFunc(50*time.Millisecond, func() {
		for range cap(c.slots) {
			<-c.slots
		}
	})
	if !c.solved(r, ip1) {
		t.Fatal("not verified")
	}
	c, _ = newCaptcha(Captcha{Provider: "test-json", SiteKey: "site", SecretKey: "secret"}, "")
	if ok, err := c.siteverify(t.Context(), "tok", ip1); !ok || err != nil || gotKey != "secret" || gotJSON["response"] != "tok" || gotJSON["sitekey"] != "site" {
		t.Fatalf("got %v %v %v %q", ok, err, gotJSON, gotKey)
	}

	if _, err := newCaptcha(Captcha{Provider: "turnstile"}, ""); err == nil {
		t.Fatal("missing keys accepted")
	}
	if _, err := newCaptcha(Captcha{Provider: "cap", SiteKey: "a", SecretKey: "b"}, ""); err == nil {
		t.Fatal("missing endpoint accepted")
	}
	c, err = newCaptcha(Captcha{Provider: "cap", SiteKey: "a b", SecretKey: "b", Endpoint: "https://cap.example/"}, "")
	if err != nil || c.verify != "https://cap.example/a%20b/siteverify" || !strings.Contains(string(c.page[1]), `data-cap-api-endpoint="https://cap.example/a b/"`) {
		t.Fatalf("got %v %q", err, c.verify)
	}
}

// TestSameURL checks that the redirection after a captcha stays on the host.
func TestSameURL(t *testing.T) {
	for in, want := range map[string]string{"/a?b=c": "/a?b=c", "//evil.example/x": "/evil.example/x", "/%2F/evil": "/%2F/evil"} {
		if got := sameURL(httptest.NewRequest(http.MethodGet, in, nil)); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}

// TestExempt checks the provider's pages let through, on their host only,
// and that path tricks routed elsewhere aren't.
func TestExempt(t *testing.T) {
	anubis, err := newCaptcha(Captcha{Provider: "anubis", Endpoint: "http://anubis:8923"}, "key")
	if err != nil {
		t.Fatal(err)
	}
	capCaptcha, err := newCaptcha(Captcha{Provider: "cap", SiteKey: "s", SecretKey: "k", Endpoint: "https://example.com/cap"}, "")
	if err != nil {
		t.Fatal(err)
	}
	root, err := newCaptcha(Captcha{Provider: "cap", SiteKey: "s", SecretKey: "k", Endpoint: "https://example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		c    *captcha
		url  string
		want bool
	}{
		{anubis, "http://any.example/.within.website/x/cmd/anubis/api/pass-challenge", true},
		{anubis, "http://any.example/.within.website/../secret", false},
		{anubis, `http://any.example/.within.website/x\..\..\secret`, false},
		{anubis, "http://any.example/secret", false},
		{capCaptcha, "https://example.com/cap/s/challenge", true},
		{capCaptcha, "https://EXAMPLE.com:443/cap/s/redeem", true},
		{capCaptcha, "https://other.example/cap/s/challenge", false},
		{capCaptcha, "https://example.com/cap", false},
		{capCaptcha, "https://example.com/capx/", false},
		{capCaptcha, "https://example.com/cap/../secret", false},
		{root, "https://example.com/", false},
		{root, "https://example.com/s/challenge", false},
	} {
		if got := tc.c.exempt(httptest.NewRequest(http.MethodGet, tc.url, nil)); got != tc.want {
			t.Errorf("%s: got %v", tc.url, got)
		}
	}
	if _, err := newCaptcha(Captcha{Provider: "cap", SiteKey: "s", SecretKey: "k", Endpoint: "http://[::1"}, ""); err == nil {
		t.Fatal("invalid endpoint accepted")
	}
}

// TestCaptchaRequired checks that clients which can't render the page get a
// short text instead, and that the page escapes the policy of the site, which
// would block its scripts.
func TestCaptchaRequired(t *testing.T) {
	c, err := newCaptcha(Captcha{}, "key")
	if err != nil {
		t.Fatal(err)
	}
	for accept, html := range map[string]bool{
		"":                                true,
		"text/html,application/xhtml+xml": true,
		"*/*":                             true,
		"application/json":                false,
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if accept != "" {
			r.Header.Set("Accept", accept)
		}
		w := httptest.NewRecorder()
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		if pass, err := c.challenge(w, r, ip1); pass || err != nil || w.Code != http.StatusForbidden {
			t.Fatalf("%q: got %v %v %d", accept, pass, err, w.Code)
		}
		if html && w.Header().Get("Content-Security-Policy") != "" {
			t.Errorf("%q: policy of the site kept", accept)
		}
		if got := w.Body.String() != "Captcha required\n"; got != html || strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") != html {
			t.Errorf("%q: got %s %q", accept, w.Header().Get("Content-Type"), w.Body.String())
		}
	}
}

// TestAnubis checks the questions asked to Anubis and the answers relayed.
func TestAnubis(t *testing.T) {
	var passed, allowed, failing bool
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header
		if r.URL.Path != "/.within.website/x/cmd/anubis/api/check" || !allowed && (!passed || r.Header.Get("Cookie") == "") {
			w.WriteHeader(http.StatusUnauthorized)
		} else if failing && r.Header.Get("Cookie") == "" {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	c, err := newCaptcha(Captcha{Provider: "anubis", Endpoint: srv.URL}, "key")
	if err != nil {
		t.Fatal(err)
	}
	challenge := func(accept string) (*httptest.ResponseRecorder, bool, error) {
		r := httptest.NewRequest(http.MethodGet, "http://site.example/p?q=1", nil)
		r.Header.Set("Accept", accept)
		r.Header.Set("Cookie", "anubis=1")
		r.Header.Set("X-Original-Uri", "/robots.txt")
		r = r.WithContext(context.WithValue(r.Context(), caddyhttp.VarsCtxKey, map[string]any{caddyhttp.ClientIPVarKey: "::ffff:192.0.2.1"}))
		w := httptest.NewRecorder()
		pass, err := c.challenge(w, r, ip1)
		return w, pass, err
	}
	w, pass, err := challenge("text/html")
	if pass || err != nil || w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/.within.website/?redir=http%3A%2F%2Fsite.example%2Fp%3Fq%3D1" {
		t.Fatalf("challenge: %v %v %d %v", pass, err, w.Code, w.Header())
	}
	if got.Get("X-Real-IP") != "::ffff:192.0.2.1" || got.Get("X-Forwarded-Uri") != "/p?q=1" || got.Get("X-Original-Uri") != "/p?q=1" || got.Get("X-Forwarded-Method") != http.MethodGet {
		t.Fatalf("check headers %v", got)
	}
	if w, pass, err = challenge("application/json"); pass || err != nil || w.Code != http.StatusForbidden || w.Body.String() != "Captcha required\n" {
		t.Fatalf("text: %v %v %d %q", pass, err, w.Code, w.Body.String())
	}
	passed = true
	if w, pass, err = challenge("application/json"); !pass || err != nil || w.Header().Get("Set-Cookie") == "" {
		t.Fatalf("passed: %v %v %v", pass, err, w.Header())
	}
	// a client the policy allows whatever its cookies has solved nothing, nor
	// has one Anubis fails to check without them
	allowed = true
	for _, failing = range []bool{false, true} {
		var herr caddyhttp.HandlerError
		if w, pass, err = challenge("text/html"); pass || !errors.As(err, &herr) || herr.StatusCode != http.StatusForbidden || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("allowed, failing %v: %v %v %v", failing, pass, err, w.Header())
		}
	}
}

// TestAnubisBusy checks that the wait for Anubis is bounded.
func TestAnubisBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := newCaptcha(Captcha{Provider: "anubis", Endpoint: "http://anubis"}, "key")
		if err != nil {
			t.Fatal(err)
		}
		for range cap(c.slots) {
			c.slots <- struct{}{}
		}
		if pass, err := c.challenge(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), ip1); pass || !errors.Is(err, errAnubisBusy) {
			t.Fatalf("got %v %v", pass, err)
		}
	})
}

// TestClientBusy checks that the requests of a client waiting for its
// verification in flight give up after 5 seconds.
func TestClientBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := newCaptcha(Captcha{Provider: "turnstile", SiteKey: "site", SecretKey: "secret"}, "")
		if err != nil {
			t.Fatal(err)
		}
		c.busy.Store(ip1, make(chan struct{}))
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.PostForm = url.Values{"cf-turnstile-response": {"forged"}}
		start := time.Now()
		if c.solved(r, ip1) || time.Since(start) != 5*time.Second {
			t.Fatalf("solved, or gave up after %v", time.Since(start))
		}
	})
}

// TestTokens checks that a token opens the site to a single address, that a
// client gets one verification at a time, and that an answer without a
// verdict or an oversized form is refused.
func TestTokens(t *testing.T) {
	var verified atomic.Int32
	answers := make(chan string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		verified.Add(1)
		select {
		case answer := <-answers:
			_, _ = w.Write([]byte(answer))
		case <-time.After(2 * time.Second): // nothing should be verified now
		}
	}))
	defer srv.Close()
	providers["test"] = provider{verify: srv.URL, field: "token", token: "token", ok: "ok"}
	defer delete(providers, "test")
	c, err := newCaptcha(Captcha{Provider: "test", SiteKey: "site", SecretKey: "secret"}, "")
	if err != nil {
		t.Fatal(err)
	}
	post := func(form, ip string) bool {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		if pass, err := c.challenge(w, r, netip.MustParseAddr(ip)); pass || err != nil {
			t.Errorf("%s from %s: %v %v", form, ip, pass, err)
		}
		return w.Code == http.StatusSeeOther
	}
	const solved = `{"ok":true}`
	first := make(chan bool, 1)
	go func() { first <- post("token=a", "2001:db8::1") }()
	for len(c.slots) == 0 {
		time.Sleep(time.Millisecond)
	}
	if post("token=a", "192.0.2.1") {
		t.Error("token in flight accepted from another address")
	}
	// a client's verifications take turns
	second := make(chan bool, 1)
	go func() { second <- post("token=b", "2001:db8::2") }()
	time.Sleep(50 * time.Millisecond)
	if n := verified.Load(); n != 1 {
		t.Fatalf("%d verifications, want 1", n)
	}
	answers <- solved
	if !<-first {
		t.Fatal("valid token refused")
	}
	select {
	case answers <- solved:
	case <-second:
		t.Fatal("second token of a client refused at once")
	}
	if !<-second {
		t.Fatal("second token of a client refused")
	}
	if post("token=a", "192.0.2.1") {
		t.Error("used token accepted")
	}
	if post("token=c"+strings.Repeat("&", 16), "192.0.2.1") {
		t.Error("form with too many fields accepted")
	}
	for i, answer := range []string{`{"ok":true,"testKey":true}`, `{"ok":true,"timedOut":true}`, `{"ok":true,"host":""}`, `{"ok":false}`, solved} {
		go func() { answers <- answer }()
		if got := post("token=d", "192.0.2.1"); got != (i == 4) {
			t.Errorf("%s: got %v", answer, got)
		}
	}
	if n := verified.Load(); n != 7 {
		t.Errorf("%d verifications, want 7", n)
	}
}

// TestGracePeriod checks the bounds of the grace period, whose end must fit
// in the cookie.
func TestGracePeriod(t *testing.T) {
	for d, ok := range map[time.Duration]bool{0: true, -time.Second: false, 400 * 24 * time.Hour: true, 401 * 24 * time.Hour: false} {
		if _, err := newCaptcha(Captcha{GracePeriod: caddy.Duration(d)}, "key"); (err == nil) != ok {
			t.Errorf("%v: got %v", d, err)
		}
	}
}
