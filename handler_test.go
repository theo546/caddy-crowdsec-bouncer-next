// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

// testApp returns an app whose decisions are already pulled.
func testApp(t testing.TB) *App {
	s, err := newSource(sourceKey{url: "http://127.0.0.1:1", key: "key", ticker: time.Minute, timeout: time.Second}, "test")
	if err != nil {
		t.Fatal(err)
	}
	s.table.Store(apply(t, &s.w, s.origins, s.kinds, false,
		[3]string{"192.0.2.1", "ban", "1h"},
		[3]string{"192.0.2.2", "captcha", "1h"},
		[3]string{"192.0.2.3", "throttle", "1h"},
		[3]string{"192.0.2.4", "whitelist", "1h"},
	))
	c, err := newCaptcha(Captcha{}, "key")
	if err != nil {
		t.Fatal(err)
	}
	return &App{src: s, captcha: c, logger: zap.NewNop(), counting: true, originAppSec: s.origins.id("appsec")}
}

// serve runs a request from remote through h, the next handler echoing the
// body; it returns the response, whether next was called and the error.
func serve(h caddyhttp.MiddlewareHandler, r *http.Request, remote string) (*httptest.ResponseRecorder, bool, error) {
	w := httptest.NewRecorder()
	r.RemoteAddr = remote + ":1234"
	r = caddyhttp.PrepareRequest(r, caddy.NewReplacer(), w, &caddyhttp.Server{})
	called := false
	err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		_, err := io.Copy(w, r.Body)
		return err
	}))
	return w, called, err
}

// TestHandler checks the remediations of the crowdsec handler, and its
// failure modes.
func TestHandler(t *testing.T) {
	a := testApp(t)
	h := &Handler{handler{app: a, captcha: a.captcha}}
	get := func(remote string) (*httptest.ResponseRecorder, bool, error) {
		return serve(h, httptest.NewRequest(http.MethodGet, "/", nil), remote)
	}
	if w, called, err := get("192.0.2.1"); called || err != nil || w.Code != 403 || !strings.Contains(w.Body.String(), "Access denied") {
		t.Fatalf("ban: %v %v %d", called, err, w.Code)
	}
	if w, called, err := get("192.0.2.2"); called || err != nil || w.Code != 403 || !strings.Contains(w.Body.String(), "Verification required") {
		t.Fatalf("captcha: %v %v %d", called, err, w.Code)
	}
	if w, called, err := get("192.0.2.3"); called || err != nil || w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("throttle: %v %v %d", called, err, w.Code)
	}
	for _, ip := range []string{"192.0.2.4", "192.0.2.5", "2001:db8::1"} {
		if _, called, err := get(ip); !called || err != nil {
			t.Fatalf("%s: %v %v", ip, called, err)
		}
	}

	a.DisableBanPage = true
	if w, called, err := get("192.0.2.1"); called || err != nil || w.Code != 403 || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("bare ban: %v %v %d %q", called, err, w.Code, w.Body.String())
	}

	a.EnableCaddyError = true
	var herr caddyhttp.HandlerError
	if _, _, err := get("192.0.2.1"); !errors.As(err, &herr) || herr.StatusCode != http.StatusForbidden {
		t.Fatalf("caddy error: %v", err)
	}

	a.src.table.Store(nil)
	close(a.src.tried)
	for _, ip := range []string{"192.0.2.1", "@"} {
		if _, called, err := get(ip); !called || err != nil {
			t.Fatalf("%s, not ready: %v %v", ip, called, err)
		}
	}
	a.EnableHardFails = true
	for _, ip := range []string{"192.0.2.5", "@"} {
		if _, called, err := get(ip); called || !errors.As(err, &herr) || herr.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%s, hard fail: %v %v", ip, called, err)
		}
	}
}

// TestCheck checks the decisions enforced on connections, for the layer4
// matcher.
func TestCheck(t *testing.T) {
	a := testApp(t)
	for ip, want := range map[string]bool{
		"192.0.2.1":        false,
		"::ffff:192.0.2.1": false,
		"192.0.2.2":        false,
		"192.0.2.4":        true,
		"192.0.2.5":        true,
	} {
		if ok, err := a.Check(netip.MustParseAddr(ip)); ok != want || err != nil {
			t.Errorf("%s: %v %v", ip, ok, err)
		}
	}
	if ok, err := a.Check(netip.Addr{}); !ok || err != nil {
		t.Fatalf("no address: %v %v", ok, err)
	}
	a.EnableHardFails = true
	if ok, err := a.Check(netip.Addr{}); ok || !errors.Is(err, errNoClientIP) {
		t.Fatalf("no address, hard fail: %v %v", ok, err)
	}
}

// answer sends res as AppSec does.
func answer(t testing.TB, w http.ResponseWriter, res appsecResult) {
	t.Helper()
	if err := json.NewEncoder(w).Encode(res); err != nil {
		t.Error(err)
	}
}

// TestAppSec checks the requests sent to AppSec, and the enforcement of its
// verdicts.
func TestAppSec(t *testing.T) {
	type call struct {
		header http.Header
		method string
		body   string
	}
	calls := make(chan call, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls <- call{r.Header, r.Method, string(b)}
		switch r.Header.Get("X-Crowdsec-Appsec-Uri") {
		case "/ban":
			w.WriteHeader(http.StatusForbidden)
			answer(t, w, appsecResult{Action: "ban", Status: 418})
		case "/challenge":
			w.WriteHeader(http.StatusForbidden)
			answer(t, w, appsecResult{Action: "challenge", Body: "solve me", Cookies: []string{"c=1", "d=2; Path=/; secure"}, Headers: map[string][]string{"x-test": {"1"}}})
		case "/oversized":
			w.WriteHeader(http.StatusRequestHeaderFieldsTooLarge)
			_, _ = w.Write([]byte("too large"))
		case "/crowdsec-internal/challenge/captcha":
			w.WriteHeader(http.StatusForbidden)
			answer(t, w, appsecResult{Action: "captcha"})
		case "/down", "/crowdsec-internal/challenge/down":
			w.WriteHeader(http.StatusInternalServerError)
		case "/mute":
			_, _ = w.Write([]byte("{}"))
		case "/reject":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("{}"))
		default:
			answer(t, w, appsecResult{Action: "allow", Status: 200})
		}
	}))
	defer srv.Close()
	a := testApp(t)
	var err error
	if a.appsec, err = newAppSecClient(srv.URL, "key", 10, time.Second); err != nil {
		t.Fatal(err)
	}
	h := &AppSec{handler{app: a, captcha: a.captcha}}

	r := httptest.NewRequest(http.MethodPost, "/upload?x=1", strings.NewReader("hello"))
	r.Header.Set("X-Crowdsec-Appsec-Ip", "6.6.6.6")
	r.Header.Set("Connection", "X-Hop")
	r.Header.Set("X-Hop", "1")
	r.Header.Set("User-Agent", "agent")
	w, called, err := serve(h, r, "192.0.2.9")
	c := <-calls
	switch {
	case !called || err != nil || w.Body.String() != "hello":
		t.Fatalf("allow: %v %v %q", called, err, w.Body.String())
	case c.method != "POST" || c.body != "hello":
		t.Fatalf("forwarded %s %q", c.method, c.body)
	case c.header.Get("X-Crowdsec-Appsec-Ip") != "192.0.2.9" || c.header.Get("X-Crowdsec-Appsec-Uri") != "/upload?x=1" ||
		c.header.Get("X-Crowdsec-Appsec-Verb") != "POST" || c.header.Get("X-Crowdsec-Appsec-Api-Key") != "key" ||
		c.header.Get("X-Crowdsec-Appsec-Http-Version") != "11" || c.header.Get("X-Crowdsec-Appsec-User-Agent") != "agent" ||
		c.header.Get("X-Hop") != "1" || c.header.Get("Connection") != "":
		t.Fatalf("forwarded headers %v", c.header)
	}

	// a body of unknown length, larger than the limit: AppSec gets one byte
	// more than the limit, the next handler the whole body
	r = httptest.NewRequest(http.MethodPost, "/", io.NopCloser(strings.NewReader("0123456789abcdef")))
	r.ContentLength = -1
	w, called, err = serve(h, r, "192.0.2.9")
	if c = <-calls; c.body != "0123456789a" || !called || err != nil || w.Body.String() != "0123456789abcdef" {
		t.Fatalf("large body: %q %v %v %q", c.body, called, err, w.Body.String())
	}

	// AppSec gets a JSON body without its byte order mark, unless too large
	for body, want := range map[string]string{"\ufeff[1]": "[1]", "\ufeff[1,2,34]": "\ufeff[1,2,34]"} {
		for _, ctype := range []string{"application/json", "a/x-json"} {
			r = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
			r.Header.Set("Content-Type", ctype)
			w, called, err = serve(h, r, "192.0.2.9")
			if c = <-calls; c.body != want || !called || err != nil || w.Body.String() != body {
				t.Errorf("%q: got %q %v %v %q", body, c.body, called, err, w.Body.String())
			}
		}
	}

	w, called, err = serve(h, httptest.NewRequest(http.MethodGet, "/ban", nil), "192.0.2.9")
	if <-calls; called || err != nil || w.Code != 418 {
		t.Fatalf("ban: %v %v %d", called, err, w.Code)
	}
	// the status is 200 by default, and cookies get the Secure attribute
	// over TLS only, once
	w, called, err = serve(h, httptest.NewRequest(http.MethodGet, "/challenge", nil), "192.0.2.9")
	if <-calls; called || err != nil || w.Code != 200 || w.Body.String() != "solve me" || w.Header().Get("X-Test") != "1" ||
		strings.Join(w.Header()["Set-Cookie"], "|") != "c=1|d=2; Path=/; secure" {
		t.Fatalf("challenge: %v %v %d %v", called, err, w.Code, w.Header())
	}
	// a request in absolute form, over TLS
	r = httptest.NewRequest(http.MethodGet, "https://site.example/challenge", nil)
	w, _, _ = serve(h, r, "192.0.2.9")
	if c = <-calls; c.header.Get("X-Crowdsec-Appsec-Uri") != "/challenge" || strings.Join(w.Header()["Set-Cookie"], "|") != "c=1; Secure|d=2; Path=/; secure" {
		t.Fatalf("challenge over TLS: %s %v", c.header.Get("X-Crowdsec-Appsec-Uri"), w.Header())
	}
	w, called, err = serve(h, httptest.NewRequest(http.MethodGet, "/reject", nil), "192.0.2.9")
	if <-calls; called || err != nil || w.Code != 403 {
		t.Fatalf("rejection without action: %v %v %d", called, err, w.Code)
	}
	var herr caddyhttp.HandlerError
	// a success without a verdict is a failure too
	for _, path := range []string{"/down", "/mute"} {
		w, called, err = serve(h, httptest.NewRequest(http.MethodGet, path, nil), "192.0.2.9")
		if <-calls; called || !errors.As(err, &herr) || herr.StatusCode != http.StatusServiceUnavailable || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s, fail closed: %v %v", path, called, err)
		}
	}
	a.AppSecFailOpen = true
	_, called, err = serve(h, httptest.NewRequest(http.MethodGet, "/down", nil), "192.0.2.9")
	if <-calls; !called || err != nil {
		t.Fatalf("fail open: %v %v", called, err)
	}

	// the challenge pages never reach the site, even through a path trick,
	// whether AppSec fails or doesn't serve them
	for path, status := range map[string]int{
		"/crowdsec-internal/challenge/down":          http.StatusServiceUnavailable,
		"/crowdsec-internal/challenge/submit":        http.StatusNotFound,
		"/x/../crowdsec-internal//challenge/fp.js":   http.StatusNotFound,
		"/crowdsec-internal/challenge-other/page.js": 0,
	} {
		_, called, err = serve(h, httptest.NewRequest(http.MethodGet, path, nil), "192.0.2.9")
		if <-calls; called != (status == 0) || status != 0 && (!errors.As(err, &herr) || herr.StatusCode != status) {
			t.Errorf("%s: %v %v", path, called, err)
		}
	}
	// nor once a captcha AppSec asks for is solved
	w = httptest.NewRecorder()
	a.captcha.grant(w, httptest.NewRequest(http.MethodGet, "/", nil), netip.MustParseAddr("192.0.2.9"))
	r = httptest.NewRequest(http.MethodGet, "/crowdsec-internal/challenge/captcha", nil)
	r.Header.Set("Cookie", w.Header().Get("Set-Cookie"))
	_, called, err = serve(h, r, "192.0.2.9")
	if <-calls; called || !errors.As(err, &herr) || herr.StatusCode != http.StatusNotFound {
		t.Fatalf("challenge page after a captcha: %v %v", called, err)
	}

	// a rejection without a verdict rejects, even when failing open
	w, called, err = serve(h, httptest.NewRequest(http.MethodGet, "/oversized", nil), "192.0.2.9")
	if <-calls; called || err != nil || w.Code != http.StatusForbidden {
		t.Fatalf("rejection without a verdict: %v %v %d", called, err, w.Code)
	}

	// without a client address, hard fails refuse the request
	a.EnableHardFails = true
	if _, called, err = serve(h, httptest.NewRequest(http.MethodGet, "/", nil), "@"); called || !errors.As(err, &herr) || herr.StatusCode != http.StatusServiceUnavailable || len(calls) != 0 {
		t.Fatalf("no client address: %v %v", called, err)
	}
}

// TestAppSecBody checks that every finite body is inspected, an upgrade
// header notwithstanding, and that the buffer follows the data received
// rather than the length announced.
func TestAppSecBody(t *testing.T) {
	c := &appsecClient{maxBody: 10 << 20}
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("x"))
	r.Header.Set("Upgrade", "websocket")
	r.ContentLength = 10 << 20
	if body, err := c.body(r); err != nil || string(body) != "x" || cap(body) > 8<<10 {
		t.Fatalf("got %q %v, capacity %d", body, err, cap(body))
	}
	if body, err := io.ReadAll(r.Body); err != nil || string(body) != "x" || r.Body.(*replay).buf != nil {
		t.Fatalf("the site gets %q %v, or the buffer is kept", body, err)
	}
	// only WebSockets skip the inspection, not the other CONNECT requests
	for _, tc := range []struct {
		major          int
		path, protocol string
		proto          string
		wantInspection bool
	}{
		{1, "/login", "", "HTTP/1.1", true},
		{2, "", "", "HTTP/2.0", true},
		{2, "/chat", "websocket", "HTTP/2.0", false},
		{2, "/login", "other", "HTTP/2.0", true},
		{3, "/chat", "", "websocket", false},
	} {
		r := httptest.NewRequest(http.MethodConnect, "/", strings.NewReader("q=evil"))
		r.ProtoMajor, r.Proto, r.URL.Path = tc.major, tc.proto, tc.path
		if tc.protocol != "" {
			r.Header.Set(":protocol", tc.protocol)
		}
		if body, err := c.body(r); err != nil || (body != nil) != tc.wantInspection {
			t.Errorf("%+v: got %q %v", tc, body, err)
		}
	}
}

// BenchmarkHandler measures an allowed request, the common case.
func BenchmarkHandler(b *testing.B) {
	a := testApp(b)
	h := &Handler{handler{app: a, captcha: a.captcha}}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "198.51.100.7:1234"
	r = caddyhttp.PrepareRequest(r, caddy.NewReplacer(), w, &caddyhttp.Server{})
	next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = h.ServeHTTP(w, r, next)
	}
}

// nopWriter discards a response without allocating.
type nopWriter struct{ h http.Header }

// Header returns the response headers.
func (w *nopWriter) Header() http.Header { return w.h }

// Write discards b.
func (w *nopWriter) Write(b []byte) (int, error) { return len(b), nil }

// WriteHeader does nothing.
func (w *nopWriter) WriteHeader(int) {}

// BenchmarkBan measures a banned request, with and without the ban page.
func BenchmarkBan(b *testing.B) {
	a := testApp(b)
	h := &Handler{handler{app: a, captcha: a.captcha}}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r = caddyhttp.PrepareRequest(r, caddy.NewReplacer(), httptest.NewRecorder(), &caddyhttp.Server{})
	next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })
	for _, bare := range []bool{false, true} {
		a.DisableBanPage = bare
		b.Run(fmt.Sprint("bare=", bare), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = h.ServeHTTP(&nopWriter{h: http.Header{}}, r, next)
			}
		})
	}
}

// FuzzParseIP checks that parseIP agrees with netip.ParseAddr.
func FuzzParseIP(f *testing.F) {
	for _, s := range []string{
		"1.2.3.4", "0.0.0.0", "255.255.255.255", "256.1.1.1", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.02.3.4", "1..3.4",
		".1.2.3", "1.2.3.", "", "1.2.3.4 ", "1.2.3.-4", "::1", "::ffff:1.2.3.4", "2001:db8::1", "fe80::1%eth0", "1.2.3.4:80",
		"1234.1.1.1", "999.1.1.1", "1.2.3.0004", "1234::1", "255::1", "25::", "1.2.3.256", "1.2.3.259", "260.1.1.1", "0.0.0.00",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		want, err := netip.ParseAddr(s)
		got, ok := parseIP(s)
		if ok != (err == nil) || ok && got != want.Unmap() {
			t.Errorf("%q: got %v %v, want %v %v", s, got, ok, want, err)
		}
	})
}

// TestAppSecInspected checks that AppSec gets the request as the site does,
// whichever way it's written, and that the site gets no forged header.
func TestAppSecInspected(t *testing.T) {
	calls := make(chan http.Header, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls <- r.Header
		answer(t, w, appsecResult{Action: "allow", Status: 200})
	}))
	defer srv.Close()
	a := testApp(t)
	var err error
	if a.appsec, err = newAppSecClient(srv.URL, "key", 10, time.Second); err != nil {
		t.Fatal(err)
	}
	h := &AppSec{handler{app: a, captcha: a.captcha}}
	for _, tc := range []struct{ request, header, want string }{
		{"GET /a?b#c HTTP/1.1\r\n", "X-Crowdsec-Appsec-Uri", "/a?b%23c"},
		{"GET //a:b/c?d HTTP/1.1\r\n", "X-Crowdsec-Appsec-Uri", "/%2Fa:b/c?d"},
		{"GET http://h//a?b#c HTTP/1.1\r\n", "X-Crowdsec-Appsec-Uri", "/%2Fa?b%23c"},
		{"GET http://h?a HTTP/1.1\r\n", "X-Crowdsec-Appsec-Uri", "/?a"},
		{"CONNECT h:80 HTTP/1.1\r\n", "X-Crowdsec-Appsec-Uri", "/"},
		{"GET / HTTP/1.1\r\n", "X-Crowdsec-Appsec-Host", "example.com"},
		{"GET / HTTP/1.1\r\nUser-Agent: a\r\nUser-Agent: b\r\n", "X-Crowdsec-Appsec-User-Agent", "a, b"},
		{"GET / HTTP/1.1\r\nX-Crowdsec-Appsec-Ip: 192.0.2.1\r\n", "X-Crowdsec-Appsec-Ip", "192.0.2.9"},
		{"post / HTTP/1.1\r\n", "X-Crowdsec-Appsec-Verb", "POST"},
		{"GET / HTTP/1.1\r\nConnection: X-Test\r\nX-Test: a\r\n", "X-Test", "a"},
		{"GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: a\r\n", "Upgrade", "a"},
		{"GET / HTTP/1.1\r\nConnection: \u00a0Cookie\r\nCookie: a\r\n", "Cookie", "a"},
		{"GET / HTTP/1.1\r\nConnection: coo\u212aie\r\nCookie: a\r\n", "Cookie", "a"},
		{"POST / HTTP/1.1\r\nContent-Length: 3\r\n", "Content-Type", "application/x-www-form-urlencoded"},
		{"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Type: a/b\r\n", "Content-Type", "a/b"},
		{"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Type: Application/JSON;a=B\r\n", "Content-Type", "application/json; Application/JSON;a=B"},
		{"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Type: Multipart/Form-Data; X=Y; boundary=\"a\"\r\n", "Content-Type", "multipart/form-data; X=Y; boundary=\"a\""},
		{"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Type: multipart/form-data; boundary=a; x=y\r\n", "Content-Type", "multipart/form-data; boundary=a; x=y"},
		{"GET / HTTP/1.1\r\nContent-Type: multipart/form-data\r\n", "Content-Type", "multipart/form-data"},
		{"POST / HTTP/1.1\r\nContent-Length: 11\r\nContent-Type: multipart/form-data; boundary=a\r\n", "Content-Type", "multipart/form-data; boundary=a"}, // cut
		{"POST / HTTP/1.1\r\n", "Content-Type", ""},
	} {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(tc.request + "Host: example.com\r\n\r\n--a--a\r\n---")))
		if err != nil {
			t.Fatalf("%q: %v", tc.request, err)
		}
		_, called, err := serve(h, r, "192.0.2.9")
		if !called || err != nil {
			t.Errorf("%q: %v %v", tc.request, called, err)
			continue
		}
		if got := strings.Join((<-calls)[tc.header], "|"); got != tc.want {
			t.Errorf("%q: got %s %q, want %q", tc.request, tc.header, got, tc.want)
		}
		if r.Header.Get("X-Crowdsec-Appsec-Ip") != "" {
			t.Errorf("%q: the site gets the forged header", tc.request)
		}
	}

	for ctype, want := range map[string]string{
		"\t Text/XML ":                                       "application/xml; Text/XML", // HTTP/2 keeps the blanks around a value, unlike HTTP/1
		"\t ":                                                "application/x-www-form-urlencoded",
		"a/urlencoded; a=B":                                  "application/x-www-form-urlencoded; a/urlencoded; a=B",
		" application/json;charset=UTF8 ":                    "application/json;charset=UTF8",
		"application/xml; a=urlencoded":                      "",
		"${jndi:a/json}":                                     "application/json; ${jndi:a/json}",
		"application/json;charset=UTF8":                      "application/json;charset=UTF8",
		"application/Vnd.api+json; a=b":                      "application/json; application/Vnd.api+json; a=b",
		"text/x-json":                                        "application/json; text/x-json",
		"Application/CSP-Report":                             "application/json; Application/CSP-Report",
		"text/plain; a=/json":                                "application/json; text/plain; a=/json",
		"text/plain; a=+json":                                "application/json; text/plain; a=+json",
		"application/soap+xml ; charset=utf-8":               "application/xml; application/soap+xml ; charset=utf-8",
		"application/vnd.openxmlformats-officedocument.a.b":  "application/vnd.openxmlformats-officedocument.a.b",
		"Multipart/Mixed; boundary=A":                        "multipart/form-data; boundary=A",
		`multipart/related; type="application/json"; b=c`:    `multipart/form-data; type="application/json"; b=c`,
		`text/plain; charset="iso-8859-15"; charset=cp1252`:  `text/plain; charset="iso-8859-15"; charset=cp1252`,
		"text/plain; charset='us-ascii', a/b; charset=gbk;c": "text/plain; charset='us-ascii', a/b; charset=gbk;c",
		"application/x-www-form-urlencoded; a=/json":         "",
		"application/x-www-form-urlencoded; a=+json":         "",
		"application/x-www-form-urlencoded, a/json":          "",
		"multipart/json; boundary=a":                         "multipart/form-data; boundary=a",
		"Multip\tart/form-data ; boundary=a":                 "multipart/form-data; boundary=a",
		"text/plain; Multipart; boundary=a":                  "multipart/form-data; Multipart; boundary=a",
		"text/plain; a=x-JSON":                               "application/json; text/plain; a=x-JSON",
		"text/plain; a=xml":                                  "text/plain; a=xml",
		"application/xml; a=json":                            "application/xml; a=json",
		"multipart/form-data; a=urlencoded":                  "",
		"text/plain; char set = utf-16":                      "",
		"multipart/urlencoded; boundary=a":                   "",
		"application/json+xml":                               "application/xml; application/json+xml",
		"text/plain; charset=utf-16":                         "",
		"text/plain; Charset=ibm037":                         "",
		"text/plain; charset=cp037":                          "",
		"text/plain; charset=cp1140":                         "",
		"text/plain; charset=cp932":                          "text/plain; charset=cp932",
		"text/plain; charset=utf-8; charset=base64":          "",
		"text/plain; charset*=''utf-8":                       "",
		"text/plain; charset=utf-8x":                         "",
		"text/plain; charset=xutf-8":                         "",
	} {
		if got, ok := contentType([]string{ctype}); ok != (want != "") || strings.Join(got, "|") != want {
			t.Errorf("%q: got %q %v", ctype, got, ok)
		}
	}

	// a WebSocket over HTTP/3 is a GET request for the site
	r := httptest.NewRequest(http.MethodConnect, "/", nil)
	r.Proto, r.ProtoMajor = "websocket", 3
	if _, _, err := serve(h, r, "192.0.2.9"); err != nil {
		t.Fatal(err)
	}
	if got := (<-calls).Get("X-Crowdsec-Appsec-Verb"); got != http.MethodGet {
		t.Errorf("WebSocket: got %s", got)
	}

	// refused, whatever would follow it reaching the site uninspected
	for _, proto := range []string{"HTTP/2.0", "HTTP/3.0", "connect-udp"} {
		r := httptest.NewRequest(http.MethodConnect, "/", nil)
		r.Proto, r.ProtoMajor = proto, 3
		var herr caddyhttp.HandlerError
		if w, called, err := serve(h, r, "192.0.2.9"); called || !errors.As(err, &herr) || herr.StatusCode != http.StatusBadRequest || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("CONNECT, %s: %v %v", proto, called, err)
		}
	}

	// refused, AppSec and the site not understanding them the same way
	for _, request := range []string{
		"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Type: a/b\r\nConnection: close, content-type",
		"GET x:%?a HTTP/1.1", "get / HTTP/1.1", "GET / HTTP/1.1\r\nContent-Type: a/b\r\nContent-Type: c/d",
		"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Type: a/b; charset=utf-16", "GET /?q=%2BAGU- HTTP/1.1\r\nContent-Type: a/b; charset=utf-7",
		"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Type: multipart/form-data; boundary=a",
	} {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(request + "\r\nHost: example.com\r\n\r\na=b")))
		if err != nil {
			t.Fatalf("%q: %v", request, err)
		}
		var herr caddyhttp.HandlerError
		if w, called, err := serve(h, r, "192.0.2.9"); called || !errors.As(err, &herr) || herr.StatusCode != http.StatusBadRequest || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%q: %v %v", request, called, err)
		}
	}
}

// TestAppSecPartial checks that a body AppSec didn't read isn't let through,
// while a connection closed after a small one tells nothing.
func TestAppSecPartial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Read") != "" {
			_, _ = io.Copy(io.Discard, r.Body)
		}
		if r.Header.Get("X-Close") != "" {
			w.Header().Set("Connection", "close")
		}
		answer(t, w, appsecResult{Action: "allow", Status: 200})
	}))
	defer srv.Close()
	a := testApp(t)
	var err error
	if a.appsec, err = newAppSecClient(srv.URL, "key", 1<<20, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		size   int
		header string
		want   bool
	}{{1 << 20, "X-Read", true}, {1 << 20, "X-Other", false}, {1 << 10, "X-Close", true}} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("a", tc.size)))
		r.Header.Set(tc.header, "1")
		if _, called, err := serve(&AppSec{handler{app: a, captcha: a.captcha}}, r, "192.0.2.9"); called != tc.want || called != (err == nil) {
			t.Errorf("%d bytes, %s: got %v %v", tc.size, tc.header, called, err)
		}
	}
}

// TestValidMethod checks that only the methods AppSec understands go through.
func TestValidMethod(t *testing.T) {
	for m, want := range map[string]bool{
		"GET": true, "post": true, "M-SEARCH": true, "A_1": true,
		"Get": false, " ": false, "GET ": false, "G T": false, "G/T": false, "\u00e9": false,
	} {
		if validMethod(m) != want {
			t.Errorf("%q: got %v", m, !want)
		}
	}
}

// TestValidBody checks the bodies let through by the encoding of their JSON.
func TestValidBody(t *testing.T) {
	ctype := func(s string) http.Header { return http.Header{"Content-Type": {s}} }
	for body, want := range map[string]bool{
		"{}": true, "\ufeff{}": true, "1": true, "[\"\x00\"]": true, "": true, "\x00": true,
		"\x1f\x8b\x08\x00\x00": true,                                                                                                                                  // gzip
		"\x00\x00\x00\x00\x00": true, "\x00\x00\x00\x00\x02{}": true, "\x00\x00\x00\x22\x02{\"": true, "\x01\x00\x00\x00\x02{}": true, "\x00\x00\x01\x00\x00{}": true, // gRPC
		"{\x00}\x00": false, "\"\x00a\x00\"\x00": false, "\x00{\x00}": false, "\xff\xfe{\x00}\x00": false, "\xfe\xff\x00{\x00}": false, // UTF-16
		"{\x00\x00\x00}\x00\x00\x00": false, "\x00\x00\x00{\x00\x00\x00}": false, "\xff\xfe\x00\x00{\x00\x00\x00}\x00\x00\x00": false, "\x00\x00\xfe\xff\x00\x00\x00{\x00\x00\x00}": false, // UTF-32
		"\x00\x00\x00[\x00\x01\xf6\x00\x00\x00\x00]": false,
	} {
		if validBody("application/json", ctype("a/json"), []byte(body)) != want {
			t.Errorf("%q: got %v", body, !want)
		}
		if !validBody("a/b", ctype("a/b"), []byte(body)) {
			t.Errorf("%q: refused in another type", body)
		}
	}
	for body, want := range map[string]bool{"<a/>": true, "\ufeff\r\n <a/>": true, " {}": false} {
		if validBody("application/xml; text/xml; a=/JSON", ctype("text/xml; a=/JSON"), []byte(body)) != want {
			t.Errorf("%q: got %v in XML", body, !want)
		}
		if !validBody("application/xml", ctype("application/xml"), []byte(body)) {
			t.Errorf("%q: refused in XML", body)
		}
	}
	if validBody("multipart/form-data; boundary=a", ctype("multipart/form-data; boundary=a"), []byte("a")) {
		t.Error("malformed form let through")
	}
}

// TestValidForm checks the forms let through by the names of their fields.
func TestValidForm(t *testing.T) {
	many := func(n int) (body string) {
		for i := range n {
			body += "&" + strconv.Itoa(i)
		}
		return body
	}
	for body, want := range map[string]bool{
		"": true, "a=1&b=2&a=3&&=&a": true, "a=1&b=A&A%=2&a%=3": false, "a=b&b=B": true, "%zz=1&%zz=2&%": true, "a%4&a%": true,
		"q=1&Q=2": false, "Q&q": false, "q=1&%51=2": false, "%71=1&Q=2": false, "a+b&a%20B": false, "a+b&a%20b": true, "\u212a&k": false,
		"%zz%41=1&%zz%61=2": false, "q%00%zz=1&%51%00%zz=": false, "%4%41&%4%61": false,
		many(10_000): true, many(10_002): false,
	} {
		if validBody("application/x-www-form-urlencoded", nil, []byte(body)) != want {
			t.Errorf("%.40q: got %v", body, !want)
		}
	}
}

// TestValidEncoding checks that the bodies AppSec parses can't be compressed,
// nor any other twice.
func TestValidEncoding(t *testing.T) {
	for _, tt := range []struct {
		encoding []string
		want     bool
	}{
		{nil, true},
		{[]string{""}, true},
		{[]string{"identity"}, true},
		{[]string{"Identity"}, true},
		{[]string{"gzip"}, false},
		{[]string{"deflate"}, false},
		{[]string{"br"}, false},
		{[]string{"identity, deflate"}, false},
		{[]string{"identity", "deflate"}, false},
		{[]string{"", "gzip"}, false},
	} {
		h := http.Header{"Content-Encoding": tt.encoding}
		h.Set("Content-Type", "multipart/form-data; boundary=a")
		for known, body := range map[string]string{
			"application/x-www-form-urlencoded": "a=1", "application/json": "{}", "application/xml": "<a/>", "multipart/form-data": "--a--",
		} {
			if validBody(known, h, []byte(body)) != tt.want {
				t.Errorf("%q: got %v in %s", tt.encoding, !tt.want, known)
			}
		}
		if once := !strings.Contains(strings.Join(tt.encoding, ","), ","); validBody("application/x-git-upload-pack-request", h, nil) != once {
			t.Errorf("%q: got %v in another type", tt.encoding, !once)
		}
	}
}

// TestValidMultipart checks the multipart bodies let through.
func TestValidMultipart(t *testing.T) {
	const field = "Content-Disposition: form-data; name=\"b\"\r\n\r\n"
	for body, want := range map[string]bool{
		"":    false,
		"a=b": false,
		"--a\r\n" + field + "1\r\n--a\r\n" + field + "2\r\n--a--\r\n": true,
		"\r\n--a\r\n" + field + "\r\n--a-- \r\n\r\n":                  true,
		"--a\r\n" + field + "1":                                       false,
		"--a\r\n" + field + "1\r\n--a--\r\n--a\r\n" + field + "2":     false,
		"--a--\r\n--a\r\n" + field + "1":                              false,
		"--a\r\n" + field + "1\n--a\r\n" + field + "2\r\n--a--":       false,
		"--a\n" + field + "1\r\n--a--":                                false,
		"--a\r\n" + field + "1\r\n--a \r\n" + field + "2\r\n--a--":    false,
		"--a\r\n" + field + "1\r\n--ab\r\n" + field + "2\r\n--a--":    false,
		"\r\n\r\n--a\r\n" + field + "1\r\n--a--":                      false,
		"-a\r\n" + field + "1\r\n--a--":                               false, // a field for Django
		"b--a\r\n" + field + "1\r\n--a--":                             false,
		"--a\r\n" + field + "--a\r\n" + field + "1\r\n--a--":          false, // the second is in the first for multiparty
		"--a\r\n--a\r\n" + field + "1\r\n--a--":                       false,
		"--a\r\n\r\n--a--":                                            false,
		"--a\r\n1\r\n--a--":                                           false,
	} {
		if validMultipart("multipart/form-data; boundary=a", []byte(body)) != want {
			t.Errorf("%q: got %v", body, !want)
		}
	}
	for _, ctype := range []string{
		"", " boundary=a", "; boundary=a; b", "; xboundary=a; boundary=b", "; boundary-x=a; boundary=b", `; x="boundary=a"; boundary=b`, `; boundary="a\"b"`,
		`; Boundary=a; x="boundary=b"`, `; x="boundary=a"; Boundary=a`, `; boundary=a; x="Boundary=b"`, "; boundary=a,b", "; boundary=a; boundary=b", "; boundary*=utf-8''a", " ; boundary=a;b", "; boundary=a ;b=c", `; boundary="a b"`, `; boundary="a,b"`, `; boundary="a;b"`, `; boundary=a; x="boundary=b"`, "; boundary=a; boundary*=b", "; boundary=a; Boundary*0=b", "; boundary=a\u00a0", "; boundary=a \u00a0", "; boundary=", `; boundary=""`,
	} {
		// that body suits any boundary: the type is what's refused
		_, params, _ := mime.ParseMediaType("multipart/form-data" + ctype)
		if validMultipart("multipart/form-data"+ctype, []byte("--"+params["boundary"]+"--")) {
			t.Errorf("%q: let through", ctype)
		}
	}
	for n, want := range map[int]bool{4096: true, 4097: false} {
		if validMultipart("multipart/form-data; boundary=a", []byte(strings.Repeat("--a\r\n"+field+"\r\n", n)+"--a--")) != want {
			t.Errorf("%d parts: got %v", n, !want)
		}
	}
	for _, ctype := range []string{" Multipart/Mixed ; boundary=a", " multipart/related;boundary=\"a\"; type=\"text/xml\" "} {
		if !validMultipart(ctype, []byte("--a--")) {
			t.Errorf("%q: refused", ctype)
		}
		if validMultipart(ctype, []byte("--a")) {
			t.Errorf("%q: another body let through", ctype)
		}
	}

	for headers, want := range map[string]bool{
		`content-disposition: form-data; name=b`: true, // Dart, .NET
		`Content-Disposition: form-data; name="b"; filename="é (1)'%22.txt"` + "\r\nContent-Type: image/jpeg": true, // browsers
		`Content-Disposition: form-data; name="b[c][]"; filename="C:\d\e\".txt"`:                              true, // curl
		`Content-Disposition: form-data; name="b"; filename=""`:                                               true,
		"Content-Type: text/plain\r\nContent-Transfer-Encoding: 8bit\r\nContent-Length: 1\r\n" +
			`Content-Disposition: form-data; name=b; filename=c.txt; filename*=utf-8''c.txt`: true, // .NET
		"Content-ID: <b>\r\nContent-Type: application/xop+xml; charset=UTF-8; type=\"text/xml\"\r\n" +
			"Content-Transfer-Encoding: Binary ": true, // SOAP
		`Content-Disposition: attachment; name="b"`:                                                         false, // PHP, Django
		`Content-Disposition: attachment; filename="b"`:                                                     true,
		"Content-Disposition: form-data; name=b; filename=c\r\nContent-Type: text/csv; charset=utf-16le":    true, // AppSec ignores the files
		"Content-Transfer-Encoding: base64\r\nContent-Disposition: form-data; name=b; filename=c":           true,
		"Content-Disposition: form-data; name=b\r\nContent-Type: text/plain; charset=utf-16le":              false, // busboy
		"Content-Disposition: form-data; name=b; filename=\"\"\r\nContent-Type: text/plain; charset=base64": false,
		"Content-Transfer-Encoding: BASE64\r\nContent-Disposition: form-data; name=b":                       false, // Django
		"Content-Disposition: form-data; name=b; filename=c\r\ncontent-disposition: form-data; name=b":      false, // Starlette
		`Content-Disposition: form-data; name="b"; FILENAME="c"`:                                            false,
		`Content-Disposition: form-data; name="b"; filename*=utf-8''c`:                                      false,
		`Content-Disposition: form-data; name=b; filename=c; filename*=UTF-8'en'%C3%A9`:                     true,
		"Content-Disposition: form-data; name=b; filename=c; filename*=utf-8''\u00a0":                       false,
		`Content-Disposition: form-data; name=b; filename=c; filename*=utf-8''`:                             false, // Django
		`Content-Disposition: form-data; name=b; filename=c;filename*=utf-8''d`:                             false, // formidable
		`Content-Disposition: form-data; name=b; filename="100%/.. "`:                                       true,
		`Content-Disposition: form-data; name=b; filename="/\"%5C.. "`:                                      false, // Rack, Tornado
		`Content-Disposition: form-data; name=b; filename=c; filename*=utf-8''%2f`:                          false,
		`Content-Disposition: form-data; name=b; filename={`:                                                false, // Werkzeug
		`Content-Disposition: form-data; name={; filename=b`:                                                false,
		`Content-Disposition: form-data; name='b'; c='; filename=d'`:                                        false,
		`Content-Disposition: form-data; name="b"; c="\\"; filename="d"`:                                    false,
		`Content-Disposition: form-data; name="b\\"; filename="d"`:                                          false,
		`Content-Disposition: form-data; name="b"; filename ="c"`:                                           false,
		`Content-Disposition: form-data; name=b'; filename=c'`:                                              false,
		"Content-Disposition: form-data; name=b\r\n c":                                                      false,
		"Content-Disposition: form-data; name=b\r":                                                          false,
		"Content-Disposition: form-data; name=b\r\nA: b\r":                                                  false,
		"Content-Disposition: form-data; name=b\r\nA: \x00":                                                 false,
		"Content-Disposition: form-data; name=b\r\nc":                                                       false,
		"Content-Disposition: form-data; name=b\r\n: c":                                                     false,
		"Content-Disposition: form-data; name=b\r\nContent-Transfer-Encoding: Quoted-Printable ":            false,
		"Content-Disposition: form-data; name=b\r\nA: " + strings.Repeat("b", 4<<10):                        false,
	} {
		if validPart([]byte(headers+"\r\n\r\nc")) != want {
			t.Errorf("%q: got %v", headers, !want)
		}
	}
}

// phpWord is php_ap_getword of PHP, reading s up to a separator outside of the
// quotes.
func phpWord(s string, stop byte) (word, rest string) {
	i := 0
	for ; i < len(s) && s[i] != stop; i++ {
		if q := s[i]; q == '"' || q == '\'' {
			for i++; i < len(s) && s[i] != q; i++ {
				if s[i] == '\\' && i+1 < len(s) && s[i+1] == q {
					i++
				}
			}
		}
	}
	i = min(i, len(s))
	return s[:i], strings.TrimLeft(s[i:], string(stop))
}

// FuzzValidMultipart checks that AppSec, which parses the type and the body as
// Go does, and PHP find the same boundary, parts and files in what is let
// through.
func FuzzValidMultipart(f *testing.F) {
	const ctype = "multipart/form-data"
	for _, s := range []string{
		"; boundary=a", `; boundary="a b" ; c=d`, "; charset=a; boundary=b ;", `; Boundary=a; x="boundary=b"`, `; x="boundary=a"; boundary=a`,
		"; boundary*=utf-8''a", `; boundary="a\"b"`, "; boundary-x=a; boundary=b", `; Boundary="xboundary=b"`, "; boundary=a,b", "; boundary=\ta",
	} {
		f.Add(s, "")
	}
	const field = "--a\r\nContent-Disposition: form-data; name=b\r\n\r\nc"
	for _, s := range []string{
		field + "\r\n" + field + "\r\n--a--\r\n", "\r\n" + field, field + "\r\n--a--\r\n" + field, field + "\n" + field, field + "\r\n--a \r\n", field + "--a",
		"--a\r\nContent-Disposition: form-data; name=\"b\"; filename=\"c\"; filename*=utf-8''c\r\nContent-Type: d\r\n\r\ne\r\n--a--",
		"--a\r\nContent-Transfer-Encoding: quoted-printable\r\nContent-Disposition: form-data; name='b'; filename='c'\r\n\r\n=e\r\n--a--",
	} {
		f.Add("; boundary=a", s)
	}
	f.Fuzz(func(t *testing.T, s, body string) {
		if strings.ContainsFunc(s, unicode.IsControl) || !validMultipart(ctype+s, []byte(body)) {
			return // the server refuses the control characters
		}
		_, params, err := mime.ParseMediaType(ctype + s)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		// rfc1867_post_handler, which looks for another case next
		_, php, _ := strings.Cut(s, "boundary")
		if _, php, _ = strings.Cut(php, "="); strings.HasPrefix(php, `"`) {
			php, _, _ = strings.Cut(php[1:], `"`)
		} else if i := strings.IndexAny(php, ",;"); i >= 0 {
			php = php[:i]
		}
		if want := params["boundary"]; php != want {
			t.Fatalf("%q: PHP finds %q, AppSec %q", s, php, want)
		}
		// each line made of the boundary starts a part for PHP
		phpParts, parts := 0, 0
		for line := range strings.SplitSeq(body, "\n") {
			if strings.TrimSuffix(line, "\r") == "--"+php {
				phpParts++
			}
		}
		for mr := multipart.NewReader(strings.NewReader(body), php); ; parts++ {
			p, err := mr.NextPart()
			if err != nil {
				break // AppSec still inspects the previous parts
			}
			if _, err := io.Copy(io.Discard, p); err != nil {
				t.Fatalf("%q: %v", body, err)
			}
			file := false
			for v := strings.TrimLeft(p.Header.Get("Content-Disposition"), " "); v != ""; {
				var pair string
				pair, v = phpWord(v, ';')
				v = strings.TrimLeft(v, " ")
				if key, _ := phpWord(pair, '='); strings.EqualFold(key, "filename") {
					file = true
				}
			}
			if p.FileName() != "" && !file {
				t.Errorf("%q: a file for AppSec, a field for PHP", body)
			}
		}
		if parts != phpParts {
			t.Errorf("%q: PHP finds %d parts, AppSec %d", body, phpParts, parts)
		}
	})
}

// FuzzTargetURI checks that AppSec, which parses the URI as a URL, finds the
// path and the query the site gets, for any target the server accepts.
func FuzzTargetURI(f *testing.F) {
	for _, s := range []string{"/", "*", "/a?b=c", "//a", "//a:b/c", "///", "//u@h/x", "/a#b?c#d", "/?#", "x:/y", "http://h//a:b?c#d", "/%2F", "//[::1", "/a?%zz"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, target string) {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader("GET " + target + " HTTP/1.1\r\nHost: h\r\n\r\n")))
		if err != nil || r.RequestURI == "" || r.URL.Opaque != "" { // the handler refuses the opaque ones
			return
		}
		uri := targetURI(r)
		for _, parse := range []func(string) (*url.URL, error){url.Parse, url.ParseRequestURI} {
			u, err := parse(uri)
			if err != nil {
				t.Fatalf("%q: %v", target, err)
			}
			if u.Host != "" || u.Fragment != "" || u.Path != "/"+strings.TrimPrefix(r.URL.Path, "/") || u.RawQuery != strings.ReplaceAll(r.URL.RawQuery, "#", "%23") {
				t.Fatalf("%q, sent as %q: got %+v", target, uri, u)
			}
		}
	})
}

// TestAppSecSolution checks that the solution of a captcha goes to the
// captcha when AppSec allows it, and not to the site.
func TestAppSecSolution(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		answer(t, w, appsecResult{Action: "allow", Status: 200})
	}))
	defer srv.Close()
	a := testApp(t)
	var err error
	if a.appsec, err = newAppSecClient(srv.URL, "key", 1<<10, time.Second); err != nil {
		t.Fatal(err)
	}
	h := &AppSec{handler{app: a, captcha: a.captcha}}
	form := a.captcha.cookie + "="
	for body, site := range map[string]bool{
		"a=b": true,
		// not served to this address, which would have its tokens verified
		form + "1&nonce=0": true, form + string(a.captcha.proof(ip1)) + "&nonce=0": true,
		form + string(a.captcha.proof(netip.MustParseAddr("192.0.2.9"))) + "&nonce=0": false,
	} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if _, called, err := serve(h, r, "192.0.2.9"); called != site || err != nil {
			t.Errorf("%s: %v %v", body, called, err)
		}
	}
	if !strings.HasSuffix(string(a.captcha.page[0]), `<input type="hidden" name="`+a.captcha.cookie+`" value="`) {
		t.Error("the page doesn't mark its form")
	}
}

// TestOverTLS checks that the scheme given by a proxy counts only when it's
// trusted.
func TestOverTLS(t *testing.T) {
	for trusted, want := range map[bool]bool{false: false, true: true} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("X-Forwarded-Proto", "https")
		r = caddyhttp.PrepareRequest(r, caddy.NewReplacer(), nil, &caddyhttp.Server{})
		caddyhttp.SetVar(r.Context(), caddyhttp.TrustedProxyVarKey, trusted)
		if got := overTLS(r); got != want {
			t.Errorf("trusted %v: got %v", trusted, got)
		}
	}
	if !overTLS(httptest.NewRequest(http.MethodGet, "https://example.com/", nil)) {
		t.Error("TLS not seen")
	}
}

// TestAppSecHeaders checks that AppSec over TLS inspects the requests having
// many headers, which an HTTP/2 transport would refuse to send.
func TestAppSecHeaders(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		answer(t, w, appsecResult{Action: "ban", Status: 403})
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	a := testApp(t)
	a.AppSecFailOpen = true
	var err error
	if a.appsec, err = newAppSecClient(srv.URL, "key", 10, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	a.appsec.rt.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header["A"] = make([]string, 40000)
	w, called, err := serve(&AppSec{handler{app: a, captcha: a.captcha}}, r, "192.0.2.9")
	if called || err != nil || w.Code != http.StatusForbidden {
		t.Fatalf("got %v %v %d", called, err, w.Code)
	}
}
