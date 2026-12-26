// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// appsecClient forwards requests to the CrowdSec AppSec component.
type appsecClient struct {
	url     *url.URL
	key     []string
	maxBody int64
	timeout time.Duration
	rt      *http.Transport
	errors  atomic.Uint64
}

// appsecResult is the AppSec component's verdict. The user fields describe
// the response to serve for the challenge action.
type appsecResult struct {
	Headers map[string][]string `json:"user_headers"`
	Action  string              `json:"action"`
	Body    string              `json:"user_body_content"`
	Cookies []string            `json:"user_cookies"`
	Status  int                 `json:"http_status"`
}

// newAppSecClient returns a client of the AppSec component at raw.
func newAppSecClient(raw, key string, maxBody int64, timeout time.Duration) (*appsecClient, error) {
	u, dial, err := endpoint(raw)
	if err != nil {
		return nil, err
	}
	return &appsecClient{url: u, key: []string{key}, maxBody: maxBody, timeout: timeout, rt: transport(dial)}, nil
}

// Values of the HTTP version header, allocated once.
var (
	http10, http11, http20, http30 = []string{"10"}, []string{"11"}, []string{"20"}, []string{"30"}
)

// httpVersion returns the value of the HTTP version header for r.
func httpVersion(r *http.Request) []string {
	switch r.ProtoMajor {
	case 3:
		return http30
	case 2:
		return http20
	}
	if r.ProtoMinor == 0 {
		return http10
	}
	return http11
}

// contentType returns the Content-Type for AppSec to parse a body as the site
// does, v being the values of the request, one at most, or false when sites
// parse it in different ways. AppSec only knows the types below, some in lower
// case, while sites look for a part of them: Rails takes multipart/mixed for a
// form, Laravel any header with "/json" for JSON, formidable the words below
// anywhere, and @fastify/busboy ignores the blanks inside.
func contentType(v []string) ([]string, bool) {
	// HTTP/2 keeps the blanks around a value, which the site gets without
	s := strings.Trim(strings.Join(v, ""), " \t")
	if s == "" {
		// Caddy's FastCGI transport gives this type to PHP
		return []string{"application/x-www-form-urlencoded"}, true
	}
	name, _, _ := strings.Cut(s, ";")
	header := strings.ToLower(strings.Join(strings.Fields(s), ""))
	form, known := strings.Contains(header, "urlencoded"), ""
	switch {
	case strings.Contains(header, "multipart"):
		known = "multipart/form-data"
	case strings.HasSuffix(strings.ToLower(strings.TrimRight(name, " \t")), "xml"):
		known = "application/xml"
	case strings.Contains(header, "json") || strings.Contains(header, "csp-report"):
		known = "application/json"
	case form:
		form, known = false, "application/x-www-form-urlencoded"
	}
	switch {
	case form || !validCharset(header):
		return nil, false
	case strings.HasPrefix(name, known):
		return []string{s}, true
	case known == "multipart/form-data":
		return []string{known + s[len(name):]}, true
	}
	// the rules must also see the original, which may hold an attack
	return []string{known + "; " + s}, true
}

// charset matches the end of a charset parameter naming an extension of ASCII,
// as the code pages of Windows are, unlike cp037 or cp1140, in EBCDIC.
var charset = regexp.MustCompile(`^=["']?(?:utf-?8|(?:us-)?ascii|latin-?1|iso[-_]?8859-\d+|(?:windows-|cp)(?:125\d|874|93[26]|949|950)|koi8-[ru]|gb(?:k|2312|18030)|big5|euc-(?:jp|kr)|shift[-_]jis)["']?(?:[;,]|$)`)

// validCharset reports whether AppSec, which ignores the charset of a type, can
// read the one of ctype, in lower case and without blanks. Sites decode others
// hiding everything from it, such as UTF-16 or EBCDIC.
func validCharset(ctype string) bool {
	for _, set := range strings.Split(ctype, "charset")[1:] {
		if !charset.MatchString(set) {
			return false
		}
	}
	return true
}

// targetURI returns the target of r, in origin form as the rules expect it,
// even from a client sending the absolute form, as to a proxy. AppSec parses
// it as a URL, not as a request target: it would drop what follows a "#",
// which the site gets, and take what follows a leading "//" for a host, or
// fail. Escaping them leads to the same path and arguments.
func targetURI(r *http.Request) string {
	uri := r.RequestURI
	if !strings.HasPrefix(uri, "/") {
		if uri = r.URL.RequestURI(); !strings.HasPrefix(uri, "/") {
			uri = "/" + uri
		}
	}
	if strings.HasPrefix(uri, "//") {
		uri = "/%2F" + uri[2:]
	}
	return strings.ReplaceAll(uri, "#", "%23")
}

// check asks the AppSec component for its verdict on r, whose body, of the given
// type, was read by the body method.
func (c *appsecClient) check(r *http.Request, ip netip.Addr, body []byte, ctype []string) (*appsecResult, error) {
	orig, ok := r.Context().Value(caddyhttp.OriginalRequestCtxKey).(http.Request)
	if !ok {
		orig = *r
	}
	// header values share the client's slices, which no one modifies
	h := make(http.Header, len(r.Header)+8)
	for k, v := range r.Header {
		if forwardable(k) {
			h[k] = v
		} else if strings.HasPrefix(k, appsecPrefix) {
			// AppSec can't inspect it, so the site must not get it either
			delete(r.Header, k)
		}
	}
	if len(body) > 0 {
		h["Content-Type"] = ctype
		if int64(len(body)) <= c.maxBody && strings.HasPrefix(ctype[0], "application/json") {
			// .NET clients may send this mark, on which AppSec gives up. A larger
			// body must remain so for AppSec to drop it
			body = bytes.TrimPrefix(body, []byte("\ufeff"))
		}
	}
	// in upper case, as Caddy's FastCGI transport gives it to PHP
	method := strings.ToUpper(orig.Method)
	if websocket(r) {
		// what Caddy's reverse proxy turns it into for the site
		method = http.MethodGet
	}
	// the original request holds no Host; several User-Agent are joined as
	// FastCGI does, the transport sending the first one only
	v := &[5]string{ip.String(), targetURI(&orig), r.Host, method, strings.Join(r.Header["User-Agent"], ", ")}
	h["X-Crowdsec-Appsec-Ip"] = v[0:1:1]
	h["X-Crowdsec-Appsec-Uri"] = v[1:2:2]
	h["X-Crowdsec-Appsec-Host"] = v[2:3:3]
	h["X-Crowdsec-Appsec-Verb"] = v[3:4:4]
	h["X-Crowdsec-Appsec-User-Agent"] = v[4:5:5]
	h["X-Crowdsec-Appsec-Api-Key"] = c.key
	h["X-Crowdsec-Appsec-Http-Version"] = httpVersion(r)

	ctx, cancel := context.WithTimeout(r.Context(), c.timeout)
	defer cancel()
	req := (&http.Request{Method: http.MethodGet, URL: c.url, Host: c.url.Host, Header: h}).WithContext(ctx)
	if len(body) > 0 {
		req.Method, req.ContentLength = http.MethodPost, int64(len(body))
		req.Body = io.NopCloser(bytes.NewReader(body))
		// lets the transport retry on a stale keep-alive connection
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	resp, err := c.rt.RoundTrip(req)
	if err != nil {
		if r.Context().Err() != nil {
			return nil, errClientGone
		}
		c.errors.Add(1)
		return nil, err
	}
	defer drain(resp)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode >= 500 {
		c.errors.Add(1)
		return nil, statusError(resp.StatusCode)
	}
	res := new(appsecResult)
	if err := json.NewDecoder(resp.Body).Decode(res); err != nil {
		if resp.StatusCode/100 == 2 {
			c.errors.Add(1)
			return nil, err
		}
		// a rejection without a verdict, such as a 431 for an oversized
		// request, still rejects
		res = new(appsecResult)
	}
	if res.Action == "" {
		if resp.StatusCode/100 == 2 {
			// not AppSec, which always gives its action
			c.errors.Add(1)
			return nil, errNoVerdict
		}
		res.Action = "ban"
	}
	if res.Action == "allow" && resp.Close && len(body) > 64<<10 {
		// past its body_read_timeout, AppSec only inspects what it got, without
		// a word: but Go's server closes the connection when the body wasn't
		// read. On smaller ones, sent at once, it's rather a proxy closing it
		c.errors.Add(1)
		return nil, errPartial
	}
	return res, nil
}

// errPartial signals a body AppSec didn't read to its end.
var errPartial = errors.New("body only read in part")

// errNoVerdict signals an answer, from AppSec or a captcha provider, which
// tells nothing about the request.
var errNoVerdict = errors.New("no verdict in the answer")

// errClientGone signals a client that left before its request was checked.
var errClientGone = errors.New("client closed the request")

// body reads the request body for inspection, up to maxBody+1 bytes so that
// AppSec can tell an oversized body from a complete one, whatever the
// framing: a body of unknown length, as HTTP/2 and HTTP/3 allow, is read as
// well. The next handlers read the buffered part, then the rest. The body of a
// WebSocket over HTTP/2 or HTTP/3 is skipped, being a stream; an upgrade
// request over HTTP/1 has none.
func (c *appsecClient) body(r *http.Request) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody || websocket(r) {
		return nil, nil
	}
	limit := c.maxBody + 1
	// the buffer grows with the data received, from 4 KiB as the reader of
	// the connection: allocating the length the client announces would let
	// it reserve memory without sending anything
	var buf bytes.Buffer
	if r.ContentLength > 0 {
		buf.Grow(int(min(r.ContentLength, limit, 4<<10)) + bytes.MinRead)
	}
	if _, err := buf.ReadFrom(io.LimitReader(r.Body, limit)); err != nil {
		return nil, err
	}
	if buf.Len() > 0 {
		r.Body = &replay{r.Body, buf.Bytes()}
	}
	return buf.Bytes(), nil
}

// tunnel reports whether r is a CONNECT over HTTP/2 or HTTP/3, other than for a
// WebSocket: Caddy's reverse proxy writes its body to the site as is, without
// a length, and the site may find other requests there, never inspected.
func tunnel(r *http.Request) bool {
	return r.Method == http.MethodConnect && r.ProtoMajor >= 2 && !websocket(r)
}

// websocket reports whether r opens a WebSocket over HTTP/2 or HTTP/3.
func websocket(r *http.Request) bool {
	return r.Method == http.MethodConnect && r.ProtoMajor >= 2 && (r.Header.Get(":protocol") == "websocket" || r.Proto == "websocket")
}

// replay is a request body whose beginning was buffered.
type replay struct {
	rest io.ReadCloser
	buf  []byte
}

// Read reads the buffered part, then the rest.
func (b *replay) Read(p []byte) (int, error) {
	if len(b.buf) == 0 {
		return b.rest.Read(p)
	}
	n := copy(p, b.buf)
	if b.buf = b.buf[n:]; len(b.buf) == 0 {
		b.buf = nil // frees the memory, the response may last
	}
	return n, nil
}

// Close closes the original body.
func (b *replay) Close() error {
	return b.rest.Close()
}

// appsecPrefix starts the names of the headers meant for AppSec.
const appsecPrefix = "X-Crowdsec-Appsec-"

// forwardable reports whether a request header goes to AppSec: not the ones
// acting on the connection or written by the transport, nor the pseudo
// headers, nor AppSec headers the client forged. The other hop by hop ones
// do, those the Connection header names included: some handlers read them.
func forwardable(k string) bool {
	switch k {
	case "Connection", "Trailer", "Transfer-Encoding", "Content-Length":
		return false
	}
	return k != "" && k[0] != ':' && !strings.HasPrefix(k, appsecPrefix)
}
