// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// statusError is a non-2xx response from a CrowdSec component.
type statusError int

// Error returns the status as text.
func (e statusError) Error() string {
	return "unexpected status " + strconv.Itoa(int(e)) + " " + http.StatusText(int(e))
}

// dialer connects to the CrowdSec components.
var dialer = &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}

// endpoint parses a CrowdSec component URL. A unix:///path URL dials the
// unix socket at path, for components configured with listen_socket.
func endpoint(raw string) (*url.URL, func(context.Context, string, string) (net.Conn, error), error) {
	u, err := url.Parse(raw)
	if err != nil {
		// without the URL, which may hold a password
		var e *url.Error
		if errors.As(err, &e) {
			err = e.Err
		}
		return nil, nil, fmt.Errorf("invalid URL: %w", err)
	}
	switch u.Scheme {
	case "http", "https":
		if u.Host == "" {
			return nil, nil, fmt.Errorf("URL %q has no host", u.Redacted())
		}
		return u, dialer.DialContext, nil
	case "unix":
		path := u.Path
		return &url.URL{Scheme: "http", Host: "localhost"}, func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", path)
		}, nil
	default:
		return nil, nil, fmt.Errorf("URL scheme %q must be http, https or unix", u.Scheme)
	}
}

// transport returns a transport keeping enough idle connections for
// concurrent requests to the same host. The default of 2 per host would
// churn connections under load.
func transport(dial func(context.Context, string, string) (net.Conn, error)) *http.Transport {
	// not HTTP/2, whose transport refuses by itself the longest headers and
	// some of those of a connection: a client would make AppSec fail at will.
	// Its single connection, once dead, would also fail every query until TCP
	// gives it up, a quarter of an hour later at best
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Transport{
		DialContext:         dial,
		Protocols:           protocols,
		MaxIdleConnsPerHost: 1024,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
}

// lapiClient talks to the CrowdSec Local API.
type lapiClient struct {
	base   string // URL ending with a slash
	header http.Header
	client http.Client
	mtls   bool // authenticated with a client certificate
}

// newLAPIClient returns a client of the Local API at raw, authenticated with
// an API key or a client certificate.
func newLAPIClient(raw, key, cert, certKey, ca, ua string) (*lapiClient, error) {
	u, dial, err := endpoint(raw)
	if err != nil {
		return nil, err
	}
	rt := transport(dial)
	if cert != "" || ca != "" {
		// read for each connection, as these files may be renewed: once
		// expired, no decision would come anymore
		config := func() (*tls.Config, error) {
			c := new(tls.Config)
			if cert != "" {
				pair, err := tls.LoadX509KeyPair(cert, certKey)
				if err != nil {
					return nil, err
				}
				// not Certificates, which aren't sent if the Local API
				// doesn't announce their issuer
				c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
			}
			if ca != "" {
				pem, err := os.ReadFile(ca)
				if err != nil {
					return nil, err
				}
				c.RootCAs = x509.NewCertPool()
				if !c.RootCAs.AppendCertsFromPEM(pem) {
					return nil, fmt.Errorf("no certificate found in %s", ca)
				}
			}
			return c, nil
		}
		if _, err := config(); err != nil {
			return nil, err
		}
		rt.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := config()
			if err != nil {
				return nil, err
			}
			return (&tls.Dialer{NetDialer: dialer, Config: c}).DialContext(ctx, network, addr)
		}
	}
	header := http.Header{"User-Agent": {ua}}
	if key != "" {
		header["X-Api-Key"] = []string{key}
	}
	return &lapiClient{
		base:   strings.TrimSuffix(u.String(), "/") + "/",
		header: header,
		client: http.Client{
			Transport: rt,
			// redirections aren't followed: the API key would go along
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		mtls: cert != "",
	}, nil
}

// do sends a request and returns the response if its status is 2xx.
func (c *lapiClient) do(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	var conn net.Conn
	if c.mtls {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { conn = info.Conn }})
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = c.header.Clone()
	if body != nil {
		req.Header["Content-Type"] = []string{"application/json"}
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		if conn != nil && resp.StatusCode == http.StatusForbidden {
			// the certificate, renewed since, may have expired on this
			// connection, which the next requests would keep open for ever:
			// closed before drain gives it to one of them
			_ = conn.Close()
		}
		drain(resp)
		return nil, statusError(resp.StatusCode)
	}
	return resp, nil
}

// drain consumes and closes a response body, so the connection is reused.
func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}

// decision is a decision as sent by the Local API, without the fields this
// bouncer doesn't use.
type decision struct {
	Duration string `json:"duration"`
	Origin   string `json:"origin"`
	Scope    string `json:"scope"`
	Type     string `json:"type"`
	Value    string `json:"value"`
}

// parse converts d to a prefix and an entry. It fails on the scopes an
// address can't be matched against, and on invalid values.
func (d *decision) parse(origins, kinds *names, now time.Time) (_ prefix, _ entry, alias string, err error) {
	if !strings.EqualFold(d.Scope, "ip") && !strings.EqualFold(d.Scope, "range") {
		return prefix{}, entry{}, "", fmt.Errorf("unsupported scope %q", d.Scope)
	}
	addr, length, isRange := strings.Cut(d.Value, "/")
	a, err := netip.ParseAddr(addr)
	bits := a.BitLen()
	if isRange && err == nil {
		// not netip.ParsePrefix, which refuses 10.0.0.0/08, unlike the Local API
		bits, err = strconv.Atoi(length)
	}
	p := netip.PrefixFrom(a, bits)
	if err != nil || !p.IsValid() {
		return prefix{}, entry{}, "", fmt.Errorf("invalid value %q", d.Value)
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	// the Local API tells decisions apart by the text of their scope and
	// value: those on the same network but written otherwise, such as
	// 192.0.2.1 and 192.0.2.1/32, end separately
	scope, value := "Range", p.String()
	if p.IsSingleIP() {
		scope, value = "Ip", p.Addr().String()
	}
	if d.Scope != scope || d.Value != value {
		alias = d.Scope + " " + d.Value
	}
	// a decision without a valid duration is enforced until deleted; an expiry
	// is never 0, which means none in the table
	exp := uint32(math.MaxUint32)
	if dur, err := time.ParseDuration(d.Duration); err == nil {
		exp = uint32(min(max(now.Add(dur).Unix(), 1), math.MaxUint32))
	}
	return prefixOf(p), entry{
		exp:    exp,
		origin: origins.id(d.Origin),
		kind:   uint8(kinds.id(d.Type)),
		rank:   rankOf(d.Type),
	}, alias, nil
}

// errStreamFormat signals a decision stream that isn't the expected object.
var errStreamFormat = errors.New("malformed decision stream")

// stream reads a decision stream response, calling f for each decision of
// the "new" and "deleted" arrays as it's decoded, so a large startup dump is
// never held in memory at once. The order doesn't matter: the Local API only
// sends the longest decision of each value and type, which is either active
// or expired.
func stream(r io.Reader, f func(d *decision, deleted bool)) error {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil {
		return err
	} else if t != json.Delim('{') {
		return errStreamFormat
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := t.(string)
		if key != "new" && key != "deleted" {
			if err := dec.Decode(&json.RawMessage{}); err != nil {
				return err
			}
			continue
		}
		if t, err = dec.Token(); err != nil {
			return err
		}
		if t == nil {
			continue
		}
		if t != json.Delim('[') {
			return errStreamFormat
		}
		for dec.More() {
			var d decision
			if err := dec.Decode(&d); err != nil {
				return err
			}
			f(&d, key == "deleted")
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	// the end of the object: More is also false on a response cut here
	_, err := dec.Token()
	return err
}
