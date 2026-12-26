// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestEndpoint checks the URLs of the CrowdSec components, whose errors must
// not hold their password.
func TestEndpoint(t *testing.T) {
	for raw, want := range map[string]string{
		"http://127.0.0.1:8080":     "http://127.0.0.1:8080",
		"unix:///run/crowdsec.sock": "http://localhost",
		"http://user:hunter2@:x":    "",
		"http://user:hunter2@a b":   "",
		"http://user:hunter2@":      "",
		"ftp://user:hunter2@host":   "",
	} {
		u, _, err := endpoint(raw)
		if want != "" {
			if err != nil || u.String() != want {
				t.Errorf("%s: got %v, %v", raw, u, err)
			}
		} else if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: got error %v", raw, err)
		}
	}
}

// TestCertificateRenewal checks that a client certificate and an authority
// renewed on disk are used without reloading the configuration, even once the
// Local API refuses the former on the connection in use.
func TestCertificateRenewal(t *testing.T) {
	dir := t.TempDir()
	cert, key, ca := filepath.Join(dir, "cert"), filepath.Join(dir, "key"), filepath.Join(dir, "ca")
	write := func(path, kind string, der []byte) {
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	issue := func(serial int64) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		write(cert, "CERTIFICATE", der)
		if der, err = x509.MarshalPKCS8PrivateKey(k); err != nil {
			t.Fatal(err)
		}
		write(key, "PRIVATE KEY", der)
	}
	var serial, expired atomic.Int64
	var refused sync.Map
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := r.TLS.PeerCertificates[0].SerialNumber.Int64()
		serial.Store(n)
		time.Sleep(time.Millisecond) // for requests to overlap
		if n == expired.Load() {
			// a port may serve again, for another certificate
			if _, twice := refused.LoadOrStore(fmt.Sprint(r.RemoteAddr, n), nil); twice {
				t.Error("connection used again once refused")
			}
			http.Error(w, "access forbidden", http.StatusForbidden)
		}
		if r.ProtoMajor != 1 {
			t.Errorf("got %s, want HTTP/1", r.Proto)
		}
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()

	issue(1)
	old, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, old, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := newLAPIClient(srv.URL, "", cert, key, ca, "test")
	if err != nil {
		t.Fatal(err)
	}
	get := func() error {
		resp, err := c.do(t.Context(), http.MethodGet, "", nil)
		if err == nil {
			drain(resp)
		}
		return err
	}
	if err := get(); !errors.As(err, new(x509.UnknownAuthorityError)) {
		t.Errorf("unknown authority: got error %v", err)
	}
	write(ca, "CERTIFICATE", srv.Certificate().Raw)
	for want := int64(1); want <= 3; want++ {
		issue(want)
		expired.Store(want - 1)
		var refusals atomic.Int64
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() {
				for range 20 {
					if err := get(); errors.Is(err, statusError(http.StatusForbidden)) {
						refusals.Add(1)
					} else if err != nil {
						t.Error(err)
					}
				}
			})
		}
		wg.Wait()
		if n := refusals.Load(); (n > 0) != (want > 1) || serial.Load() != want {
			t.Errorf("certificate %d: got %d refusals, then certificate %d", want, n, serial.Load())
		}
	}
	expired.Store(3)
	if err := get(); err == nil {
		t.Error("expired certificate accepted")
	}
	// back to the old one, then to none: no connection must be trusted
	for _, pem := range [][]byte{old, nil} {
		if err := os.WriteFile(ca, pem, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := get(); err == nil {
			t.Error("connected without the authority")
		}
	}
	if _, err := newLAPIClient(srv.URL, "", cert, key, ca, "test"); err == nil {
		t.Error("empty authority accepted")
	}
	if _, err := newLAPIClient(srv.URL, "", filepath.Join(dir, "none"), key, "", "test"); err == nil {
		t.Error("missing certificate accepted")
	}
}

// TestParseInvalid checks that the decisions which can't be enforced are
// refused, not taken for others.
func TestParseInvalid(t *testing.T) {
	for _, d := range []decision{
		{Scope: "Country", Value: "FR"},
		{Scope: "Ip", Value: ""},
		{Scope: "Ip", Value: "1.2.3"},
		{Scope: "Range", Value: "1.2.3.4/"},
		{Scope: "Range", Value: "1.2.3.4/33"},
		{Scope: "Range", Value: "1.2.3.4/-1"},
		{Scope: "Range", Value: "::/129"},
		{Scope: "Range", Value: "1.2.3.4/24/8"},
	} {
		if p, _, _, err := d.parse(newNames(1), newNames(1), time.Now()); err == nil {
			t.Errorf("%+v taken for %+v", d, p)
		}
	}
	// the Local API keeps scopes as they were pushed
	for _, d := range []decision{{Scope: "ip", Value: "1.2.3.4"}, {Scope: "Range", Value: "1.2.3.4"}, {Scope: "range", Value: "1.2.3.0/24"}} {
		if _, _, alias, err := d.parse(newNames(1), newNames(1), time.Now()); alias != d.Scope+" "+d.Value || err != nil {
			t.Errorf("%+v: got alias %q %v", d, alias, err)
		}
	}
	d := decision{Scope: "Ip", Value: "1.2.3.4", Duration: "-1000000h"}
	if _, e, _, err := d.parse(newNames(1), newNames(1), time.Now()); err != nil || e.exp != 1 {
		t.Errorf("ended before 1970: got %+v %v", e, err)
	}
}
