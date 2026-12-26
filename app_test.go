// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// TestProvision checks that the settings which would silently weaken the
// protection are refused when the configuration loads.
func TestProvision(t *testing.T) {
	t.Setenv("CROWDSEC_TEST_KEY", "key")
	for _, tc := range []struct{ app, handler, err string }{
		{`{"api_key":"{env.CROWDSEC_TEST_KEY}","appsec_url":"http://127.0.0.1:1"}`, `{"handler":"appsec"}`, ""},
		{`{"disabled":true}`, `{"handler":"appsec"}`, ""},
		{`{"api_key":"key"}`, `{"handler":"crowdsec"}`, ""},
		{`{"api_key":"key"}`, `{"handler":"appsec"}`, "appsec needs the appsec_url option"},
		{`{"api_key":"key","appsec_url":"{env.CROWDSEC_TEST_UNSET}"}`, `{"handler":"appsec"}`, "CROWDSEC_TEST_UNSET"},
		{`{"api_key":"key","captcha":{"signing_key":"{unknown.placeholder.longer.than.32.bytes}"}}`, `{"handler":"crowdsec"}`, "unknown.placeholder"},
		{`{"api_key":"key"}`, `{"handler":"crowdsec","captcha":{"signing_key":"{env.CROWDSEC_TEST_UNSET}"}}`, "CROWDSEC_TEST_UNSET"},
		{`{"cert_path":"c","key_path":"k","appsec_url":"http://127.0.0.1:1"}`, `{"handler":"appsec"}`, "appsec_url needs an api_key"},
		{`{"api_key":"key","appsec_max_body_bytes":-1}`, `{"handler":"crowdsec"}`, "appsec_max_body_bytes"},
		{`{"api_key":"key","api_url":"http://user:hunter2@:x"}`, `{"handler":"crowdsec"}`, "invalid URL"},
	} {
		var cfg caddy.Config
		if err := caddy.StrictUnmarshalJSON([]byte(`{"admin":{"disabled":true,"config":{"persist":false}},"apps":{"crowdsec":`+tc.app+
			`,"http":{"servers":{"test":{"automatic_https":{"disable":true},"listen":["127.0.0.1:0"],"routes":[{"handle":[`+tc.handler+`]}]}}}}}`), &cfg); err != nil {
			t.Fatal(err)
		}
		err := caddy.Validate(&cfg)
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err) || strings.Contains(err.Error(), "hunter2")) {
			t.Errorf("%s %s: got %v", tc.app, tc.handler, err)
		}
	}
}

// TestWarnings checks that each failure letting requests through is logged,
// once in a while, even when another one lasts.
func TestWarnings(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	a := testApp(t)
	a.logger, a.AppSecFailOpen = zap.New(core), true
	var err error
	if a.appsec, err = newAppSecClient("http://127.0.0.1:1", "key", 10, time.Second); err != nil {
		t.Fatal(err)
	}
	a.src.table.Store(nil)
	close(a.src.tried)
	h := handler{app: a, captcha: a.captcha}
	for range 2 {
		for _, remote := range []string{"@", "192.0.2.1"} {
			if _, called, err := serve(&Handler{h}, httptest.NewRequest(http.MethodGet, "/", nil), remote); !called || err != nil {
				t.Fatalf("%s: %v %v", remote, called, err)
			}
		}
		if _, called, err := serve(&AppSec{h}, httptest.NewRequest(http.MethodGet, "/", nil), "192.0.2.1"); !called || err != nil {
			t.Fatal(called, err)
		}
	}
	for _, want := range []string{"client address unknown", "crowdsec decisions unavailable", "appsec unavailable"} {
		if n := logs.FilterMessage(want + ", letting requests through").Len(); n != 1 {
			t.Errorf("%s: logged %d times, want once", want, n)
		}
	}
}
