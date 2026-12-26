// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp/requestbody" // the directives TestOrder uses
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp/timeouts"
)

// TestParseApp checks the crowdsec global option, and its captcha block.
func TestParseApp(t *testing.T) {
	v, err := parseApp(caddyfile.NewTestDispenser(`crowdsec {
		enabled false
		api_url unix:///run/crowdsec.sock
		ticker_interval 2s
		disable_streaming
		disable_ban_page
		appsec_max_body_bytes 1024
		captcha turnstile {
			site_key site
			secret_key secret
			signing_key {env.SIGNING_KEY}
			difficulty 20
			grace_period 2h
		}
	}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(&App{
		Disabled:          true,
		APIURL:            "unix:///run/crowdsec.sock",
		TickerInterval:    caddy.Duration(2 * time.Second),
		EnableStreaming:   new(bool),
		DisableBanPage:    true,
		AppSecMaxBodySize: 1024,
		Captcha: &Captcha{
			Provider:    "turnstile",
			SiteKey:     "site",
			SecretKey:   "secret",
			SigningKey:  "{env.SIGNING_KEY}",
			Difficulty:  20,
			GracePeriod: caddy.Duration(2 * time.Hour),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := v.(httpcaddyfile.App).Value; string(got) != string(want) {
		t.Fatalf("got %s, want %s", got, want)
	}
	if _, err := parseApp(caddyfile.NewTestDispenser("crowdsec"), v); err == nil {
		t.Error("second block accepted")
	}
	for _, in := range []string{
		"crowdsec x",
		"crowdsec {\n\tunknown\n}",
		"crowdsec {\n\tapi_key\n}",
		"crowdsec {\n\tticker_interval soon\n}",
		"crowdsec {\n\tcaptcha pow {\n\t\tdifficulty hard\n\t}\n}",
	} {
		if _, err := parseApp(caddyfile.NewTestDispenser(in), nil); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

// TestParseHandler checks the captcha block of the directives.
func TestParseHandler(t *testing.T) {
	h, err := parseHandler(httpcaddyfile.Helper{Dispenser: caddyfile.NewTestDispenser("crowdsec {\n\tcaptcha altcha\n}")})
	if err != nil || h.(*Handler).Captcha.Provider != "altcha" {
		t.Fatalf("got %+v, %v", h, err)
	}
	if _, err := parseAppSec(httpcaddyfile.Helper{Dispenser: caddyfile.NewTestDispenser("appsec {\n\tlog\n}")}); err == nil {
		t.Fatal("unknown subdirective accepted")
	}
}

// TestOrder checks that the addresses are checked first, and that the limits
// of the body and of its duration apply while AppSec reads it.
func TestOrder(t *testing.T) {
	out, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(`http://example.com {
		respond ok
		appsec
		timeouts {
			read_timeout 10s
		}
		request_body {
			max_size 1MB
		}
		crowdsec
	}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	last := -1
	for _, name := range []string{"crowdsec", "request_body", "timeouts", "appsec", "static_response"} {
		i := bytes.Index(out, []byte(`"handler":"`+name+`"`))
		if i <= last {
			t.Fatalf("%s misplaced in %s", name, out)
		}
		last = i
	}
}
