// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"strconv"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// parseApp parses the crowdsec global option:
//
//	crowdsec {
//		enabled <bool>
//		api_url <url>
//		api_key <key>
//		cert_path <path>
//		key_path <path>
//		ca_cert_path <path>
//		ticker_interval <duration>
//		lapi_timeout <duration>
//		disable_streaming
//		enable_hard_fails
//		enable_caddy_error
//		disable_ban_page
//		enable_caddy_metrics
//		metrics_interval <duration>
//		appsec_url <url>
//		appsec_max_body_bytes <bytes>
//		appsec_timeout <duration>
//		appsec_fail_open
//		captcha [<provider>] { ... }
//	}
func parseApp(d *caddyfile.Dispenser, prev any) (any, error) {
	a := new(App)
	strs := map[string]*string{
		"api_url": &a.APIURL, "api_key": &a.APIKey, "cert_path": &a.CertPath, "key_path": &a.KeyPath,
		"ca_cert_path": &a.CACertPath, "appsec_url": &a.AppSecURL,
	}
	durations := map[string]*caddy.Duration{
		"ticker_interval": &a.TickerInterval, "lapi_timeout": &a.LAPITimeout,
		"metrics_interval": &a.MetricsInterval, "appsec_timeout": &a.AppSecTimeout,
	}
	flags := map[string]*bool{
		"enable_hard_fails": &a.EnableHardFails, "enable_caddy_error": &a.EnableCaddyError,
		"disable_ban_page": &a.DisableBanPage, "enable_caddy_metrics": &a.EnableCaddyMetrics,
		"appsec_fail_open": &a.AppSecFailOpen,
	}
	d.Next()
	if prev != nil {
		// it would replace the first one, dropping its options
		return nil, d.Err("crowdsec already configured")
	}
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	for d.NextBlock(0) {
		k := d.Val()
		var err error
		switch {
		case strs[k] != nil:
			*strs[k], err = arg(d)
		case durations[k] != nil:
			*durations[k], err = durationArg(d)
		case flags[k] != nil:
			*flags[k], err = true, noArg(d)
		case k == "disable_streaming":
			a.EnableStreaming, err = new(bool), noArg(d)
		case k == "enabled":
			var v string
			if v, err = arg(d); err == nil {
				var on bool
				on, err = strconv.ParseBool(v)
				a.Disabled = !on
				err = wrap(d, err)
			}
		case k == "appsec_max_body_bytes":
			var v string
			if v, err = arg(d); err == nil {
				a.AppSecMaxBodySize, err = strconv.ParseInt(v, 10, 64)
				err = wrap(d, err)
			}
		case k == "captcha":
			a.Captcha, err = parseCaptcha(d)
		default:
			return nil, d.Errf("unrecognized crowdsec option %q", k)
		}
		if err != nil {
			return nil, err
		}
	}
	return httpcaddyfile.App{Name: "crowdsec", Value: caddyconfig.JSON(a, nil)}, nil
}

// parseCaptcha parses a captcha block:
//
//	captcha [<provider>] {
//		provider <name>
//		site_key <key>
//		secret_key <key>
//		endpoint <url>
//		script_url <url>
//		widget_class <class>
//		response_field <field>
//		difficulty <bits>
//		grace_period <duration>
//		status_code <code>
//		template <path>
//		signing_key <key>
//	}
func parseCaptcha(d *caddyfile.Dispenser) (*Captcha, error) {
	c := new(Captcha)
	strs := map[string]*string{
		"provider": &c.Provider, "site_key": &c.SiteKey, "secret_key": &c.SecretKey, "endpoint": &c.Endpoint,
		"script_url": &c.ScriptURL, "widget_class": &c.WidgetClass, "response_field": &c.ResponseField, "template": &c.Template,
		"signing_key": &c.SigningKey,
	}
	ints := map[string]*int{"difficulty": &c.Difficulty, "status_code": &c.StatusCode}
	if d.NextArg() {
		c.Provider = d.Val()
	}
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		k := d.Val()
		var err error
		switch {
		case strs[k] != nil:
			*strs[k], err = arg(d)
		case ints[k] != nil:
			var v string
			if v, err = arg(d); err == nil {
				*ints[k], err = strconv.Atoi(v)
				err = wrap(d, err)
			}
		case k == "grace_period":
			c.GracePeriod, err = durationArg(d)
		default:
			return nil, d.Errf("unrecognized captcha option %q", k)
		}
		if err != nil {
			return nil, err
		}
	}
	return c, nil
}

// parseHandler parses the crowdsec directive:
//
//	crowdsec [<matcher>] {
//		captcha [<provider>] { ... }
//	}
func parseHandler(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	c, err := parseHandlerCaptcha(h.Dispenser)
	return &Handler{handler{Captcha: c}}, err
}

// parseAppSec parses the appsec directive, which has the same syntax.
func parseAppSec(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	c, err := parseHandlerCaptcha(h.Dispenser)
	return &AppSec{handler{Captcha: c}}, err
}

// parseHandlerCaptcha parses the block of a handler directive, which may
// only hold a captcha block.
func parseHandlerCaptcha(d *caddyfile.Dispenser) (c *Captcha, err error) {
	d.Next()
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	for d.NextBlock(0) {
		if d.Val() != "captcha" {
			return nil, d.Errf("unrecognized subdirective %q", d.Val())
		}
		if c, err = parseCaptcha(d); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// arg returns the single argument of the current directive.
func arg(d *caddyfile.Dispenser) (string, error) {
	if !d.NextArg() {
		return "", d.ArgErr()
	}
	v := d.Val()
	return v, noArg(d)
}

// noArg checks that the current directive has no argument.
func noArg(d *caddyfile.Dispenser) error {
	if d.NextArg() {
		return d.ArgErr()
	}
	return nil
}

// durationArg returns the single argument of the current directive, as a
// duration.
func durationArg(d *caddyfile.Dispenser) (caddy.Duration, error) {
	v, err := arg(d)
	if err != nil {
		return 0, err
	}
	dur, err := caddy.ParseDuration(v)
	return caddy.Duration(dur), wrap(d, err)
}

// wrap adds the location of the current token to err, if any.
func wrap(d *caddyfile.Dispenser, err error) error {
	if err != nil {
		return d.WrapErr(err)
	}
	return nil
}
