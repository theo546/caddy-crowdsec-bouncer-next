// SPDX-License-Identifier: AGPL-3.0-only

// Package crowdsec is a CrowdSec bouncer for Caddy: an app keeping the
// decisions of the CrowdSec Local API, HTTP handlers enforcing them and the
// AppSec component's verdicts, with captcha support, and an admin API.
// The layer4 package adds a matcher for the layer4 app.
package crowdsec

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	"go.uber.org/zap"
)

// init registers the modules, the Caddyfile directives and the command.
func init() {
	caddy.RegisterModule(new(App))
	caddy.RegisterModule(new(Handler))
	caddy.RegisterModule(new(AppSec))
	caddy.RegisterModule(new(adminAPI))
	httpcaddyfile.RegisterGlobalOption("crowdsec", parseApp)
	httpcaddyfile.RegisterHandlerDirective("crowdsec", parseHandler)
	httpcaddyfile.RegisterHandlerDirective("appsec", parseAppSec)
	// IP checks come first; AppSec after request_body and timeouts, so that
	// their limits apply while the body is read for inspection
	httpcaddyfile.RegisterDirectiveOrder("crowdsec", httpcaddyfile.Before, "header")
	httpcaddyfile.RegisterDirectiveOrder("appsec", httpcaddyfile.After, "timeouts")
	caddycmd.RegisterCommand(command)
}

const (
	// modulePath is the path of this module, to find its version.
	modulePath = "github.com/theo546/caddy-crowdsec-bouncer-next"
	// userAgentName identifies the bouncer to CrowdSec.
	userAgentName = "caddy-crowdsec-bouncer"
)

// version is the version of this module in the build.
var version = func() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == modulePath {
				return d.Version
			}
		}
	}
	return "devel"
}()

// App keeps the CrowdSec decisions, which the HTTP handlers and the layer4
// matcher check requests and connections against.
type App struct {
	// Disabled turns the bouncer off, the handlers and the matcher letting
	// everything through, so that a configuration can be shared by hosts
	// that don't run CrowdSec.
	Disabled bool `json:"disabled,omitempty"`
	// APIURL is the URL of the Local API, http://127.0.0.1:8080/ by default;
	// unix:///path dials a unix socket.
	APIURL string `json:"api_url,omitempty"`
	// APIKey is the bouncer key, given by cscli bouncers add.
	APIKey string `json:"api_key,omitempty"`
	// CertPath and KeyPath are a client certificate to authenticate with
	// instead of an API key; CACertPath verifies the Local API certificate.
	CertPath   string `json:"cert_path,omitempty"`
	KeyPath    string `json:"key_path,omitempty"`
	CACertPath string `json:"ca_cert_path,omitempty"`
	// TickerInterval is how often decisions are pulled, 10s by default, as
	// the official bouncers: a new decision applies within that time.
	TickerInterval caddy.Duration `json:"ticker_interval,omitempty"`
	// LAPITimeout bounds the Local API calls, 10s by default. The startup
	// pull, a full dump of the decisions, gets 6 times as much, a minute at
	// least.
	LAPITimeout caddy.Duration `json:"lapi_timeout,omitempty"`
	// EnableStreaming keeps the decisions in memory, which is the default.
	// When false, the bouncer works in live mode, querying the Local API for
	// the address of each request, the concurrent requests from an address
	// sharing a query.
	EnableStreaming *bool `json:"enable_streaming,omitempty"`
	// EnableHardFails makes the bouncer fail closed: Caddy doesn't start
	// before the first pull succeeds, and requests are refused when the
	// decisions can't be known.
	EnableHardFails bool `json:"enable_hard_fails,omitempty"`
	// EnableCaddyError returns blocks as errors, for handle_errors routes to
	// render, instead of writing the response. Keep these routes static: a
	// blocked client can flood them.
	EnableCaddyError bool `json:"enable_caddy_error,omitempty"`
	// DisableBanPage answers bans and throttles with their status alone,
	// without a page: the cheapest response, in CPU and bandwidth, against a
	// flood of blocked requests.
	DisableBanPage bool `json:"disable_ban_page,omitempty"`
	// EnableCaddyMetrics exposes the bouncer metrics at Caddy's metrics
	// endpoint.
	EnableCaddyMetrics bool `json:"enable_caddy_metrics,omitempty"`
	// MetricsInterval is how often usage metrics are sent to the Local API;
	// they aren't by default.
	MetricsInterval caddy.Duration `json:"metrics_interval,omitempty"`
	// AppSecURL is the URL of the AppSec component, which the appsec handler
	// needs.
	AppSecURL string `json:"appsec_url,omitempty"`
	// AppSecMaxBodySize is the size of the request bodies AppSec inspects,
	// 10 MiB by default. One more byte is sent from larger bodies, so that
	// AppSec applies its own body size policy if its limit is the same.
	AppSecMaxBodySize int64 `json:"appsec_max_body_bytes,omitempty"`
	// AppSecTimeout bounds the AppSec calls, 2s by default.
	AppSecTimeout caddy.Duration `json:"appsec_timeout,omitempty"`
	// AppSecFailOpen lets requests through when AppSec can't be reached,
	// instead of answering 503.
	AppSecFailOpen bool `json:"appsec_fail_open,omitempty"`
	// Captcha configures how captcha remediations are served.
	Captcha *Captcha `json:"captcha,omitempty"`

	key          sourceKey
	src          *source
	appsec       *appsecClient
	captcha      *captcha
	counting     bool
	originAppSec uint16
	logger       *zap.Logger
	// times of the last warnings, in Unix nanoseconds, one for each so that a
	// lasting failure doesn't hide the others
	warnedIP, warnedLAPI, warnedAppSec atomic.Int64
}

// CaddyModule returns the Caddy module information.
func (*App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "crowdsec", New: func() caddy.Module { return new(App) }}
}

// Provision sets the app up, sharing the decision source of the previous
// configuration if the Local API settings didn't change.
func (a *App) Provision(ctx caddy.Context) error {
	a.logger = ctx.Logger()
	if a.Disabled {
		return nil
	}
	repl := caddy.NewReplacer()
	for _, s := range []*string{&a.APIURL, &a.APIKey, &a.CertPath, &a.KeyPath, &a.CACertPath, &a.AppSecURL} {
		var err error
		if *s, err = repl.ReplaceOrErr(*s, true, true); err != nil {
			return fmt.Errorf("crowdsec: %w", err)
		}
	}
	if a.APIURL == "" {
		a.APIURL = "http://127.0.0.1:8080/"
	}
	if a.TickerInterval == 0 {
		a.TickerInterval = caddy.Duration(10 * time.Second)
	}
	if a.LAPITimeout == 0 {
		a.LAPITimeout = caddy.Duration(10 * time.Second)
	}
	if a.AppSecMaxBodySize == 0 {
		a.AppSecMaxBodySize = 10 << 20
	}
	if a.AppSecTimeout == 0 {
		a.AppSecTimeout = caddy.Duration(2 * time.Second)
	}
	switch {
	case a.APIKey == "" && a.CertPath == "":
		return errors.New("crowdsec needs an api_key, or a cert_path and key_path")
	case a.AppSecURL != "" && a.APIKey == "":
		return errors.New("crowdsec appsec_url needs an api_key, AppSec having no other authentication")
	case (a.CertPath == "") != (a.KeyPath == ""):
		return errors.New("crowdsec cert_path and key_path go together")
	case a.TickerInterval <= 0 || a.LAPITimeout <= 0 || a.AppSecTimeout <= 0 || a.MetricsInterval < 0:
		return errors.New("crowdsec durations must be positive")
	case a.AppSecMaxBodySize < 0:
		return errors.New("crowdsec appsec_max_body_bytes must be positive")
	}

	captchaCfg := Captcha{}
	if a.Captcha != nil {
		captchaCfg = *a.Captcha
	}
	var err error
	if captchaCfg, err = replaceCaptcha(repl, captchaCfg); err != nil {
		return err
	}
	if a.captcha, err = newCaptcha(captchaCfg, a.APIKey); err != nil {
		return err
	}
	if a.AppSecURL != "" {
		if a.appsec, err = newAppSecClient(a.AppSecURL, a.APIKey, a.AppSecMaxBodySize, time.Duration(a.AppSecTimeout)); err != nil {
			return fmt.Errorf("crowdsec appsec_url: %w", err)
		}
	}

	a.key = sourceKey{
		url: a.APIURL, key: a.APIKey, cert: a.CertPath, certKey: a.KeyPath, ca: a.CACertPath,
		ticker: time.Duration(a.TickerInterval), timeout: time.Duration(a.LAPITimeout), metrics: time.Duration(a.MetricsInterval),
		live: a.EnableStreaming != nil && !*a.EnableStreaming,
	}
	v, _, err := sources.LoadOrNew(a.key, func() (caddy.Destructor, error) {
		return newSource(a.key, userAgentName+"/"+version)
	})
	if err != nil {
		return fmt.Errorf("crowdsec: %w", err)
	}
	a.src = v.(*source)
	a.originAppSec = a.src.origins.id("appsec")
	a.counting = a.EnableCaddyMetrics || a.MetricsInterval > 0
	if a.EnableCaddyMetrics {
		return ctx.GetMetricsRegistry().Register(collector{a})
	}
	return nil
}

// replaceCaptcha resolves the global placeholders of the captcha secrets,
// such as {env.*}. An empty or unknown one is an error: as is, a signing key
// would be a text anyone can guess.
func replaceCaptcha(repl *caddy.Replacer, c Captcha) (_ Captcha, err error) {
	for _, s := range []*string{&c.SiteKey, &c.SecretKey, &c.Endpoint, &c.SigningKey} {
		if *s, err = repl.ReplaceOrErr(*s, true, true); err != nil {
			return c, fmt.Errorf("captcha: %w", err)
		}
	}
	return c, nil
}

// Start starts pulling the decisions. With hard fails, it waits for the
// first pull, so that Caddy doesn't serve requests it can't check.
func (a *App) Start() error {
	if a.src == nil {
		return nil
	}
	a.src.start()
	if !a.EnableHardFails || a.src.live != nil {
		return nil
	}
	select {
	case <-a.src.ready:
		return nil
	case <-time.After(max(time.Minute, 6*a.key.timeout)):
		return errors.New("crowdsec decisions could not be pulled")
	}
}

// Stop does nothing: the decision source stops once no configuration uses
// it anymore, at cleanup.
func (a *App) Stop() error {
	return nil
}

// Cleanup releases the decision source and the AppSec connections.
func (a *App) Cleanup() error {
	if a.appsec != nil {
		a.appsec.rt.CloseIdleConnections()
	}
	if a.src == nil {
		return nil
	}
	_, err := sources.Delete(a.key)
	return err
}

// decide returns the decision to enforce for ip, which must be unmapped, if
// any. When decisions can't be known, the address is let through, unless
// hard fails are enabled.
func (a *App) decide(ip netip.Addr) (entry, bool, error) {
	if a.counting {
		a.src.stats.process(ip)
	}
	e, ok, err := a.src.decide(ip)
	switch {
	case err == nil:
		return e, ok && e.rank != rankAllow, nil
	case a.EnableHardFails:
		return entry{}, false, err
	}
	a.warn(&a.warnedLAPI, "crowdsec decisions unavailable, letting requests through", err)
	return entry{}, false, nil
}

// warn logs a failure letting requests through, at most every 10 seconds so
// as not to flood the logs while it lasts, warned being the time of its last
// warning.
func (a *App) warn(warned *atomic.Int64, msg string, err error) {
	now := time.Now().UnixNano()
	if last := warned.Load(); now-last >= int64(10*time.Second) && warned.CompareAndSwap(last, now) {
		a.logger.Warn(msg, zap.Error(err))
	}
}

// Check reports whether a connection from ip may go on, for the layer4
// matcher. No remediation can be served at that level, so any decision
// blocks.
func (a *App) Check(ip netip.Addr) (bool, error) {
	switch {
	case a.src == nil:
		return true, nil
	case !ip.IsValid() && a.EnableHardFails:
		return false, errNoClientIP
	case !ip.IsValid():
		a.warn(&a.warnedIP, "client address unknown, letting connections through", errNoClientIP)
		return true, nil
	}
	ip = ip.Unmap()
	e, block, err := a.decide(ip)
	if block && a.counting {
		a.src.stats.block(e.origin, e.kind, ip)
	}
	return !block && err == nil, err
}

// Interface guards.
var (
	_ caddy.App          = (*App)(nil)
	_ caddy.Provisioner  = (*App)(nil)
	_ caddy.CleanerUpper = (*App)(nil)
)
