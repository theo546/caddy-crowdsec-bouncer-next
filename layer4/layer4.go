// SPDX-License-Identifier: AGPL-3.0-only

// Package layer4 adds the crowdsec matcher to the layer4 app.
package layer4

import (
	"net"
	"net/netip"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	l4 "github.com/mholt/caddy-l4/layer4"

	crowdsec "github.com/theo546/caddy-crowdsec-bouncer-next"
)

// init registers the matcher.
func init() {
	caddy.RegisterModule(new(Matcher))
}

// Matcher matches the connections from addresses CrowdSec has no decision
// for: routes using it only serve allowed clients.
type Matcher struct {
	app *crowdsec.App
}

// CaddyModule returns the Caddy module information.
func (*Matcher) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "layer4.matchers.crowdsec", New: func() caddy.Module { return new(Matcher) }}
}

// Provision sets the matcher up.
func (m *Matcher) Provision(ctx caddy.Context) error {
	v, err := ctx.App("crowdsec")
	if err != nil {
		return err
	}
	m.app = v.(*crowdsec.App)
	return nil
}

// verdictVar is the connection variable keeping the verdict.
const verdictVar = "crowdsec.verdict"

// verdict is the outcome of the check of an address.
type verdict struct {
	ip      netip.Addr
	allowed bool
}

// Match reports whether the client of cx is allowed. The layer4 app calls it
// each time the client sends some bytes, while another matcher of the set
// waits for more: the verdict is kept, for a query per connection in live
// mode, unless the proxy_protocol handler changes the address.
func (m *Matcher) Match(cx *l4.Connection) (bool, error) {
	ip := remoteIP(cx.RemoteAddr())
	if v, ok := cx.GetVar(verdictVar).(verdict); ok && v.ip == ip {
		return v.allowed, nil
	}
	allowed, err := m.app.Check(ip)
	if err == nil {
		cx.SetVar(verdictVar, verdict{ip, allowed})
	}
	return allowed, err
}

// remoteIP returns the address of a client, without formatting and parsing
// it for the TCP and UDP connections.
func remoteIP(a net.Addr) netip.Addr {
	switch a := a.(type) {
	case *net.TCPAddr:
		return a.AddrPort().Addr()
	case *net.UDPAddr:
		return a.AddrPort().Addr()
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap.Addr()
}

// UnmarshalCaddyfile parses the matcher, which takes no argument:
//
//	crowdsec
func (m *Matcher) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() || d.NextBlock(0) {
		return d.ArgErr()
	}
	return nil
}

// Interface guards.
var (
	_ l4.ConnMatcher        = (*Matcher)(nil)
	_ caddy.Provisioner     = (*Matcher)(nil)
	_ caddyfile.Unmarshaler = (*Matcher)(nil)
)
