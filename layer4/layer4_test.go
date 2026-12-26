// SPDX-License-Identifier: AGPL-3.0-only

package layer4

import (
	"net"
	"net/netip"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	l4 "github.com/mholt/caddy-l4/layer4"
	"go.uber.org/zap"

	crowdsec "github.com/theo546/caddy-crowdsec-bouncer-next"
)

// TestRemoteIP checks the client addresses taken from connections. IPv4
// addresses may stay mapped, the app unmapping them.
func TestRemoteIP(t *testing.T) {
	for a, want := range map[net.Addr]string{
		&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}:   "::ffff:192.0.2.1",
		&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1}: "2001:db8::1",
		&net.IPAddr{IP: net.ParseIP("192.0.2.1")}:             "invalid IP",
	} {
		if got := remoteIP(a).String(); got != want {
			t.Errorf("%v: got %s", a, got)
		}
	}
}

// TestMatch checks that the matcher lets connections through when the app
// has no decision source, and keeps its verdict for an address.
func TestMatch(t *testing.T) {
	// an in-memory connection, with nothing to release
	c, _ := net.Pipe()
	cx := l4.WrapConnection(c, nil, zap.NewNop())
	m := &Matcher{app: new(crowdsec.App)}
	if ok, err := m.Match(cx); !ok || err != nil {
		t.Fatalf("got %v %v", ok, err)
	}
	for _, tc := range []struct {
		ip   netip.Addr
		want bool
	}{
		{netip.Addr{}, false},                    // the address of the pipe
		{netip.MustParseAddr("192.0.2.1"), true}, // another one, checked again
	} {
		cx.SetVar(verdictVar, verdict{ip: tc.ip})
		if ok, err := m.Match(cx); ok != tc.want || err != nil {
			t.Errorf("verdict kept for %v: got %v %v", tc.ip, ok, err)
		}
	}
}

// TestUnmarshalCaddyfile checks that the matcher takes no argument.
func TestUnmarshalCaddyfile(t *testing.T) {
	for in, ok := range map[string]bool{"crowdsec": true, "crowdsec x": false, "crowdsec {\n\tx\n}": false} {
		if err := new(Matcher).UnmarshalCaddyfile(caddyfile.NewTestDispenser(in)); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
}
