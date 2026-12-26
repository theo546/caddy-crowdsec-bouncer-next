// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// apply adds or deletes decisions given as value, type and duration, and
// returns the published table.
func apply(t testing.TB, w *writer, origins, kinds *names, deleted bool, ds ...[3]string) *table {
	t.Helper()
	b := w.begin()
	for _, d := range ds {
		scope := "Ip"
		if strings.Contains(d[0], "/") {
			scope = "Range"
		}
		p, e, alias, err := (&decision{Value: d[0], Type: d[1], Duration: d[2], Scope: scope, Origin: "test"}).parse(origins, kinds, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if deleted {
			b.del(p, e.kind, alias)
		} else {
			b.add(p, e, alias)
		}
	}
	return b.commit()
}

// TestTable checks the lookups, the precedence of decisions, their deletion
// and their pruning.
func TestTable(t *testing.T) {
	origins, kinds := newNames(65535), newNames(255)
	w := &writer{}
	tb := apply(t, w, origins, kinds, false,
		[3]string{"1.2.3.4", "ban", "1h"},
		[3]string{"10.0.0.0/8", "captcha", "1h"},
		[3]string{"10.1.0.0/16", "throttle", "1h"},
		[3]string{"2001:db8::/64", "ban", "1h"},
		[3]string{"::ffff:5.6.7.8", "ban", "1h"},
		[3]string{"9.9.9.9", "ban", "-1s"},
		[3]string{"10.1.2.3", "whitelist", "1h"},
	)
	check := func(tb *table, ip, want string) {
		t.Helper()
		e, ok := tb.lookup(netip.MustParseAddr(ip).Unmap())
		got := ""
		if ok {
			got = kinds.name(uint16(e.kind))
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", ip, got, want)
		}
	}
	check(tb, "1.2.3.4", "ban")
	check(tb, "1.2.3.5", "")
	check(tb, "10.200.0.1", "captcha")
	check(tb, "10.1.9.9", "throttle")
	check(tb, "10.1.2.3", "whitelist")
	check(tb, "2001:db8::1", "ban")
	check(tb, "2001:db8:0:1::1", "")
	check(tb, "5.6.7.8", "ban")
	check(tb, "::ffff:1.2.3.4", "ban")
	check(tb, "9.9.9.9", "")

	// two types on one address: the strictest applies until it's deleted
	old := tb
	tb = apply(t, w, origins, kinds, false, [3]string{"1.2.3.4", "captcha", "2h"})
	check(tb, "1.2.3.4", "ban")
	tb = apply(t, w, origins, kinds, true, [3]string{"1.2.3.4", "ban", "0s"})
	check(tb, "1.2.3.4", "captcha")
	check(old, "1.2.3.4", "ban") // published tables are immutable
	tb = apply(t, w, origins, kinds, true, [3]string{"1.2.3.4", "captcha", "0s"}, [3]string{"10.0.0.0/8", "ban", "0s"})
	check(tb, "1.2.3.4", "")
	check(tb, "10.200.0.1", "captcha") // a deletion of another type is ignored
	// the mapped address stays there, having an alias
	if len(w.cur.multi) != 1 {
		t.Errorf("multi not emptied: %v", w.cur.multi)
	}

	b := w.begin()
	b.prune(unixNow())
	tb = b.commit()
	if _, ok := tb.v4[32][0x09090909]; ok {
		t.Error("expired decision not pruned")
	}
	if len(tb.segs4) != 3 {
		t.Errorf("segments: %v", tb.segs4)
	}
}

// TestExpired checks that a decision hidden by a stricter one applies as soon
// as the latter expires, without waiting for a pull: on an address, written in
// two ways, and in nested ranges, either way.
func TestExpired(t *testing.T) {
	for _, tc := range []struct {
		decisions [][3]string
		ip, want  string
	}{
		{[][3]string{{"1.2.3.4", "ban", "-1s"}, {"1.2.3.4", "captcha", "1h"}}, "1.2.3.4", "captcha"},
		{[][3]string{{"1.2.3.4", "ban", "-1s"}, {"::ffff:1.2.3.4", "ban", "1h"}}, "1.2.3.4", "ban"},
		{[][3]string{{"1.2.3.4", "whitelist", "-1s"}, {"1.2.0.0/16", "ban", "1h"}}, "1.2.3.4", "ban"},
		{[][3]string{{"1.2.3.4", "captcha", "1h"}, {"1.2.0.0/16", "ban", "-1s"}}, "1.2.3.4", "captcha"},
		{[][3]string{{"10.0.0.0/16", "ban", "-1s"}, {"10.0.1.0/24", "captcha", "1h"}}, "10.0.1.1", "captcha"},
		{[][3]string{{"10.0.0.0/16", "captcha", "1h"}, {"10.0.1.0/24", "ban", "-1s"}}, "10.0.1.1", "captcha"},
		{[][3]string{{"10.0.0.0/16", "captcha", "1h"}, {"10.0.1.0/24", "ban", "2h"}}, "10.0.1.1", "ban"},
		{[][3]string{{"2001:db8::/64", "ban", "-1s"}, {"2001:db8::/64", "throttle", "1h"}, {"::/0", "captcha", "1h"}}, "2001:db8::1", "throttle"},
		{[][3]string{{"2001:db8::/64", "ban", "-1s"}, {"2001:db8::1", "captcha", "-1s"}}, "2001:db8::1", ""},
	} {
		origins, kinds := newNames(65535), newNames(255)
		got := ""
		if e, ok := apply(t, &writer{}, origins, kinds, false, tc.decisions...).lookup(netip.MustParseAddr(tc.ip)); ok {
			got = kinds.name(uint16(e.kind))
		}
		if got != tc.want {
			t.Errorf("%v: got %q", tc.decisions, got)
		}
	}
}

// TestFlattenEdges checks ranges ending at the last address.
func TestFlattenEdges(t *testing.T) {
	origins, kinds := newNames(65535), newNames(255)
	tb := apply(t, &writer{}, origins, kinds, false,
		[3]string{"::/0", "captcha", "1h"},
		[3]string{"ffff:ffff:ffff:ffff::/64", "ban", "1h"},
		[3]string{"0.0.0.0/0", "captcha", "1h"},
		[3]string{"255.255.255.0/24", "ban", "1h"},
	)
	for ip, want := range map[string]uint8{
		"::": rankCaptcha, "ffff:ffff:ffff:fffe::1": rankCaptcha, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": rankBan,
		"0.0.0.0": rankCaptcha, "255.255.254.255": rankCaptcha, "255.255.255.255": rankBan,
	} {
		if e, ok := tb.lookup(netip.MustParseAddr(ip)); !ok || e.rank != want {
			t.Errorf("%s: got %v %v", ip, e, ok)
		}
	}
	if len(tb.segs4) != 2 || len(tb.segs6) != 2 {
		t.Errorf("segments: %v %v", tb.segs4, tb.segs6)
	}
}

// TestLookupRandom checks lookups against a brute force search, with
// random nested ranges of every length, some having expired.
func TestLookupRandom(t *testing.T) {
	origins, kinds := newNames(65535), newNames(255)
	w := &writer{}
	types := []string{"ban", "captcha", "throttle", "whitelist"}
	random := func(v6 bool) netip.Addr {
		var b [16]byte
		for i := range b {
			b[i] = byte(rand.N(4)) // few values, so that ranges nest
		}
		if v6 {
			return netip.AddrFrom16(b)
		}
		return netip.AddrFrom4([4]byte(b[:4]))
	}
	type dec struct {
		p netip.Prefix
		e entry
	}
	var all []dec
	collect := func(tb *table, p prefix, n netip.Prefix, e entry) {
		all = append(all, dec{n, e})
		for _, a := range tb.multi[p] {
			all = append(all, dec{n, a.entry})
		}
	}
	for range 20 {
		ds := make([][3]string, 0, 50)
		for range 50 {
			a := random(rand.N(2) == 0)
			p := netip.PrefixFrom(a, rand.N(a.BitLen()+1)).Masked()
			ds = append(ds, [3]string{p.String(), types[rand.N(len(types))], strconv.Itoa(rand.N(100)-30) + "h"})
		}
		tb := apply(t, w, origins, kinds, false, ds...)
		all = all[:0]
		for l, m := range tb.v4 {
			for k, e := range m {
				collect(tb, prefix{lo: uint64(k), bits: uint8(l)}, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(k >> 24), byte(k >> 16), byte(k >> 8), byte(k)}), l), e)
			}
		}
		for l, m := range tb.v6 {
			for k, e := range m {
				var b [16]byte
				binary.BigEndian.PutUint64(b[:8], k[0])
				binary.BigEndian.PutUint64(b[8:], k[1])
				collect(tb, prefix{hi: k[0], lo: k[1], bits: uint8(l), v6: true}, netip.PrefixFrom(netip.AddrFrom16(b), l), e)
			}
		}
		for range 2000 {
			ip := random(rand.N(2) == 0)
			var want entry
			found := false
			for _, d := range all {
				if d.p.Contains(ip) && d.e.exp > unixNow() && (!found || d.e.beats(want)) {
					want, found = d.e, true
				}
			}
			got, ok := tb.lookup(ip)
			if ok != found || got.rank != want.rank || got.exp != want.exp {
				t.Fatalf("%s: got %v %v, want %v %v", ip, got, ok, want, found)
			}
		}
	}
}

// benchTable returns a table of n random IPv4 bans, and a few ranges.
func benchTable(b *testing.B, n int) (*table, []netip.Addr) {
	origins, kinds := newNames(65535), newNames(255)
	w := &writer{}
	ds := make([][3]string, 0, n)
	ips := make([]netip.Addr, 0, 1024)
	for range n {
		a := netip.AddrFrom4([4]byte{byte(rand.N(256)), byte(rand.N(256)), byte(rand.N(256)), byte(rand.N(256))})
		ds = append(ds, [3]string{a.String(), "ban", "4h"})
	}
	ds = append(ds, [3]string{"100.64.0.0/10", "ban", "4h"}, [3]string{"192.0.2.0/24", "captcha", "4h"})
	for range 1024 {
		ips = append(ips, netip.AddrFrom4([4]byte{byte(rand.N(256)), byte(rand.N(256)), byte(rand.N(256)), byte(rand.N(256))}))
	}
	return apply(b, w, origins, kinds, false, ds...), ips
}

// BenchmarkLookup measures lookups in a table of 200,000 decisions, from
// all the cores.
func BenchmarkLookup(b *testing.B) {
	tb, ips := benchTable(b, 200000)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			tb.lookup(ips[i&1023])
			i++
		}
	})
}

// TestSpelling checks that the decisions on a network written differently,
// which the Local API tells apart, end separately.
func TestSpelling(t *testing.T) {
	for _, tc := range [][3]string{
		{"192.0.2.7/32", "192.0.2.7", "192.0.2.7"},
		{"2001:DB8:0:0::7", "2001:db8::7", "2001:db8::7"},
		{"198.51.100.9/24", "198.51.100.0/24", "198.51.100.1"},
		{"10.0.0.0/08", "10.0.0.0/8", "10.1.2.3"},
	} {
		for _, first := range []int{0, 1} {
			origins, kinds := newNames(65535), newNames(255)
			w := &writer{}
			long, short, ip := tc[first], tc[1-first], netip.MustParseAddr(tc[2])
			apply(t, w, origins, kinds, false, [3]string{long, "ban", "24h"}, [3]string{short, "ban", "1s"})
			if _, ok := apply(t, w, origins, kinds, true, [3]string{short, "ban", "-1s"}).lookup(ip); !ok {
				t.Errorf("%s removed with %s", long, short)
			}
			if _, ok := apply(t, w, origins, kinds, true, [3]string{long, "ban", "-1s"}).lookup(ip); ok || len(w.cur.multi) != 0 {
				t.Errorf("%s not removed: %v", long, w.cur.multi)
			}
		}
	}
}

// TestAbort checks that a batch given up, as when a pull fails midway, leaves
// the decisions as they were.
func TestAbort(t *testing.T) {
	origins, kinds := newNames(65535), newNames(255)
	w := &writer{}
	apply(t, w, origins, kinds, false, [3]string{"1.2.3.4", "ban", "1h"}, [3]string{"1.2.3.4", "captcha", "2h"})
	b := w.begin()
	p := prefixOf(netip.MustParsePrefix("1.2.3.4/32"))
	b.del(p, uint8(kinds.id("ban")), "")
	b.del(p, uint8(kinds.id("captcha")), "")
	if len(w.cur.multi[p]) != 2 {
		t.Fatalf("got %v", w.cur.multi)
	}
	e, ok := apply(t, w, origins, kinds, true, [3]string{"1.2.3.4", "ban", "0s"}).lookup(netip.MustParseAddr("1.2.3.4"))
	if !ok || e.rank != rankCaptcha {
		t.Fatalf("got %+v %v", e, ok)
	}
}
