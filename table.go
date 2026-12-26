// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"encoding/binary"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Remediation ranks, from the least to the most strict. When several
// decisions cover an address, the highest rank wins.
const (
	// rankCaptcha is the lowest enforcing rank because it can be solved.
	rankCaptcha uint8 = iota + 1
	// rankThrottle slows clients down, without blocking them for good.
	rankThrottle
	// rankBan also covers the decision types this bouncer doesn't know.
	rankBan
	// rankAllow is for allow and whitelist decisions, which an operator
	// creates on purpose, so they override everything else.
	rankAllow
)

// rankOf maps a decision type to its rank.
func rankOf(kind string) uint8 {
	switch kind {
	case "captcha":
		return rankCaptcha
	case "throttle":
		return rankThrottle
	case "allow", "whitelist":
		return rankAllow
	default:
		return rankBan
	}
}

// entry is a decision as stored in the table. It holds no pointer, so the
// maps holding it are never scanned by the garbage collector.
type entry struct {
	exp    uint32 // expiry, in Unix seconds
	origin uint16 // index in the origins names
	kind   uint8  // index in the kinds names
	rank   uint8
}

// beats reports whether e takes precedence over o: the strictest wins, then
// the longest lasting.
func (e entry) beats(o entry) bool {
	return e.rank > o.rank || e.rank == o.rank && e.exp > o.exp
}

// started is the origin of clock.
var started = time.Now()

// clock returns the current time, by the system clock at the start and the
// time elapsed since: a system clock set right later, as on a board without a
// battery, would otherwise end the decisions. The expiries of the captchas,
// checked by other instances and after a restart too, stay on the system clock.
func clock() time.Time {
	return started.Add(time.Since(started))
}

// unixNow returns the current time in Unix seconds, by clock.
func unixNow() uint32 {
	return uint32(clock().Unix())
}

// names interns decision origins and types, which are few and repeated a lot,
// so that entries can refer to them by index. Index 0 is the empty string,
// used if the table ever overflows. Names are kept in interfaces, ready to be
// set as Caddy variables without allocating.
type names struct {
	mu    sync.Mutex
	ids   map[string]uint16
	list  atomic.Pointer[[]any]
	limit int
}

// newNames returns names holding at most limit+1 entries.
func newNames(limit int) *names {
	n := &names{ids: map[string]uint16{"": 0}, limit: limit}
	n.list.Store(&[]any{""})
	return n
}

// id returns the index of s, interning it if needed.
func (n *names) id(s string) uint16 {
	n.mu.Lock()
	defer n.mu.Unlock()
	if i, ok := n.ids[s]; ok {
		return i
	}
	old := *n.list.Load()
	if len(old) > n.limit {
		return 0
	}
	i := uint16(len(old))
	n.ids[s] = i
	// copy on write, readers hold the previous slice without locking
	list := make([]any, len(old)+1)
	copy(list, old)
	list[i] = s
	n.list.Store(&list)
	return i
}

// value returns the name interned at index i.
func (n *names) value(i uint16) any {
	return (*n.list.Load())[i]
}

// name returns the name interned at index i, as a string.
func (n *names) name(i uint16) string {
	return n.value(i).(string)
}

// table is an immutable snapshot of the decisions. Readers load it
// atomically and never lock. Single addresses are looked up in a hash map;
// ranges, of any number of prefix lengths, are flattened into segments for a
// binary search, so that a lookup costs the same whatever the ranges.
type table struct {
	// v4 and v6 hold one map per prefix length, the source of the segments.
	v4 [33]map[uint32]entry
	v6 [129]map[[2]uint64]entry
	// segs4 and segs6 are the sorted disjoint segments covered by ranges.
	segs4, segs6 []segment
	// multi holds every decision of the prefixes covered by more than one
	// decision, or by one having an alias, which is rare; the maps only keep
	// the strictest.
	multi map[prefix][]aliased
}

// u128 is an address as a number; IPv4 addresses only use lo.
type u128 struct{ hi, lo uint64 }

// less reports whether a is lower than b.
func (a u128) less(b u128) bool {
	return a.hi < b.hi || a.hi == b.hi && a.lo < b.lo
}

// inc returns a+1.
func (a u128) inc() u128 {
	if a.lo == ^uint64(0) {
		return u128{a.hi + 1, 0}
	}
	return u128{a.hi, a.lo + 1}
}

// dec returns a-1.
func (a u128) dec() u128 {
	if a.lo == 0 {
		return u128{a.hi - 1, ^uint64(0)}
	}
	return u128{a.hi, a.lo - 1}
}

// segment is a range of addresses covered by the same ranges, e being the
// strictest of their decisions.
type segment struct {
	first, last u128
	e           entry
}

// find returns the entry of the segment holding a, if any.
func find(segs []segment, a u128) (entry, bool) {
	lo, hi := 0, len(segs)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if a.less(segs[m].first) {
			hi = m
		} else {
			lo = m + 1
		}
	}
	if lo == 0 || segs[lo-1].last.less(a) {
		return entry{}, false
	}
	return segs[lo-1].e, true
}

// flatten turns ranges, nested or disjoint as networks are, into sorted
// disjoint segments, each with the strictest decision covering it.
func flatten(rs []segment) []segment {
	slices.SortFunc(rs, func(a, b segment) int {
		switch {
		case a.first.less(b.first), a.first == b.first && b.last.less(a.last):
			return -1 // by address, the enclosing range first
		case a.first == b.first && a.last == b.last:
			return 0
		}
		return 1
	})
	out := make([]segment, 0, 2*len(rs))
	emit := func(first, last u128, e entry) {
		if !last.less(first) {
			out = append(out, segment{first, last, e})
		}
	}
	var open []segment // enclosing ranges, with the strictest decision so far
	var pos u128       // first address not emitted yet
	for _, r := range rs {
		for len(open) > 0 && open[len(open)-1].last.less(r.first) {
			top := open[len(open)-1]
			emit(pos, top.last, top.e)
			pos, open = top.last.inc(), open[:len(open)-1]
		}
		if len(open) > 0 {
			top := open[len(open)-1]
			if pos.less(r.first) {
				emit(pos, r.first.dec(), top.e)
			}
			if top.e.beats(r.e) {
				r.e = top.e
			}
		}
		pos, open = r.first, append(open, r)
	}
	for len(open) > 0 {
		top := open[len(open)-1]
		emit(pos, top.last, top.e)
		if top.last == (u128{^uint64(0), ^uint64(0)}) {
			break // the enclosing ranges end there too
		}
		pos, open = top.last.inc(), open[:len(open)-1]
	}
	return out
}

// mask6 returns the two halves of the IPv6 mask for a prefix length; Go
// shifts by 64 or more yield 0, which covers both edges.
func mask6(bits uint8) (hi, lo uint64) {
	return ^uint64(0) << (64 - min(bits, 64)), ^uint64(0) << (128 - max(bits, 64))
}

// lookup returns the strictest unexpired decision covering ip, which must be
// unmapped. The clock is only read when something matches.
func (t *table) lookup(ip netip.Addr) (entry, bool) {
	var e, r entry
	var ok, rok bool
	if ip.Is4() {
		a := ip.As4()
		u := binary.BigEndian.Uint32(a[:])
		e, ok = t.v4[32][u]
		r, rok = find(t.segs4, u128{lo: uint64(u)})
	} else {
		a := ip.As16()
		hi, lo := binary.BigEndian.Uint64(a[:8]), binary.BigEndian.Uint64(a[8:])
		e, ok = t.v6[128][[2]uint64{hi, lo}]
		r, rok = find(t.segs6, u128{hi, lo})
	}
	if !ok && !rok {
		return entry{}, false
	}
	if now := unixNow(); ok && e.exp <= now || rok && r.exp <= now {
		return t.search(ip, now)
	}
	if rok && (!ok || r.beats(e)) {
		return r, true
	}
	return e, ok
}

// search is a slower lookup, once a decision found has expired: until a pull
// removes it, it may hide others, less strict, of its network or of another.
func (t *table) search(ip netip.Addr, now uint32) (best entry, found bool) {
	for bits := range ip.BitLen() + 1 {
		n, _ := ip.Prefix(bits) // no error, the length being valid
		p := prefixOf(n)
		e, ok := t.get(p)
		if !ok {
			continue
		}
		list := t.multi[p]
		if list == nil {
			list = []aliased{{entry: e}}
		}
		for _, e := range list {
			if e.exp > now && (!found || e.beats(best)) {
				best, found = e.entry, true
			}
		}
	}
	return best, found
}

// get returns the entry of p.
func (t *table) get(p prefix) (entry, bool) {
	if p.v6 {
		e, ok := t.v6[p.bits][[2]uint64{p.hi, p.lo}]
		return e, ok
	}
	e, ok := t.v4[p.bits][uint32(p.lo)]
	return e, ok
}

// all calls f for every entry, with the address family.
func (t *table) all(f func(e entry, v6 bool)) {
	for _, m := range t.v4 {
		for _, e := range m {
			f(e, false)
		}
	}
	for _, m := range t.v6 {
		for _, e := range m {
			f(e, true)
		}
	}
}

// prefix identifies a decision's network. IPv4 networks only use lo.
type prefix struct {
	hi, lo uint64
	bits   uint8
	v6     bool
}

// prefixOf converts a masked, unmapped netip.Prefix.
func prefixOf(p netip.Prefix) prefix {
	a := p.Addr()
	if a.Is4() {
		b := a.As4()
		return prefix{lo: uint64(binary.BigEndian.Uint32(b[:])), bits: uint8(p.Bits())}
	}
	b := a.As16()
	return prefix{hi: binary.BigEndian.Uint64(b[:8]), lo: binary.BigEndian.Uint64(b[8:]), bits: uint8(p.Bits()), v6: true}
}

// writer owns the decisions on the poller side. It's not safe for concurrent
// use, the poller being its only user.
type writer struct {
	cur table
}

// aliased is a decision, with its scope and value if the Local API writes
// them otherwise than usual for its network: with its type, they identify it.
type aliased struct {
	entry
	alias string
}

// batch is a set of changes made on a copy of the current table; the maps
// are cloned the first time they're modified, the others are shared, as are
// the lists of multi, never modified.
type batch struct {
	w      *writer
	t      table
	own    bool // whether multi was cloned
	cloned [33 + 129]bool
}

// begin starts a batch of changes on the current table.
func (w *writer) begin() *batch {
	return &batch{w: w, t: w.cur}
}

// v4 returns the map of the IPv4 networks of a prefix length, cloning it
// the first time.
func (b *batch) v4(bits uint8) map[uint32]entry {
	if !b.cloned[bits] {
		b.cloned[bits] = true
		b.t.v4[bits] = cloneMap(b.t.v4[bits])
	}
	return b.t.v4[bits]
}

// v6 returns the map of the IPv6 networks of a prefix length, cloning it
// the first time.
func (b *batch) v6(bits uint8) map[[2]uint64]entry {
	if !b.cloned[33+int(bits)] {
		b.cloned[33+int(bits)] = true
		b.t.v6[bits] = cloneMap(b.t.v6[bits])
	}
	return b.t.v6[bits]
}

// cloneMap returns a copy of m, which may be nil.
func cloneMap[K comparable, V any](m map[K]V) map[K]V {
	if m == nil {
		return make(map[K]V)
	}
	return maps.Clone(m)
}

// put sets the entry of p.
func (b *batch) put(p prefix, e entry) {
	if p.v6 {
		b.v6(p.bits)[[2]uint64{p.hi, p.lo}] = e
	} else {
		b.v4(p.bits)[uint32(p.lo)] = e
	}
}

// remove deletes p.
func (b *batch) remove(p prefix) {
	if p.v6 {
		delete(b.v6(p.bits), [2]uint64{p.hi, p.lo})
	} else {
		delete(b.v4(p.bits), uint32(p.lo))
	}
}

// add records e for p, replacing the decision of the same type and alias.
func (b *batch) add(p prefix, e entry, alias string) {
	cur, ok := b.t.get(p)
	list, multi := b.t.multi[p]
	switch {
	case !multi && alias == "" && (!ok || cur.kind == e.kind):
		b.put(p, e)
		return
	case !multi && ok:
		list = []aliased{{entry: cur}}
	}
	list = append(without(list, e.kind, alias), aliased{e, alias})
	b.store(p, list)
}

// without returns a copy of list without the decision of a type and alias.
func without(list []aliased, kind uint8, alias string) []aliased {
	return slices.DeleteFunc(slices.Clone(list), func(a aliased) bool { return a.kind == kind && a.alias == alias })
}

// del removes the decision of the given type and alias for p.
func (b *batch) del(p prefix, kind uint8, alias string) {
	if list, multi := b.t.multi[p]; multi {
		b.store(p, without(list, kind, alias))
	} else if cur, ok := b.t.get(p); ok && cur.kind == kind && alias == "" {
		b.remove(p)
	}
}

// store sets the decisions of p, keeping the strictest in the table.
func (b *batch) store(p prefix, list []aliased) {
	if !b.own {
		b.own, b.t.multi = true, cloneMap(b.t.multi)
	}
	switch {
	case len(list) == 0:
		delete(b.t.multi, p)
		b.remove(p)
		return
	case len(list) == 1 && list[0].alias == "":
		delete(b.t.multi, p)
	default:
		b.t.multi[p] = list
	}
	b.put(p, strictest(list))
}

// strictest returns the decision of list taking precedence.
func strictest(list []aliased) entry {
	best := list[0].entry
	for _, e := range list[1:] {
		if e.beats(best) {
			best = e.entry
		}
	}
	return best
}

// prune removes the decisions expired at now, whose deletion may have been
// missed.
func (b *batch) prune(now uint32) {
	var expired []prefix
	for l, m := range b.t.v4 {
		for k, e := range m {
			if e.exp <= now {
				expired = append(expired, prefix{lo: uint64(k), bits: uint8(l)})
			}
		}
	}
	for l, m := range b.t.v6 {
		for k, e := range m {
			if e.exp <= now {
				expired = append(expired, prefix{hi: k[0], lo: k[1], bits: uint8(l), v6: true})
			}
		}
	}
	for _, p := range expired {
		b.store(p, slices.DeleteFunc(slices.Clone(b.t.multi[p]), func(a aliased) bool { return a.exp <= now }))
	}
}

// commit publishes the batch as the current table, flattening the ranges
// again if they changed.
func (b *batch) commit() *table {
	t := &b.t
	for l := range t.v4 {
		if len(t.v4[l]) == 0 {
			t.v4[l] = nil
		}
	}
	for l := range t.v6 {
		if len(t.v6[l]) == 0 {
			t.v6[l] = nil
		}
	}
	if slices.Contains(b.cloned[:32], true) {
		var rs []segment
		for l, m := range t.v4[:32] {
			size := uint64(1)<<(32-l) - 1
			for k, e := range m {
				rs = append(rs, segment{u128{lo: uint64(k)}, u128{lo: uint64(k) + size}, e})
			}
		}
		t.segs4 = flatten(rs)
	}
	if slices.Contains(b.cloned[33:33+128], true) {
		var rs []segment
		for l, m := range t.v6[:128] {
			mh, ml := mask6(uint8(l))
			for k, e := range m {
				rs = append(rs, segment{u128{k[0], k[1]}, u128{k[0] | ^mh, k[1] | ^ml}, e})
			}
		}
		t.segs6 = flatten(rs)
	}
	b.w.cur = *t
	return t
}
