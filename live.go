// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// liveShards splits the queries in flight, to reduce lock contention.
const liveShards = 64

// liveSlots bounds the queries in flight, so that a flood from many addresses
// queues here instead of overloading the Local API, whose failures would let
// every request through. Measured against a Local API on 4 cores, more slots
// lower the throughput; fewer gain little there, and would hold back larger
// ones.
const liveSlots = 64

// Errors returned in live mode, while the Local API fails or can't keep up.
var (
	errLAPIDown = errors.New("crowdsec local API failing")
	errLAPIBusy = errors.New("crowdsec local API busy")
)

// liveQueries queries the Local API in live mode. Answers aren't kept, each
// request getting a fresh one: only the concurrent requests from an address
// share a query, whose answer is as fresh. While the Local API doesn't answer,
// the requests are answered at once, a background query probing it every
// second, so that none waits for its timeout.
type liveQueries struct {
	src    *source
	slots  chan struct{}
	shards [liveShards]liveShard
	down   atomic.Int64 // Unix nanoseconds of the next probe, 0 if up
}

// liveShard is a part of the queries in flight, with its own lock.
type liveShard struct {
	mu sync.Mutex
	m  map[[16]byte]*liveCall
	_  [48]byte // keeps shards on separate cache lines
}

// liveCall is a query in flight. Its fields are set before ready is closed.
type liveCall struct {
	ready chan struct{}
	err   error
	e     entry
	found bool
}

// lookup returns the decision covering ip, from a new query or from the
// query in flight for the same address.
func (q *liveQueries) lookup(ip netip.Addr) (entry, bool, error) {
	if d := q.down.Load(); d != 0 {
		if now := time.Now().UnixNano(); now >= d && q.down.CompareAndSwap(d, now+int64(q.src.key.timeout)) {
			go q.probe(ip)
		}
		return entry{}, false, errLAPIDown
	}
	k := ip.As16()
	sh := &q.shards[k[15]%liveShards]
	sh.mu.Lock()
	c, inFlight := sh.m[k]
	if !inFlight {
		c = &liveCall{ready: make(chan struct{})}
		sh.m[k] = c
	}
	sh.mu.Unlock()
	if !inFlight {
		q.do(sh, k, c, ip)
		return c.e, c.found, c.err
	}
	// not the request's context: a client closing its side of the connection
	// cancels it, and would then escape its decision; the wait is bounded by
	// the timeouts of the query
	<-c.ready
	return c.e, c.found, c.err
}

// do runs the query c for ip, once a slot is free within the timeout. It
// doesn't use the request's context, whose cancellation would fail the
// waiting requests too. Waiting for a slot tells nothing about the Local
// API, so it's not recorded as a failure.
func (q *liveQueries) do(sh *liveShard, k [16]byte, c *liveCall, ip netip.Addr) {
	s := q.src
	select {
	case q.slots <- struct{}{}:
		// the timeout starts now: the time spent waiting for the slot would
		// otherwise fail the query, as if the Local API were down
		ctx, cancel := context.WithTimeout(context.Background(), s.key.timeout)
		c.e, c.found, c.err = s.query(ctx, ip)
		cancel()
		<-q.slots
		q.record(c.err)
	case <-time.After(s.key.timeout):
		c.err = errLAPIBusy
	}
	sh.mu.Lock()
	delete(sh.m, k)
	sh.mu.Unlock()
	close(c.ready)
}

// probe queries the Local API while it fails, to find whether it's back.
func (q *liveQueries) probe(ip netip.Addr) {
	ctx, cancel := context.WithTimeout(context.Background(), q.src.key.timeout)
	defer cancel()
	// the connections may be dead rather than the Local API: a new one tells
	q.src.lapi.client.CloseIdleConnections()
	_, _, err := q.src.query(ctx, ip)
	q.record(err)
}

// record tracks the outcome of a query: one without an answer delays the next
// one by a second, for all the requests.
func (q *liveQueries) record(err error) {
	q.src.record(err)
	var status statusError
	if err != nil && (!errors.As(err, &status) || status == http.StatusBadGateway || status == http.StatusGatewayTimeout) {
		// no answer, for a proxy in between too
		q.down.Store(time.Now().Add(time.Second).UnixNano())
	} else if q.down.Load() != 0 {
		// an error status is an answer, given at once: no request waits, and a
		// single failure must not leave the others undecided
		q.down.Store(0)
	}
}

// query asks the Local API for the decisions covering ip.
func (s *source) query(ctx context.Context, ip netip.Addr) (best entry, found bool, err error) {
	// without the zone of a link-local address, as on a layer4 connection,
	// which isn't valid in a query
	resp, err := s.lapi.do(ctx, http.MethodGet, "v1/decisions?ip="+ip.WithZone("").String(), nil)
	if err != nil {
		return entry{}, false, err
	}
	defer drain(resp)
	var ds []decision
	if err := json.NewDecoder(resp.Body).Decode(&ds); err != nil {
		return entry{}, false, err
	}
	now := clock()
	for i := range ds {
		if _, e, _, err := ds[i].parse(s.origins, s.kinds, now); err == nil && (!found || e.beats(best)) {
			best, found = e, true
		}
	}
	return best, found, nil
}
