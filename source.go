// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
)

// sources holds the decision sources, shared by the configurations using the
// same Local API settings: a reload neither downloads the decisions again
// nor serves requests without them meanwhile.
var sources = caddy.NewUsagePool()

// sourceKey identifies a source; each field changes how decisions are fetched.
type sourceKey struct {
	url, key, cert, certKey, ca string
	ticker, timeout, metrics    time.Duration
	live                        bool
}

// generation counts the sources started and stopped. Two of them overlap while
// a configuration replaces another, or fails to: with the same API key, each
// gets decisions the other misses, and the one left then pulls them all again.
var generation atomic.Uint64

// errNotReady is returned in streaming mode when the first pull failed, until
// one succeeds.
var errNotReady = errors.New("crowdsec decisions not pulled yet")

// source keeps the decisions of a Local API up to date, by polling its
// decision stream, or by querying it on demand in live mode.
type source struct {
	key     sourceKey
	lapi    *lapiClient
	origins *names
	kinds   *names
	table   atomic.Pointer[table] // nil until the first pull, and in live mode
	live    *liveQueries
	w       writer
	// lastOK is the time of the last successful Local API call, in Unix
	// nanoseconds; failure is the status of the last call: 0 on success, the
	// HTTP status of a rejected call, or -1 for a transport error.
	lastOK  atomic.Int64
	failure atomic.Int64
	once    sync.Once
	ready   chan struct{} // closed after the first successful pull
	tried   chan struct{} // closed after the first pull, or its timeout
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	since   time.Time
	stats   stats
}

// log returns the default logger, which follows the current configuration,
// unlike a module logger: a source outlives the configuration creating it.
func (s *source) log() *zap.Logger {
	return caddy.Log().Named("crowdsec")
}

// newSource returns a source for the settings k, not started yet.
func newSource(k sourceKey, ua string) (*source, error) {
	c, err := newLAPIClient(k.url, k.key, k.cert, k.certKey, k.ca, ua)
	if err != nil {
		return nil, err
	}
	s := &source{
		key:     k,
		lapi:    c,
		origins: newNames(65535),
		kinds:   newNames(255),
		ready:   make(chan struct{}),
		tried:   make(chan struct{}),
	}
	if k.live {
		s.live = &liveQueries{src: s, slots: make(chan struct{}, liveSlots)}
		for i := range s.live.shards {
			s.live.shards[i].m = make(map[[16]byte]*liveCall)
		}
	}
	return s, nil
}

// start launches the background work, once for all the configurations
// sharing the source.
func (s *source) start() {
	s.once.Do(func() {
		var ctx context.Context
		ctx, s.cancel = context.WithCancel(context.Background())
		s.since = time.Now()
		generation.Add(1)
		if s.live == nil {
			s.wg.Go(func() { s.run(ctx) })
		}
		if s.key.metrics > 0 {
			s.wg.Go(func() { s.push(ctx) })
		}
	})
}

// Destruct stops the background work; it implements caddy.Destructor.
func (s *source) Destruct() error {
	// waits for a concurrent start, or prevents later ones
	s.once.Do(func() { close(s.tried) })
	if s.cancel != nil {
		s.cancel()
		s.wg.Wait()
		generation.Add(1)
	}
	s.lapi.client.CloseIdleConnections()
	return nil
}

// decide returns the strictest decision covering ip, which must be unmapped.
// Caddy may serve requests before the first pull ends, at startup and after a
// reload changing the settings: they wait for it.
func (s *source) decide(ip netip.Addr) (entry, bool, error) {
	if s.live != nil {
		return s.live.lookup(ip)
	}
	t := s.table.Load()
	if t == nil {
		if t = s.first(); t == nil {
			return entry{}, false, errNotReady
		}
	}
	e, ok := t.lookup(ip)
	return e, ok, nil
}

// first waits for the first pull, and returns the table, if any. The wait has
// its own bound: Caddy may be starting another app before this one, which may
// itself be waiting for an answer to a request.
func (s *source) first() *table {
	select {
	case <-s.tried:
	case <-time.After(s.key.timeout):
	}
	return s.table.Load()
}

// record tracks the outcome of a Local API call, for health checks.
func (s *source) record(err error) {
	var status statusError
	switch {
	case err == nil:
		s.lastOK.Store(time.Now().UnixNano())
		s.failure.Store(0)
	case errors.As(err, &status):
		s.failure.Store(int64(status))
	default:
		s.failure.Store(-1)
	}
}

// healthy reports whether the source works, or fails for a reason a restart
// can't fix. Only stale data with a rejected request (a 4xx status, like a
// revoked API key) is unhealthy: an unreachable or failing Local API isn't,
// so that a central outage doesn't get every bouncer restarted at once. Nor is
// a source holding decisions, still enforced, which a restart would lose: the
// Local API also answers with a 403 while its database fails.
func (s *source) healthy() bool {
	f := s.failure.Load()
	if s.table.Load() != nil || f < 400 || f >= 500 || f == http.StatusRequestTimeout || f == http.StatusTooManyRequests {
		return true
	}
	return time.Since(time.Unix(0, s.lastOK.Load())) < max(3*s.key.ticker, 30*time.Second)
}

// run polls the decision stream. After a failure, the next pull is a full
// one: the Local API may have moved the bouncer's cursor past a delta that
// never arrived.
func (s *source) run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	tried := time.AfterFunc(s.key.timeout, func() { close(s.tried) })
	startup, failures, seen := true, 0, generation.Load()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if g := generation.Load(); g != seen {
			startup, seen = true, g
		}
		err := s.pull(ctx, startup)
		s.record(err)
		if tried.Stop() { // true once, unless already closed
			close(s.tried)
		}
		switch {
		case err == nil:
			startup, failures = false, 0
			timer.Reset(s.key.ticker)
			continue
		case ctx.Err() != nil:
			return
		}
		startup = true
		failures++
		delay := backoff(failures, s.key.ticker)
		s.log().Error("pulling decisions failed", zap.Error(err), zap.Int("failures", failures), zap.Duration("retry_in", delay))
		timer.Reset(delay)
	}
}

// backoff returns the delay before the next try after n consecutive failures:
// doubling from a second up to ceiling, with jitter so that bouncers don't
// hit a recovering Local API all at once.
func backoff(n int, ceiling time.Duration) time.Duration {
	d := min(time.Second<<min(n-1, 16), ceiling)
	return d/2 + rand.N(d/2+1)
}

// pull applies a decision stream response. A startup pull returns every
// active decision and is a full dump, so it gets a larger time budget, and
// also prunes the expired decisions whose deletion may have been missed.
func (s *source) pull(ctx context.Context, startup bool) error {
	timeout, path := s.key.timeout, "v1/decisions/stream?startup=false"
	if startup {
		timeout, path = max(time.Minute, 6*timeout), "v1/decisions/stream?startup=true"
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := s.lapi.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	defer drain(resp)
	b := s.w.begin()
	added, deleted, invalid := 0, 0, 0
	err = stream(resp.Body, func(d *decision, del bool) {
		// from now, not from the start of a dump which may take a minute, or
		// the last decisions would end early
		p, e, alias, err := d.parse(s.origins, s.kinds, clock())
		switch {
		case err != nil:
			invalid++
		case del:
			deleted++
			b.del(p, e.kind, alias)
		default:
			added++
			b.add(p, e, alias)
		}
	})
	if err != nil {
		return err
	}
	if startup {
		b.prune(unixNow())
	}
	s.table.Store(b.commit())
	if invalid > 0 {
		s.log().Warn("decisions ignored, their scope or value being unsupported", zap.Int("invalid", invalid))
	}
	if added+deleted > 0 {
		s.log().Debug("decisions pulled", zap.Bool("startup", startup), zap.Int("added", added), zap.Int("deleted", deleted))
	}
	select {
	case <-s.ready:
	default:
		close(s.ready)
		s.log().Info("decisions ready")
	}
	return nil
}
