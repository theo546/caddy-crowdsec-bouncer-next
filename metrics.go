// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
)

// stripes spreads the processed counters over cache lines, so that cores
// counting requests at the same time don't contend on a single one.
const stripes = 16

// counter is a stripe of a counter, alone on its cache line.
type counter struct {
	n atomic.Uint64
	_ [56]byte
}

// blockKey identifies a counter of blocked requests.
type blockKey struct {
	origin uint16
	kind   uint8
	v6     bool
}

// stats counts the requests, for the usage metrics sent to the Local API and
// for Caddy's metrics.
type stats struct {
	blocked   sync.Map // blockKey → *atomic.Uint64
	mu        sync.Mutex
	active    *table // table the counts below were computed for
	counts    map[blockKey]uint64
	processed [2][stripes]counter // by address family, then stripe
}

// family returns the index of the address family of ip: 0 for IPv4, 1 for
// IPv6.
func family(ip netip.Addr) int {
	if ip.Is6() {
		return 1
	}
	return 0
}

// process counts a request from ip.
func (s *stats) process(ip netip.Addr) {
	a := ip.As16()
	s.processed[family(ip)][a[15]%stripes].n.Add(1)
}

// block counts a request from ip blocked by a decision of the given origin
// and type.
func (s *stats) block(origin uint16, kind uint8, ip netip.Addr) {
	k := blockKey{origin, kind, ip.Is6()}
	c, ok := s.blocked.Load(k)
	if !ok {
		c, _ = s.blocked.LoadOrStore(k, new(atomic.Uint64))
	}
	c.(*atomic.Uint64).Add(1)
}

// processedCount returns the requests counted for an address family.
func (s *stats) processedCount(f int) (n uint64) {
	for i := range s.processed[f] {
		n += s.processed[f][i].n.Load()
	}
	return n
}

// activeCounts returns the number of active decisions by origin and family,
// computed once per table. The kind of the key is unused.
func (s *stats) activeCounts(t *table) map[blockKey]uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t != s.active {
		now := unixNow()
		s.active, s.counts = t, make(map[blockKey]uint64)
		t.all(func(e entry, v6 bool) {
			if e.exp > now {
				s.counts[blockKey{origin: e.origin, v6: v6}]++
			}
		})
	}
	return s.counts
}

// ipType returns the ip_type label of an address family.
func ipType(v6 bool) string {
	if v6 {
		return "ipv6"
	}
	return "ipv4"
}

// metricItem is a usage metric as expected by the Local API.
type metricItem struct {
	Name   string            `json:"name"`
	Value  float64           `json:"value"`
	Unit   string            `json:"unit"`
	Labels map[string]string `json:"labels"`
}

// push sends the usage metrics to the Local API every metrics interval.
// Counters are sent as deltas, which only advance when a push succeeds.
func (s *source) push(ctx context.Context) {
	t := time.NewTicker(s.key.metrics)
	defer t.Stop()
	last := s.since
	var sent [2]uint64
	sentBlocked := make(map[blockKey]uint64)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		var items []metricItem
		var cur [2]uint64
		for f := range cur {
			cur[f] = s.stats.processedCount(f)
			items = append(items, metricItem{"processed", float64(cur[f] - sent[f]), "request", map[string]string{"ip_type": ipType(f == 1)}})
		}
		curBlocked := make(map[blockKey]uint64)
		s.stats.blocked.Range(func(k, v any) bool {
			key, n := k.(blockKey), v.(*atomic.Uint64).Load()
			curBlocked[key] = n
			if d := n - sentBlocked[key]; d > 0 {
				items = append(items, metricItem{"dropped", float64(d), "request", map[string]string{
					"origin": s.origins.name(key.origin), "remediation": s.kinds.name(uint16(key.kind)), "ip_type": ipType(key.v6),
				}})
			}
			return true
		})
		if tb := s.table.Load(); tb != nil {
			for k, n := range s.stats.activeCounts(tb) {
				items = append(items, metricItem{"active_decisions", float64(n), "ip", map[string]string{"origin": s.origins.name(k.origin), "ip_type": ipType(k.v6)}})
			}
		}
		if err := s.send(ctx, now, last, items); err != nil {
			s.log().Warn("sending usage metrics failed", zap.Error(err))
			continue
		}
		last, sent, sentBlocked = now, cur, curBlocked
	}
}

// send posts usage metrics covering the window from last to now.
func (s *source) send(ctx context.Context, now, last time.Time, items []metricItem) error {
	type meta struct {
		Window int64 `json:"window_size_seconds"`
		Now    int64 `json:"utc_now_timestamp"`
	}
	type detailed struct {
		Meta  meta         `json:"meta"`
		Items []metricItem `json:"items"`
	}
	type component struct {
		Type     string     `json:"type"`
		Version  string     `json:"version"`
		Features []string   `json:"feature_flags"`
		Startup  int64      `json:"utc_startup_timestamp"`
		Metrics  []detailed `json:"metrics"`
	}
	body, err := json.Marshal(map[string][]component{"remediation_components": {{
		Type:     userAgentName,
		Version:  version,
		Features: []string{},
		Startup:  s.since.Unix(),
		Metrics:  []detailed{{meta{int64(now.Sub(last).Seconds()), now.Unix()}, items}},
	}}})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, s.key.timeout)
	defer cancel()
	resp, err := s.lapi.do(ctx, http.MethodPost, "v1/usage-metrics", body)
	if err != nil {
		return err
	}
	drain(resp)
	return nil
}

// Descriptions of the metrics exposed at Caddy's metrics endpoint.
var (
	descProcessed = prometheus.NewDesc("crowdsec_requests_processed_total", "Requests and connections checked against the CrowdSec decisions.", []string{"ip_type"}, nil)
	descBlocked   = prometheus.NewDesc("crowdsec_requests_blocked_total", "Requests and connections blocked.", []string{"origin", "remediation", "ip_type"}, nil)
	descActive    = prometheus.NewDesc("crowdsec_decisions_active", "Active decisions, by origin.", []string{"origin", "ip_type"}, nil)
	descLastOK    = prometheus.NewDesc("crowdsec_lapi_last_success_timestamp_seconds", "Time of the last successful call to the Local API.", nil, nil)
	descAppSecErr = prometheus.NewDesc("crowdsec_appsec_errors_total", "AppSec calls that failed.", nil, nil)
)

// collector exposes the counters at Caddy's metrics endpoint. Reading them
// at scrape time keeps the request path down to an atomic increment.
type collector struct{ a *App }

// Describe sends the descriptions of the metrics.
func (c collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descProcessed
	ch <- descBlocked
	ch <- descActive
	ch <- descLastOK
	ch <- descAppSecErr
}

// Collect sends the current values of the metrics.
func (c collector) Collect(ch chan<- prometheus.Metric) {
	s := c.a.src
	for f := range 2 {
		ch <- prometheus.MustNewConstMetric(descProcessed, prometheus.CounterValue, float64(s.stats.processedCount(f)), ipType(f == 1))
	}
	s.stats.blocked.Range(func(k, v any) bool {
		key := k.(blockKey)
		ch <- prometheus.MustNewConstMetric(descBlocked, prometheus.CounterValue, float64(v.(*atomic.Uint64).Load()),
			s.origins.name(key.origin), s.kinds.name(uint16(key.kind)), ipType(key.v6))
		return true
	})
	if t := s.table.Load(); t != nil {
		for k, n := range s.stats.activeCounts(t) {
			ch <- prometheus.MustNewConstMetric(descActive, prometheus.GaugeValue, float64(n), s.origins.name(k.origin), ipType(k.v6))
		}
	}
	ch <- prometheus.MustNewConstMetric(descLastOK, prometheus.GaugeValue, float64(s.lastOK.Load())/1e9)
	if c.a.appsec != nil {
		ch <- prometheus.MustNewConstMetric(descAppSecErr, prometheus.CounterValue, float64(c.a.appsec.errors.Load()))
	}
}
