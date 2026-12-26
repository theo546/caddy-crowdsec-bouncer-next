// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeLAPI serves the decision stream given by stream, and records the
// queries it gets.
func fakeLAPI(t *testing.T, stream func(startup bool) (int, string)) (srv *httptest.Server, startups, queries *atomic.Int32) {
	startups, queries = new(atomic.Int32), new(atomic.Int32)
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "key" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/v1/decisions/stream":
			startup := r.URL.Query().Get("startup") == "true"
			if startup {
				startups.Add(1)
			}
			code, body := stream(startup)
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		case "/v1/decisions":
			queries.Add(1)
			if r.URL.Query().Get("ip") == "1.2.3.4" {
				_, _ = w.Write([]byte(`[{"duration":"1h","origin":"cscli","scope":"Ip","type":"ban","value":"1.2.3.4"},{"duration":"2h","origin":"CAPI","scope":"Range","type":"captcha","value":"1.2.3.0/24"}]`))
				return
			}
			_, _ = w.Write([]byte("null"))
		case "/v1/usage-metrics":
			var v map[string]any
			if json.NewDecoder(r.Body).Decode(&v) != nil {
				w.WriteHeader(http.StatusBadRequest)
			}
			w.WriteHeader(http.StatusCreated)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, startups, queries
}

// TestStream checks the decoding of the decision stream.
func TestStream(t *testing.T) {
	var got []string
	err := stream(strings.NewReader(`{"new":[{"duration":"1h","origin":"cscli","scope":"Ip","type":"ban","value":"1.2.3.4","scenario":"x","id":1}],"extra":{"a":[1]},"deleted":null}`),
		func(d *decision, _ bool) { got = append(got, d.Value) })
	if err != nil || len(got) != 1 || got[0] != "1.2.3.4" {
		t.Fatalf("got %v, %v", got, err)
	}
	if err := stream(strings.NewReader(`[]`), nil); !errors.Is(err, errStreamFormat) {
		t.Fatalf("got %v", err)
	}
	// a response cut between two members isn't a complete one
	for _, s := range []string{`{`, `{"new":[]`, `{"new":[],"deleted":null`} {
		if err := stream(strings.NewReader(s), nil); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
}

// TestSourceStream checks the streaming mode: pulls, deletions, and the full
// pull after a failure.
func TestSourceStream(t *testing.T) {
	var calls atomic.Int32
	srv, startups, _ := fakeLAPI(t, func(_ bool) (int, string) {
		switch calls.Add(1) {
		case 1:
			return 200, `{"new":[{"duration":"1h","origin":"cscli","scope":"Ip","type":"ban","value":"1.2.3.4"},{"duration":"1h","origin":"x","scope":"Country","type":"ban","value":"FR"}],"deleted":[]}`
		case 2:
			return 500, ""
		case 3:
			return 200, `{"new":[{"duration":"1h","origin":"cscli","scope":"Ip","type":"captcha","value":"5.6.7.8"}],"deleted":[{"duration":"-1s","origin":"cscli","scope":"Ip","type":"ban","value":"1.2.3.4"}]}`
		default:
			return 200, `{"new":[],"deleted":[]}`
		}
	})
	s, err := newSource(sourceKey{url: srv.URL, key: "key", ticker: 10 * time.Millisecond, timeout: time.Second}, "test")
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(10*time.Millisecond, s.start)
	defer func() { _ = s.Destruct() }()
	if _, ok, _ := s.decide(netip.MustParseAddr("1.2.3.4")); !ok {
		t.Fatal("decision not applied, or not waited for")
	}
	// the failure delays the next pull by about a second
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if _, ok, _ := s.decide(netip.MustParseAddr("1.2.3.4")); ok {
		t.Fatal("deleted decision still applied")
	}
	if e, ok, _ := s.decide(netip.MustParseAddr("5.6.7.8")); !ok || e.rank != rankCaptcha {
		t.Fatal("new decision not applied")
	}
	if startups.Load() != 2 {
		t.Fatalf("%d startup pulls, want 2: the one after the failure must be full", startups.Load())
	}
	if !s.healthy() {
		t.Fatal("unhealthy")
	}
}

// TestSourceLive checks the live mode, which queries for each request, and
// the health with a rejected key.
func TestSourceLive(t *testing.T) {
	srv, _, queries := fakeLAPI(t, nil)
	s, err := newSource(sourceKey{url: srv.URL, key: "key", ticker: time.Minute, timeout: time.Second, live: true}, "test")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		e, ok, err := s.decide(netip.MustParseAddr("1.2.3.4"))
		if err != nil || !ok || e.rank != rankBan || s.origins.name(e.origin) != "cscli" {
			t.Fatalf("got %v %v %v", e, ok, err)
		}
		if _, ok, err := s.decide(netip.MustParseAddr("1.2.3.5")); ok || err != nil {
			t.Fatalf("got %v %v", ok, err)
		}
	}
	if queries.Load() != 4 {
		t.Fatalf("%d queries, want 4", queries.Load())
	}

	bad, err := newSource(sourceKey{url: srv.URL, key: "wrong", ticker: time.Minute, timeout: time.Second, live: true}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bad.decide(netip.MustParseAddr("1.2.3.4")); !errors.Is(err, statusError(http.StatusForbidden)) {
		t.Fatalf("got %v", err)
	}
	if bad.healthy() {
		t.Fatal("a rejected key must be unhealthy")
	}
	if bad.table.Store(&table{}); !bad.healthy() {
		t.Fatal("a restart would lose the decisions held")
	}
}

// TestLiveDown checks that while the Local API doesn't answer, requests are
// answered at once, a background query probing it every second, until it
// does, be it with an error.
func TestLiveDown(t *testing.T) {
	var hang, fail atomic.Bool
	hang.Store(true)
	fail.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hang.Load() {
			<-r.Context().Done()
			return
		}
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("null"))
	}))
	defer srv.Close()
	s, err := newSource(sourceKey{url: srv.URL, key: "key", ticker: time.Minute, timeout: 200 * time.Millisecond, live: true}, "test")
	if err != nil {
		t.Fatal(err)
	}
	decide := func(ip string) (time.Duration, error) {
		start := time.Now()
		_, _, err := s.decide(netip.MustParseAddr(ip))
		return time.Since(start), err
	}
	if d, err := decide("192.0.2.1"); err == nil || d < 200*time.Millisecond {
		t.Fatalf("first query: %v %v", d, err)
	}
	if d, err := decide("192.0.2.2"); !errors.Is(err, errLAPIDown) || d > 50*time.Millisecond {
		t.Fatalf("while down: %v %v", d, err)
	}
	hang.Store(false)
	time.Sleep(time.Second)
	if d, err := decide("192.0.2.3"); !errors.Is(err, errLAPIDown) || d > 50*time.Millisecond {
		t.Fatalf("starting the probe: %v %v", d, err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := decide("192.0.2.4"); !errors.Is(err, statusError(http.StatusInternalServerError)) {
		t.Fatalf("failing: %v", err)
	}
	fail.Store(false)
	if _, err := decide("192.0.2.4"); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
}

// TestLiveBusy checks that queries beyond the slots wait, then fail without
// marking the Local API down, and that a zone stays out of the query.
func TestLiveBusy(t *testing.T) {
	var query atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query.Store(r.URL.RawQuery)
		_, _ = w.Write([]byte("null"))
	}))
	defer srv.Close()
	s, err := newSource(sourceKey{url: srv.URL, key: "key", ticker: time.Minute, timeout: 100 * time.Millisecond, live: true}, "test")
	if err != nil {
		t.Fatal(err)
	}
	for range cap(s.live.slots) {
		s.live.slots <- struct{}{}
	}
	if _, _, err := s.decide(netip.MustParseAddr("192.0.2.1")); !errors.Is(err, errLAPIBusy) || s.live.down.Load() != 0 || query.Load() != nil {
		t.Fatalf("saturated: %v, down %d, query %v", err, s.live.down.Load(), query.Load())
	}
	<-s.live.slots
	if _, _, err := s.decide(netip.MustParseAddr("fe80::1%eth0")); err != nil || query.Load() != "ip=fe80::1" {
		t.Fatalf("zone: %v %v", err, query.Load())
	}
}

// TestSourceOverlap checks that a source pulls every decision again after
// another one ran, as when a new configuration is refused: the Local API gave
// it, for the same key, decisions the first one misses.
func TestSourceOverlap(t *testing.T) {
	srv, startups, _ := fakeLAPI(t, func(bool) (int, string) { return 200, `{"new":[],"deleted":[]}` })
	run := func(ticker time.Duration) *source {
		s, err := newSource(sourceKey{url: srv.URL, key: "key", ticker: ticker, timeout: time.Second}, "test")
		if err != nil {
			t.Fatal(err)
		}
		s.start()
		<-s.tried
		return s
	}
	first := run(10 * time.Millisecond)
	defer func() { _ = first.Destruct() }()
	_ = run(time.Hour).Destruct()
	for deadline := time.Now().Add(5 * time.Second); startups.Load() < 3; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d startup pulls, want 3", startups.Load())
		}
	}
}

// TestRedirect checks that the API key doesn't follow a redirection.
func TestRedirect(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		leaked.Store(r.Header.Get("X-Api-Key") != "")
	}))
	defer other.Close()
	lapi := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer lapi.Close()
	c, err := newLAPIClient(lapi.URL, "key", "", "", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.do(t.Context(), http.MethodGet, "v1/decisions", nil)
	if err == nil {
		drain(resp)
	}
	if !errors.Is(err, statusError(http.StatusFound)) || leaked.Load() {
		t.Fatalf("got %v, leaked %v", err, leaked.Load())
	}
}

// TestPush checks the usage metrics sent to the Local API.
func TestPush(t *testing.T) {
	var body atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v map[string]any
		_ = json.NewDecoder(r.Body).Decode(&v)
		body.Store(v)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	s, err := newSource(sourceKey{url: srv.URL, key: "key", ticker: time.Hour, timeout: time.Second, metrics: 20 * time.Millisecond, live: true}, "test")
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("1.2.3.4")
	s.stats.process(ip)
	s.stats.block(s.origins.id("cscli"), uint8(s.kinds.id("ban")), ip)
	s.start()
	defer func() { _ = s.Destruct() }()
	deadline := time.Now().Add(5 * time.Second)
	for body.Load() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	b, err := json.Marshal(body.Load())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"name":"processed"`, `"name":"dropped"`, `"remediation":"ban"`, `"type":"caddy-crowdsec-bouncer"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%s missing from %s", want, b)
		}
	}
}

// TestLiveShared checks that a request whose client is gone, or only closed
// its side of the connection, waits for the shared query and gets its answer:
// it would pass otherwise.
func TestLiveShared(t *testing.T) {
	queried, answer := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		queried <- struct{}{}
		<-answer
		_, _ = w.Write([]byte(`[{"duration":"1h","origin":"cscli","scope":"Ip","type":"ban","value":"192.0.2.1"}]`))
	}))
	defer srv.Close()
	a := testApp(t)
	var err error
	if a.src, err = newSource(sourceKey{url: srv.URL, key: "key", ticker: time.Minute, timeout: 5 * time.Second, live: true}, "test"); err != nil {
		t.Fatal(err)
	}
	h := &Handler{handler{app: a, captcha: a.captcha}}
	results := make(chan bool, 2)
	get := func(ctx context.Context) {
		_, called, _ := serve(h, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil), "192.0.2.1")
		results <- called
	}
	go get(t.Context())
	<-queried
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	go get(gone)
	select {
	case called := <-results:
		t.Error("answered before the query")
		results <- called
	case <-time.After(50 * time.Millisecond):
	}
	close(answer)
	for range 2 {
		if <-results {
			t.Error("banned client let through")
		}
	}
}

// TestLiveTimeout checks that waiting for a slot doesn't shorten the query,
// and that an error answered by the Local API, unlike its silence, doesn't
// keep the next requests from being checked.
func TestLiveTimeout(t *testing.T) {
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		time.Sleep(150 * time.Millisecond)
		_, _ = w.Write([]byte("null"))
	}))
	defer srv.Close()
	s, err := newSource(sourceKey{url: srv.URL, key: "key", ticker: time.Minute, timeout: 250 * time.Millisecond, live: true}, "test")
	if err != nil {
		t.Fatal(err)
	}
	for range cap(s.live.slots) {
		s.live.slots <- struct{}{}
	}
	time.AfterFunc(150*time.Millisecond, func() { <-s.live.slots })
	if _, _, err := s.decide(netip.MustParseAddr("192.0.2.1")); err != nil {
		t.Fatalf("after waiting: %v", err)
	}
	fail.Store(true)
	for range 2 {
		if _, _, err := s.decide(netip.MustParseAddr("192.0.2.1")); !errors.Is(err, statusError(http.StatusInternalServerError)) {
			t.Fatalf("failing: %v", err)
		}
	}
	// the answer of a proxy which got none
	s.live.record(statusError(http.StatusGatewayTimeout))
	if _, _, err := s.decide(netip.MustParseAddr("192.0.2.1")); !errors.Is(err, errLAPIDown) {
		t.Fatalf("after a gateway timeout: %v", err)
	}
}

// TestNotReady checks that requests don't wait for the first pull longer than
// the timeout, nor for a source that failed or never started.
func TestNotReady(t *testing.T) {
	hang := make(chan struct{})
	srv, _, _ := fakeLAPI(t, func(bool) (int, string) {
		<-hang
		return 200, `{}`
	})
	defer close(hang)
	for name, k := range map[string]sourceKey{
		"hanging":     {url: srv.URL, key: "key", ticker: time.Minute, timeout: 100 * time.Millisecond},
		"unreachable": {url: "http://127.0.0.1:1", ticker: time.Minute, timeout: time.Minute},
		"not started": {url: srv.URL, ticker: time.Minute, timeout: 100 * time.Millisecond},
		"cleaned up":  {url: srv.URL, ticker: time.Minute, timeout: time.Minute},
	} {
		s, err := newSource(k, "test")
		if err != nil {
			t.Fatal(err)
		}
		switch name {
		case "cleaned up":
			_ = s.Destruct()
		case "hanging", "unreachable":
			s.start()
		}
		if _, _, err := s.decide(ip1); !errors.Is(err, errNotReady) {
			t.Errorf("%s: got %v", name, err)
		}
		if name == "hanging" {
			select {
			case <-s.tried: // the next requests don't wait
			case <-time.After(5 * time.Second):
				t.Error("the next requests still wait")
			}
		}
		_ = s.Destruct()
	}
}
