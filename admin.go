// SPDX-License-Identifier: AGPL-3.0-only

package crowdsec

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"time"

	"github.com/caddyserver/caddy/v2"
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
)

// adminAPI serves the state of the bouncer on the admin endpoint:
//
//	GET /crowdsec/status        state of the bouncer, as JSON
//	GET /crowdsec/health        200 if healthy, 503 otherwise
//	GET /crowdsec/check?ip=<ip> decision covering an address, as JSON
type adminAPI struct{}

// CaddyModule returns the Caddy module information.
func (*adminAPI) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "admin.api.crowdsec", New: func() caddy.Module { return new(adminAPI) }}
}

// Routes returns the admin routes.
func (*adminAPI) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{{Pattern: "/crowdsec/", Handler: caddy.AdminHandlerFunc(serveAdmin)}}
}

// serveAdmin serves the admin routes, for the configuration in use.
func serveAdmin(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodGet {
		return caddy.APIError{HTTPStatus: http.StatusMethodNotAllowed, Err: errors.New("method not allowed")}
	}
	v, err := caddy.ActiveContext().AppIfConfigured("crowdsec")
	if err != nil {
		return caddy.APIError{HTTPStatus: http.StatusNotFound, Err: err}
	}
	a := v.(*App)
	s := a.src
	switch r.URL.Path {
	case "/crowdsec/status":
		status := map[string]any{"enabled": s != nil}
		if s != nil {
			status["mode"] = "stream"
			if s.live != nil {
				status["mode"] = "live"
			} else if t := s.table.Load(); t != nil {
				var n uint64
				for _, c := range s.stats.activeCounts(t) {
					n += c
				}
				status["decisions"] = n
			}
			status["healthy"] = s.healthy()
			status["last_failure_status"] = s.failure.Load()
			if ok := s.lastOK.Load(); ok > 0 {
				status["last_success"] = time.Unix(0, ok).UTC()
			}
			status["appsec"] = a.appsec != nil
		}
		return json.NewEncoder(w).Encode(status)
	case "/crowdsec/health":
		if s != nil && !s.healthy() {
			return caddy.APIError{HTTPStatus: http.StatusServiceUnavailable, Err: errors.New("crowdsec bouncer unhealthy")}
		}
		_, err := io.WriteString(w, "OK\n")
		return err
	case "/crowdsec/check":
		ip, err := netip.ParseAddr(r.URL.Query().Get("ip"))
		if err != nil {
			return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: err}
		}
		var decision map[string]any
		if s != nil {
			e, ok, err := s.decide(ip.Unmap())
			if err != nil {
				return caddy.APIError{HTTPStatus: http.StatusServiceUnavailable, Err: err}
			}
			if ok {
				decision = map[string]any{
					"type":    s.kinds.name(uint16(e.kind)),
					"origin":  s.origins.name(e.origin),
					"expires": time.Unix(int64(e.exp), 0).UTC(),
				}
			}
		}
		return json.NewEncoder(w).Encode(map[string]any{"ip": ip, "decision": decision})
	}
	return caddy.APIError{HTTPStatus: http.StatusNotFound, Err: errors.New("not found")}
}

// usage is the syntax of the command.
const usage = "status|health|check <ip> [--address <admin>] [--config <path> [--adapter <name>]]"

// command queries the admin routes. Its exit status is 1 on failure, an
// unhealthy bouncer included, so that it can serve as a liveness probe.
var command = caddycmd.Command{
	Name:  "crowdsec",
	Usage: usage,
	Short: "Queries the CrowdSec bouncer of a running Caddy",
	Flags: func() *flag.FlagSet {
		fs := flag.NewFlagSet("crowdsec", flag.ExitOnError)
		fs.String("address", "", "The address of the admin API")
		fs.String("config", "", "Configuration file to read the admin API address from")
		fs.String("adapter", "", "Name of the config adapter to use")
		return fs
	}(),
	Func: runCommand,
}

// runCommand queries the admin route named by the arguments, and prints
// the answer.
func runCommand(fl caddycmd.Flags) (int, error) {
	args := fl.Args()
	var path string
	switch {
	case len(args) == 1 && (args[0] == "status" || args[0] == "health"):
		path = "/crowdsec/" + args[0]
	case len(args) == 2 && args[0] == "check":
		path = "/crowdsec/check?ip=" + url.QueryEscape(args[1])
	default:
		return 1, errors.New("usage: caddy crowdsec " + usage)
	}
	addr, err := caddycmd.DetermineAdminAPIAddress(fl.String("address"), nil, fl.String("config"), fl.String("adapter"))
	if err != nil {
		return 1, err
	}
	resp, err := caddycmd.AdminAPIRequest(addr, http.MethodGet, path, nil, nil)
	if err != nil {
		return 1, err
	}
	defer drain(resp)
	if _, err := io.Copy(os.Stdout, resp.Body); err != nil {
		return 1, err
	}
	return 0, nil
}
