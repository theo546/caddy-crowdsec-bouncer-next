# caddy-crowdsec-bouncer-next

A [Caddy](https://caddyserver.com) module enforcing
[CrowdSec](https://crowdsec.net) decisions on HTTP requests and layer4
connections, with AppSec and captchas.

```mermaid
flowchart LR
    client([Client]) --> crowdsec
    subgraph Caddy
        crowdsec{{crowdsec}} -->|no decision| appsec{{appsec}}
        appsec -->|allowed| site[Your site]
    end
    crowdsec -->|ban| ban[403]
    crowdsec -->|throttle| throttle[429]
    crowdsec -->|captcha| captcha[Captcha page]
    captcha -->|solved, cookie| crowdsec
    appsec -->|ban| ban
    appsec -->|captcha| captcha
    lapi[(Local API)] -.->|decisions, every 10 s| crowdsec
    waf[(AppSec)] <-.->|each request| appsec
```

## Install

```sh
cscli bouncers add caddy  # prints the API key
docker run -d --name caddy --network host -e CROWDSEC_API_KEY=... \
  -v ./conf:/etc/caddy:ro -v caddy_data:/data \
  ghcr.io/theo546/caddy-crowdsec-bouncer-next
```

- The image is [Caddy's](https://hub.docker.com/_/caddy), for x86_64 and arm64,
  with the bouncer and the [layer4](https://github.com/mholt/caddy-l4) app.
  `latest` follows the main branch, and each
  [release](https://github.com/theo546/caddy-crowdsec-bouncer-next/releases) has
  its own, by version, and the binaries, to run without Docker.
  `docker build -t caddy-crowdsec .` builds it.
- Mount the directory of the Caddyfile, not the file: editors replace the file,
  and a mounted file would stay the old one.

For a Caddy with other modules, use [xcaddy](https://github.com/caddyserver/xcaddy):

```sh
xcaddy build \
  --with github.com/theo546/caddy-crowdsec-bouncer-next \
  --with github.com/theo546/caddy-crowdsec-bouncer-next/layer4  # layer4 matcher, optional
```

It needs Go 1.26.12 or 1.27.5 at least: the earlier versions have known flaws in
their HTTP server.

## Quick start

```caddyfile
{
	crowdsec {
		api_url http://127.0.0.1:8080
		api_key {env.CROWDSEC_API_KEY}
		appsec_url http://127.0.0.1:7422
	}
}

example.com {
	crowdsec
	appsec
	reverse_proxy 127.0.0.1:3000
}
```

No `order` is needed. Behind a proxy or a CDN, set
[`trusted_proxies`](https://caddyserver.com/docs/caddyfile/options#trusted-proxies),
or the client address is the proxy's, and `trusted_proxies_strict`, or
clients choose theirs with a forged `X-Forwarded-For`, avoiding any ban. A
site on a unix socket also needs `trusted_proxies_unix`, or its clients have
no address, and pass unchecked.

## Options

| Option | Default | |
|---|---|---|
| `enabled <bool>` | `true` | `false` lets everything through |
| `api_url <url>` | `http://127.0.0.1:8080` | `unix:///path` for a socket |
| `api_key <key>` | | |
| `cert_path`, `key_path`, `ca_cert_path` | | mTLS instead of an API key; a renewed file needs no reload |
| `ticker_interval <duration>` | `10s` | how long a new decision takes to apply |
| `lapi_timeout <duration>` | `10s` | also how long requests wait for the first decisions |
| `disable_streaming` | | live mode: a query per request, applied at once |
| `enable_hard_fails` | | 503 when decisions can't be known, see the security notes |
| `disable_ban_page` | | status only, the cheapest answer to a flood |
| `enable_caddy_error` | | blocks go to `handle_errors`, see the security notes |
| `enable_caddy_metrics` | | metrics at Caddy's endpoint |
| `metrics_interval <duration>` | | usage metrics sent to CrowdSec |
| `appsec_url <url>` | | required by `appsec`, needs an `api_key` |
| `appsec_max_body_bytes <bytes>` | `10485760` | |
| `appsec_timeout <duration>` | `2s` | |
| `appsec_fail_open` | | let requests through when AppSec fails |
| `captcha [<provider>] { ... }` | `pow` | see below |

The `crowdsec` and `appsec` directives may hold their own `captcha` block.
`api_url`, `appsec_url`, the keys, the certificate paths and a captcha's
`endpoint` accept placeholders. The configuration doesn't load when one is
unknown or empty, such as `{env.CROWDSEC_API_KEY}` without this variable.

Give each instance its own API key: those sharing one behind the same address
each miss decisions, as the Local API sends them once per key and address.

## Captcha

| Provider | Needs |
|---|---|
| `pow` | nothing, built-in proof of work |
| `altcha` | nothing, verified locally |
| `turnstile`, `hcaptcha`, `recaptcha`, `friendlycaptcha`, `yandex`, `prosopo` | `site_key`, `secret_key` |
| `cap` | `site_key`, `secret_key`, `endpoint` |
| `anubis` | `endpoint` |
| `custom` | `site_key`, `secret_key`, `endpoint`, `script_url`, `widget_class`, `response_field` |

```caddyfile
captcha turnstile {
	site_key {env.TURNSTILE_SITE_KEY}
	secret_key {env.TURNSTILE_SECRET_KEY}
	signing_key {env.CAPTCHA_SIGNING_KEY}  # same on every instance, 32 bytes at least
	grace_period 1h                        # validity of a solved captcha, 400 days at most
	status_code 403
	difficulty 18                          # pow and altcha
	template /path/captcha.html            # see assets/captcha.html
}
```

A solved captcha sets a `__ccb_captcha_*` cookie, signed and bound to the
client address. Behind a load balancer, give every instance the same
`signing_key`, so that a client switching instances keeps its access. By
default, it's derived from the `secret_key` and the API key: set one if you
chose these yourself, as a captcha page allows guessing weak ones, or if you
have neither, the key then changing at each reload.

Restrict the `site_key` to your domains at the provider: a captcha solved on
another site using it is accepted.

`pow` and `altcha` stop simple scripts, not a determined attacker: a program
solves the default difficulty in less than 0.1 s. The answers to the others
are verified 32 at a time, one per client: during a flood of forged ones from
many addresses, a visitor may have to solve the captcha again.

Clients that don't accept HTML, such as scripts fetching JSON, get
`Captcha required` as text instead of the page.

For `anubis`, run Anubis with `TARGET=" "`, `REDIRECT_DOMAINS` set to the
protected domains and the policy `status_codes: {CHALLENGE: 200, DENY: 403}`,
and route `/.within.website/*` to it with `header_up X-Real-IP {client_ip}`,
as [the example](examples/captcha/Caddyfile) does. Its policy must challenge
every request, whatever its cookies: the clients it allows outright get a 403,
having solved nothing, but those it allows for a cookie, such as `session=1`,
or at random go through. A solved challenge is valid as long as the cookie of Anubis, a week
unless its `COOKIE_EXPIRATION_TIME` is set, whatever the `grace_period`.

For `cap`, the `endpoint` may be a path of the protected site routed to Cap,
whose administration must stay out of it, as in the example. If it's a path of
another host, give this host its own site in Caddy: on a catch-all site, such as
`:80`, anyone can claim to ask for it. The captcha lets these paths through,
while bans still apply.

## Bot detection

`appsec` serves the challenge of CrowdSec's
[bot detection](https://docs.crowdsec.net/docs/next/appsec/bot_detection/intro/).
Its pages, under `/crowdsec-internal/challenge/`, never reach the site,
even when AppSec fails: don't exclude them from `appsec`.

A deferred `header` operation (`>`, `-` or `defer`) also applies to the
answers of `appsec`. On `Content-Security-Policy`, it breaks the challenge,
which brings its own policy, and the captchas. On `Cache-Control`, it may have a
CDN keep a refusal, and serve it to everyone.

## AppSec limits

AppSec lets through what it can't inspect: the arguments past 4 KiB of nested
JSON, those past the 1000th, or the 500th in a URL, up to CrowdSec 1.8.2, as in
`/?a&a&...&q=attack`, and the JSON and XML it can't parse, such as `{'q': 1}`,
which ASP.NET may accept. A deeply nested body also keeps it busy for seconds.
Refuse them with the rule of [examples/appsec](examples/appsec), laid out as
`/etc/crowdsec`:

```sh
cp -r examples/appsec/appsec-* /etc/crowdsec/
```

Then set `appsec_configs`, `body_read_timeout` and `routines` in your
acquisition as in its [appsec.yaml](examples/appsec/acquis.d/appsec.yaml), and
restart CrowdSec. This also blocks what AppSec can't parse either, NDJSON, the
gRPC and Connect streams in JSON and the XML not declared in UTF-8, and any
request with more than 1000 values, such as a long JSON array: the rule tells
where to raise the limit.

PHP reads `a.b`, `a b` and `a[b` as `a_b`, `a[b]c` as `a[b]`, and `q%00` as `q`:
a rule on this argument alone doesn't see them. For a PHP site, also add `custom/php` to the
`inband_rules` of `appsec-configs/uninspected.yaml`, unless it gets such names
itself, like `openid.mode` or the `x.x` and `x.y` of an image button. Cookies
aren't covered.

An XML body takes about 25 times its size in memory, in each of the
`routines`: bound it with `request_body { max_size 1MB }`, or more if your site
needs it.

It only inspects the bodies sent as a form, JSON or XML, not what a form holds
as a file. For Node.js, formidable takes such a file for a field when it has no
`Content-Type`, and hapi when it's text or JSON. AppSec doesn't see the trailers
either, nor what goes through a WebSocket or another upgrade.

`appsec` answers with a 400 to the requests AppSec and a site could read
differently, or which would keep AppSec busy for seconds:

- compressed forms, JSON and XML, and any body with two encodings: the AWS SDKs
  mark some of their uploads to an S3 server so;
- malformed multipart forms, or in more than 4096 parts, and SOAP attachments
  with a name, as sent by Apache CXF;
- forms with two fields whose names only differ by their case;
- several types, or a charset which isn't an extension of ASCII, like UTF-16;
- `CONNECT` over HTTP/2 and HTTP/3, but for the WebSockets.

If a route needs them, such as an API getting compressed JSON or a forward
proxy, exclude it, AppSec protecting it no longer:

```caddyfile
@inspected not path /v1/traces
appsec @inspected
```

Keep CrowdSec up to date: up to 1.8.3 at least, its engine, Coraza, is older
than the versions 3.8.2 and 3.9.0, which fix more ways around the rules. Don't
swap the engine yourself: with 3.9.0, CrowdSec 1.8.3 rejects its own rules.

## Security notes

- Only the decisions on an address or a range are enforced. Those on a
  country, an AS or anything else are ignored.
- An `allow` decision overrides the others. End it with
  `cscli decisions delete`: deleted along with its alert, it stays in force
  until it expires or Caddy restarts.
- Without `enable_hard_fails`, requests pass while the decisions can't be
  known. In live mode, that's also the case when the Local API can't keep
  up with a flood.
- Once pulled, the decisions stay enforced until they expire while the Local
  API is unreachable, but new ones don't arrive, even with
  `enable_hard_fails`: alert on
  `crowdsec_lapi_last_success_timestamp_seconds`.
- `handle_errors` routes also get the requests failing before or during the
  checks: keep them static, or repeat `crowdsec` and `appsec` in them.
- Keep `appsec_max_body_bytes` equal to AppSec's `max_body_size`, 10 MiB
  for both by default: AppSec then drops larger bodies. Lower, the end of a
  larger body goes uninspected.
- AppSec bodies are buffered, in up to twice their size: bound them with
  `request_body { max_size }`, and slow clients with the `read_body` server
  timeout. Without them, a few clients can use up the memory. The site gets
  the request once the body is there: bidirectional gRPC can't go through
  `appsec`.
- With `appsec_fail_open`, a flood slowing AppSec beyond `appsec_timeout`
  lets every request through.

## Layer4

```caddyfile
{
	layer4 {
		:2222 {
			@allowed crowdsec
			route @allowed {
				proxy 127.0.0.1:22
			}
		}
	}
}
```

Any decision but an `allow` blocks the connection. Behind a proxy, a
`proxy_protocol` route with this proxy in its `allow` must come first, or the
address checked is the proxy's.

## Operations

```sh
caddy crowdsec status
caddy crowdsec health   # exit status 1 if Caddy is down or the API key rejected
caddy crowdsec check 192.0.2.1
```

`health` suits a liveness probe: a bouncer still enforcing the decisions it
pulled is healthy even if its key is rejected since, as a restart would lose
them.

Metrics: `crowdsec_requests_processed_total`,
`crowdsec_requests_blocked_total`, `crowdsec_decisions_active`,
`crowdsec_lapi_last_success_timestamp_seconds`,
`crowdsec_appsec_errors_total`.

Placeholders set on blocked requests: `{http.vars.crowdsec.module}`,
`{http.vars.crowdsec.remediation}`, `{http.vars.crowdsec.origin}`,
`{http.vars.crowdsec.duration}`.

## Test server

```sh
cd examples/captcha && docker compose up --build --pull always
```

Every private address gets a captcha decision: http://localhost:9080 serves
Anubis, http://127.0.0.1:9081 serves Cap.

## Development

```sh
go test -race ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest run
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
go run golang.org/x/tools/cmd/deadcode@latest -test ./...
```

GitHub runs these on both CPUs, and no linter is silenced in the code. A tag such
as `v0.1.0` then makes a release.

## License

GNU Affero General Public License v3.0 only, see [LICENSE](LICENSE).
