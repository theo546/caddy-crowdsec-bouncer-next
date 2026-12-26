// SPDX-License-Identifier: AGPL-3.0-only

// Command caddy is Caddy with the bouncer and the layer4 app: what the image and
// the releases hold.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/mholt/caddy-l4"

	_ "github.com/theo546/caddy-crowdsec-bouncer-next"
	_ "github.com/theo546/caddy-crowdsec-bouncer-next/layer4"
)

func main() {
	caddycmd.Main()
}
