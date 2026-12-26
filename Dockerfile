# Caddy's image, with the bouncer and the layer4 app in its Caddy.
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY . .
# built as Caddy's own releases are: these tags leave databases out of its
# certificate authority
RUN --mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags nobadger,nomysql,nopgx -o /caddy ./cmd/caddy

FROM caddy:2.11.9-alpine
ARG GIT_COMMIT=unknown
LABEL org.opencontainers.image.revision=$GIT_COMMIT \
	org.opencontainers.image.description="Caddy with a CrowdSec bouncer" \
	org.opencontainers.image.licenses=AGPL-3.0-only
COPY --from=build /caddy /usr/bin/caddy
