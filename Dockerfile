ARG CADDY_VERSION=2.11
FROM --platform=$BUILDPLATFORM caddy:${CADDY_VERSION}-builder AS builder
COPY . /src
ARG TARGETOS TARGETARCH
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} xcaddy build --with github.com/no-such/lock=/src

FROM caddy:${CADDY_VERSION}
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
