FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY core ./core
COPY cmd/aether-server ./cmd/aether-server
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/aether-server ./cmd/aether-server

FROM cloudflare/cloudflared:latest AS cfbin

FROM alpine:3.23
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 nonroot
COPY --from=builder /out/aether-server /usr/local/bin/aether-server
COPY --from=cfbin /usr/local/bin/cloudflared /usr/local/bin/cloudflared
ENV GOMEMLIMIT=320MiB
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/aether-server"]
