FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY core ./core
COPY cmd/aether-server ./cmd/aether-server
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/aether-server ./cmd/aether-server

FROM alpine:3.21
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 nonroot
COPY --from=builder /out/aether-server /usr/local/bin/aether-server
ENV GOMEMLIMIT=400MiB
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/aether-server"]
