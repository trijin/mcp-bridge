FROM golang:1.27.4 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd/mcp-bridge ./cmd/mcp-bridge
COPY internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -mod=readonly -trimpath -o /out/mcp-bridge ./cmd/mcp-bridge

FROM debian:bookworm-slim
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/mcp-bridge /usr/local/bin/mcp-bridge
RUN mkdir -p /state && chown 65532:65532 /state
WORKDIR /state
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/mcp-bridge"]
