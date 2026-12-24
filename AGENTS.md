# Agent Instructions for `mcpkit`

`github.com/ghchinoy/mcpkit` is the shared Go library extracted from [`mcp-server-go-template`](https://github.com/ghchinoy/mcp-server-go-template) (see ADR 0001).

## Engineering Invariants

1. **Minimal Dependency Ceiling:** `go.mod` must depend strictly on the Go standard library, `github.com/modelcontextprotocol/go-sdk`, and `go.yaml.in/yaml/v3` (zero transitive dependencies, for `skills` verbatim frontmatter parsing). Do not add Cobra, JWT libraries, UUID generators, Google Cloud SDKs, or OpenTelemetry exporters.
2. **Package Layering (Acyclic DAG):**
   - `netsec`: Go stdlib only.
   - `telemetry`: stdlib, `netsec`, `go-sdk/auth`, `go-sdk/mcp`.
   - `transport`: stdlib, `telemetry`, `go-sdk/mcp`.
   - `authutil`: stdlib, `netsec`, `go-sdk/auth`, `go-sdk/mcp`, `go-sdk/oauthex`.
   - `skills`: stdlib, `go-sdk/mcp`, `go.yaml.in/yaml/v3`.
3. **Zero Global Mutable Configuration:** Pass `TrustedProxyHops`, `Logger`, and `TraceProjectID` explicitly via options structs or functional options so concurrent servers and parallel tests stay race-free.
4. **Stateless Serverless Defaults:** `transport.NewMultiplexer` always enables `Stateless: true`, `PropagateRequestCancellation: true`, and `StreamKeepAlive`. `transport.NewHTTPServer` always leaves `WriteTimeout: 0`.
5. **Verification Gates:**
   - `gofmt -s -w .`
   - `go vet ./...`
   - `go test -race -v ./...`
   - `govulncheck ./...`
