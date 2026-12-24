# mcpkit

Reusable, zero-framework Go building blocks for production Model Context Protocol (MCP) servers built on `github.com/modelcontextprotocol/go-sdk`.

`mcpkit` depends strictly on the Go standard library, `github.com/modelcontextprotocol/go-sdk`, and `go.yaml.in/yaml/v3` (zero transitive dependencies, used by `skills` for verbatim SEP-2640 YAML frontmatter parsing). It ships no CLI framework, no JWT library lock-in, no cloud SDKs, and no OpenTelemetry exporter dependencies.

## Packages

| Package | Purpose |
| :--- | :--- |
| `netsec` | SSRF-safe `http.Client` dialer (`SafeHTTPClient`), right-to-left `TRUSTED_PROXY_HOPS` `ClientIP` extraction, bounded IPv6 `/64` O(1) LRU `IPRateLimiter`, and `MaxBodyBytes` middleware. Depends on Go stdlib only. |
| `telemetry` | Google Cloud Logging compatible JSON `slog` formatter (`K_SERVICE` / `LOG_FORMAT=json`), `X-Cloud-Trace-Context` trace correlation, canonical `MCPTelemetryMiddleware` (`event="mcp_request_completed"`), and an opt-in `ServerHooks` seam for OpenTelemetry. |
| `transport` | Dual-transport `Multiplexer` (`Stateless: true` Streamable HTTP with SEP-2243 `MCP-Protocol-Version` routing plus legacy SSE fallback with `GET`-only `X-Mcp-Force-Sse` and `StreamKeepAlive`), and `NewHTTPServer` (`WriteTimeout: 0`). |
| `authutil` | Generic per-tool `RequireScope[In, Out]` gating on `go-sdk/auth`, SSRF-safe CIMD metadata resolution (`FetchCIMD`), RFC 8252 loopback redirect validation, RFC 8707 resource matching, and `RequestBaseURLWithProxyHops`. |
| `skills` | SEP-2640 (`io.modelcontextprotocol/skills`) Agent Skills adapter over any `fs.FS`: verbatim YAML frontmatter rendering, SHA-256 digests and sizes, `skills/list`, `skills/get`, optional `resources/directory/read`, and `skill://` `resources/read` handlers. |

## Installation

```bash
go get github.com/ghchinoy/mcpkit@latest
```

Requires Go `1.27.5+` and `github.com/modelcontextprotocol/go-sdk v1.9.1+`.

## Quick Start

```go
package main

import (
	"log/slog"
	"net/http"

	"github.com/ghchinoy/mcpkit/authutil"
	"github.com/ghchinoy/mcpkit/netsec"
	"github.com/ghchinoy/mcpkit/telemetry"
	"github.com/ghchinoy/mcpkit/transport"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	logger := telemetry.NewLogger()
	slog.SetDefault(logger)

	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "my-mcp", Version: "1.0.0"}, nil)
	mcpServer.AddReceivingMiddleware(telemetry.MCPTelemetryMiddleware(logger))

	mcp.AddTool(mcpServer, &mcp.Tool{Name: "ping", Description: "Health tool"},
		authutil.RequireScope("tools:read", pingHandler),
	)

	mux := http.NewServeMux()
	mcpHandler := transport.NewMultiplexer(
		func(*http.Request) *mcp.Server { return mcpServer },
		&transport.MultiplexerOptions{
			Logger:           logger,
			TrustedProxyHops: 1, // Cloud Run behind Google Front End
		},
	)

	limiters := netsec.DefaultRateLimiters()
	secured := http.NewCrossOriginProtection().Handler(
		limiters.MCP.Middleware("mcp", 5, netsec.WithTrustedProxyHops(1))(
			netsec.MaxBodyBytes(netsec.DefaultMaxMCPRequestBodyBytes)(mcpHandler),
		),
	)
	mux.Handle("/mcp", secured)
	mux.Handle("/sse", secured)

	srv := transport.NewHTTPServer(":8080", mux)
	_ = srv.ListenAndServe()
}
```

## Design Boundaries

`mcpkit` contains stateless protocol, network security, and observability plumbing. Stateful OAuth Authorization Server storage (in-memory maps, Firestore, PostgreSQL, Firebase Auth), domain tools, prompts, resources, A2A executors, and CLI entrypoints remain in each server's `package main`.

## Verification

```bash
go vet ./...
go test -race -v ./...
govulncheck ./...
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
