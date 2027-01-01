# mcpkit

Reusable, zero-framework Go building blocks for production Model Context Protocol (MCP) servers built on `github.com/modelcontextprotocol/go-sdk`.

`mcpkit` depends strictly on the Go standard library, `github.com/modelcontextprotocol/go-sdk`, and `go.yaml.in/yaml/v3` (zero transitive dependencies, used by `skills` for verbatim SEP-2640 YAML frontmatter parsing). It ships no CLI framework, no JWT library lock-in, no cloud SDKs, and no OpenTelemetry exporter dependencies.

## Packages

| Package | Purpose |
| :--- | :--- |
| `netsec` | SSRF-safe `http.Client` dialer (`SafeHTTPClient`), right-to-left `TRUSTED_PROXY_HOPS` `ClientIP` extraction, bounded IPv6 `/64` O(1) LRU `IPRateLimiter`, `MaxBodyBytes`, `PrivateNoStoreMiddleware`, `IsLoopbackBind`, and strict exact-match `OriginPolicy` CORS middleware. Depends on Go stdlib only. |
| `telemetry` | Google Cloud Logging compatible JSON `slog` formatters (`NewLogger`, stderr-guaranteed `NewStderrLogger`), `X-Cloud-Trace-Context` and W3C `traceparent` correlation (`trace`, `spanId`, `trace_sampled`), canonical `MCPTelemetryMiddleware` with request-scoped `AddAttrs`, panic `RecoveryMiddleware`, composable secret `NewRedactingHandler`, and an opt-in `ServerHooks` seam for OpenTelemetry. |
| `transport` | Dual-transport HTTP `Multiplexer` (`Stateless: true` Streamable HTTP with SEP-2243 `MCP-Protocol-Version` routing, `X-Accel-Buffering: no` on SSE `GET`/`POST`, opt-in `JSONResponse`, plus legacy SSE fallback), `RunStdio` for local CLI/stdio servers, and hardened `NewHTTPServer` (`WriteTimeout: 0`, `ReadTimeout: 0`, `ReadHeaderTimeout: 10s`, `MaxHeaderBytes: 1 MiB`). |
| `authutil` | Generic per-tool `RequireScope[In, Out]` and OR-semantics `RequireAnyScope[In, Out]` gating on `go-sdk/auth`, fail-closed static Bearer auth (`NewStaticBearerVerifier`, `StaticBearerMiddleware`), dynamic Bearer middleware with `503 Retry-After` translation (`RequireBearerTokenDynamic`, `ErrTemporarilyUnavailable`), SSRF-safe CIMD resolution and bounded caching (`FetchCIMD`, `CIMDCache`), RFC 7636 PKCE S256 and RFC 9207 redirect helpers, RFC 7591 public-client DCR validation (`ValidatePublicClientRegistration`), RFC 8414/9728 discovery handlers (`AuthServerMetadataHandler`, `ProtectedResourceMetadataHandler`), RFC 6749/6750 error and challenge writers, RFC 8252 loopback redirect validation, RFC 8707 resource matching, and `RequestBaseURLWithProxyHops`. |
| `skills` | SEP-2640 (`io.modelcontextprotocol/skills`) Agent Skills adapter over any `fs.FS`: verbatim YAML frontmatter rendering, SHA-256 digests and sizes, `skills/list`, `skills/get`, optional `resources/directory/read`, and `skill://` `resources/read` handlers. |
| `feedback` | Strictly opt-in `send_feedback` MCP tool (`feedback.Attach`) with auto-captured client, protocol, and caller metadata, shareable per-caller `RateLimiter`, byte caps, multi-scope OR (`RequiredScopes`), custom `TokenInfoExtractor`/authorizer hooks, and pluggable sinks (`SlogSink`, bounded `JSONLSink`, SSRF-safe `WebhookSink`). |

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

	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "my-mcp", Version: "1.0.0"}, &mcp.ServerOptions{
		Logger: telemetry.StatelessServerLogger(logger),
	})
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

## Relationship to `modelcontextprotocol/go-sdk` & Design Boundaries

`mcpkit` complements [`modelcontextprotocol/go-sdk`](https://github.com/modelcontextprotocol/go-sdk) rather than competing with it. Per the official SDK's [`design.md`](https://github.com/modelcontextprotocol/go-sdk/blob/main/design/design.md), `go-sdk` stays minimal, spec-complete, and extensible (modeled after `net/http`). `mcpkit` supplies the stateless operational layer that production serverless deployments repeatedly wire on top of `go-sdk`:

| Layer | Owns | Intentionally Leaves Out |
| :--- | :--- | :--- |
| **`modelcontextprotocol/go-sdk`** | Spec wire types, transports, JSON-RPC lifecycle, conformance, `auth` / `oauthex` resource-server primitives, `extensions/*` protocol types, middleware and hook seams | Cloud-specific logging, reverse-proxy topologies (`TRUSTED_PROXY_HOPS`, GFE buffering), rate limiting, YAML dependencies, opinionated `fs.FS` loaders |
| **`github.com/ghchinoy/mcpkit`** | Dual-transport `Multiplexer` and `WriteTimeout: 0`, IANA SSRF dialer and IPv6 `/64` O(1) LRU rate limiter, Cloud Logging + `client_name` / `duration_us` telemetry, `RequireScope` and CIMD / RFC 8252 helpers, symlink-safe `fs.FS` skill loading | Domain tools, stateful OAuth AS persistence (Firestore, Redis, Postgres), CLI frameworks, cloud SDKs, OTel exporters |
| **Your Server (`package main`, e.g. `mcp-server-go-template`)** | Domain tools, prompts, resources, embedded `SKILL.md` files, stateful OAuth AS storage and consent UI, A2A executors, CLI, Dockerfile, CI, dashboards | Re-implemented transport, SSRF, rate-limiting, or telemetry plumbing |

### Guiding Principles

1. **Delegate upstream as `go-sdk` matures:** Whenever `modelcontextprotocol/go-sdk` ships a first-party spec primitive (such as `extensions/skills` wire types or `ServerRequest.ProtocolVersion()`), `mcpkit` delegates to the SDK and retires redundant local code rather than diverging.
2. **Contribute seams and fixes upstream:** Protocol lifecycle bugs, security guardrails in existing SDK packages, and missing extensibility hooks belong in `modelcontextprotocol/go-sdk` issues and PRs so the entire Go MCP ecosystem benefits.
3. **Keep `mcpkit` focused on stateless operational plumbing:** Stateful OAuth Authorization Server storage, domain tools, prompts, resources, A2A executors, and CLI entrypoints remain in each server's `package main`.

## Verification

```bash
go vet ./...
go test -race -v ./...
govulncheck ./...
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
