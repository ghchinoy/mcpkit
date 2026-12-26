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

## Stitch Loop Triage Policy

`mcpkit` is monitored in Stitch Loop's `MCP Kit` workspace. Verify every active insight against live `main` before acting. Fix confirmed security and hot-path issues locally in cohesive patch releases (preserving the minimal dependency ceiling and 0 readability issues), then dismiss resolved insights in Stitch Loop. Only delegate isolated, non-conflicting hygiene items to Stitch Loop PRs at the maintainer's discretion.

## Upstream Community Stewardship (`modelcontextprotocol/go-sdk`)

1. **Retire Duplication as `go-sdk` Matures:** Monitor `modelcontextprotocol/go-sdk` releases and `main` commits so `mcpkit` delegates wire types and protocol validation to first-party SDK packages (such as `extensions/skills` in `v1.10.0`) while keeping value-add ergonomics (SSRF dialer, rate limiting, Cloud Logging telemetry, `fs.FS` skill loading) thin.
2. **Respect the Spec-First Boundary:** Propose upstream changes only for core protocol bugs, security gaps in spec packages (`mcp`, `oauthex`, `auth`), or missing extensibility seams that block ecosystem libraries from composing cleanly. Keep opinionated operational helpers (filesystem/YAML skill loaders, full SSRF HTTP transports, per-tool `RequireScope` policy wrappers, Cloud Logging telemetry) in `mcpkit`.
3. **Human-Reviewed, Paced, Issue-First Contributions:** When production deployments uncover an upstream `go-sdk` bug or missing seam, verify it on both the latest release and `main`, check `CONTRIBUTING.md`, and stagger proposals while active issues await triage. Draft a concise, production-grounded issue (with a one-line AI disclosure and an explicit PR offer if you plan to implement it) for human review and submission. Never file upstream issues or PRs autonomously; wait for a repository maintainer (not an external contributor) to confirm the approach and assign the issue or add `help wanted` before opening a single-commit Go-style fork PR.
