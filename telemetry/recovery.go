package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ErrHandlerPanic is the sanitized error returned to MCP clients when
// RecoveryMiddleware catches a panic inside a tool, resource, or prompt handler.
var ErrHandlerPanic = errors.New("internal server error")

// RecoveryMiddleware returns a go-sdk receiving middleware that catches panics
// across MCP tool, resource, and prompt handlers, emits an ERROR log containing
// the method, target name, panic value, and stack trace via LoggerFromContext,
// and returns ErrHandlerPanic so raw internal details never leak to clients.
//
// Register MCPTelemetryMiddleware before RecoveryMiddleware so recovered panics
// still emit a canonical mcp_request_completed record with is_error=true:
//
//	server.AddReceivingMiddleware(
//	    telemetry.MCPTelemetryMiddleware(logger),
//	    telemetry.RecoveryMiddleware(logger),
//	)
func RecoveryMiddleware(fallbackLogger *slog.Logger) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (res mcp.Result, err error) {
			defer func() {
				if recovered := recover(); recovered != nil {
					attrs := []any{
						"event", "mcp_handler_panic",
						"method", method,
						"transport", TransportFromContext(ctx),
						"panic", fmt.Sprint(recovered),
						"stack", string(debug.Stack()),
					}
					if req != nil && mcp.HasParams(req) {
						attrs = appendTargetAttrs(attrs, req.GetParams())
					}
					LoggerFromContext(ctx, fallbackLogger).ErrorContext(ctx, "recovered panic in mcp handler", attrs...)
					res = nil
					err = ErrHandlerPanic
				}
			}()
			return next(ctx, method, req)
		}
	}
}
