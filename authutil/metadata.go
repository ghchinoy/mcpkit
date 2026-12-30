package authutil

import (
	"encoding/json"
	"net/http"

	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// authServerMetaWire wraps *oauthex.AuthServerMeta so an empty JWKSURI is
// omitted from JSON output per RFC 8414 §2 (where jwks_uri is OPTIONAL).
// go-sdk@v1.9.1 tags oauthex.AuthServerMeta.JWKSURI without omitempty, which
// emits "jwks_uri":"" for HMAC/symmetric authorization servers and breaks
// strict URL validators in MCP clients.
type authServerMetaWire struct {
	*oauthex.AuthServerMeta
	JWKSURI string `json:"jwks_uri,omitempty"`
}

// AuthServerMetadataHandler returns an http.Handler that serves RFC 8414 OAuth
// 2.0 Authorization Server Metadata with public discovery CORS headers
// (Access-Control-Allow-Origin: *, GET/OPTIONS), invoking build per request so
// multi-host and reverse-proxy deployments can derive canonical issuer URLs.
//
// When meta.JWKSURI is empty, the jwks_uri field is omitted from JSON output.
func AuthServerMetadataHandler(build func(r *http.Request) *oauthex.AuthServerMeta) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if build == nil {
			http.Error(w, "Authorization server metadata builder not configured", http.StatusInternalServerError)
			return
		}

		meta := build(r)
		if meta == nil {
			http.Error(w, "Authorization server metadata unavailable", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		wire := authServerMetaWire{
			AuthServerMeta: meta,
			JWKSURI:        meta.JWKSURI,
		}
		if err := json.NewEncoder(w).Encode(wire); err != nil {
			http.Error(w, "Failed to encode metadata", http.StatusInternalServerError)
			return
		}
	})
}

// ProtectedResourceMetadataHandler returns an http.Handler that serves RFC 9728
// Protected Resource Metadata via go-sdk/auth.ProtectedResourceMetadataHandler,
// computing the metadata document dynamically per request (for multi-host or
// path-scoped /mcp and /sse discovery endpoints).
func ProtectedResourceMetadataHandler(build func(r *http.Request) *oauthex.ProtectedResourceMetadata) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if build == nil {
			http.Error(w, "Protected resource metadata builder not configured", http.StatusInternalServerError)
			return
		}
		meta := build(r)
		if meta == nil {
			http.Error(w, "Protected resource metadata unavailable", http.StatusInternalServerError)
			return
		}
		sdkauth.ProtectedResourceMetadataHandler(meta).ServeHTTP(w, r)
	})
}
