package netsec

import (
	"net/http"
	"strings"
)

const privateNoStoreCacheControl = "private, no-store"

// PrivateNoStoreMiddleware enforces Cache-Control: private, no-store on
// responses whenever any specified credential header is present on the incoming
// request (defaulting to "Authorization" when headerNames is empty).
//
// The wrapper overrides Cache-Control values written by downstream handlers
// (such as go-sdk StreamableHTTPHandler's "no-cache, no-transform") while
// preserving http.Flusher and Unwrap() http.ResponseWriter so SSE streaming
// and http.ResponseController continue to work.
func PrivateNoStoreMiddleware(headerNames ...string) func(http.Handler) http.Handler {
	var canonical []string
	for _, raw := range headerNames {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			canonical = append(canonical, http.CanonicalHeaderKey(trimmed))
		}
	}
	if len(canonical) == 0 {
		canonical = []string{"Authorization"}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !requestHasAnyHeader(r, canonical) {
				next.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(&privateNoStoreResponseWriter{ResponseWriter: w}, r)
		})
	}
}

func requestHasAnyHeader(r *http.Request, canonicalHeaders []string) bool {
	if r == nil {
		return false
	}
	for _, name := range canonicalHeaders {
		for _, v := range r.Header.Values(name) {
			if strings.TrimSpace(v) != "" {
				return true
			}
		}
	}
	return false
}

type privateNoStoreResponseWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *privateNoStoreResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		w.Header().Set("Cache-Control", privateNoStoreCacheControl)
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *privateNoStoreResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *privateNoStoreResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *privateNoStoreResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
