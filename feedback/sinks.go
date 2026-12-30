package feedback

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ghchinoy/mcpkit/netsec"
	"github.com/ghchinoy/mcpkit/telemetry"
)

const (
	// DefaultJSONLMaxFileBytes caps JSONLSink append-only files at 10 MiB.
	DefaultJSONLMaxFileBytes int64 = 10 << 20

	// DefaultJSONLMaxLineBytes caps a single JSONL feedback record at 16 KiB.
	DefaultJSONLMaxLineBytes = 16 << 10

	defaultWebhookTimeout      = 5 * time.Second
	maxWebhookResponseReadSize = 4096
)

// SlogSink writes accepted feedback entries as structured slog events
// (event="mcp_feedback_received"), preserving request-scoped Cloud Trace
// correlation when a logger is attached to ctx via telemetry.ContextWithLogger.
type SlogSink struct {
	logger *slog.Logger
}

// NewSlogSink creates a SlogSink that logs to logger (or slog.Default() when nil).
func NewSlogSink(logger *slog.Logger) *SlogSink {
	return &SlogSink{logger: logger}
}

// Write emits entry as a structured INFO log record.
func (s *SlogSink) Write(ctx context.Context, entry Entry) error {
	attrs := []any{
		"event", "mcp_feedback_received",
		"feedback_id", entry.ID,
		"category", entry.Category,
		"message", entry.Message,
		"timestamp", entry.Timestamp.UTC().Format(time.RFC3339),
	}
	if entry.ToolName != "" {
		attrs = append(attrs, "tool_name", entry.ToolName)
	}
	if entry.Rating != nil {
		attrs = append(attrs, "rating", *entry.Rating)
	}
	if len(entry.Context) > 0 {
		attrs = append(attrs, "context", entry.Context)
	}
	if entry.ClientName != "" {
		attrs = append(attrs, "client_name", entry.ClientName)
	}
	if entry.ClientVersion != "" {
		attrs = append(attrs, "client_version", entry.ClientVersion)
	}
	if entry.ProtocolVersion != "" {
		attrs = append(attrs, "protocol_version", entry.ProtocolVersion)
	}
	if entry.ServerName != "" {
		attrs = append(attrs, "server_name", entry.ServerName)
	}
	if entry.ServerVersion != "" {
		attrs = append(attrs, "server_version", entry.ServerVersion)
	}
	if entry.Subject != "" {
		attrs = append(attrs, "sub", entry.Subject)
	}
	if entry.ClientID != "" {
		attrs = append(attrs, "client_id", entry.ClientID)
	}

	telemetry.LoggerFromContext(ctx, s.logger).InfoContext(ctx, "mcp feedback received", attrs...)
	return nil
}

// JSONLSink appends feedback entries as newline-delimited JSON records to a
// local file with mutex serialization, symlink refusal, and strict file/line
// size caps.
type JSONLSink struct {
	mu           sync.Mutex
	path         string
	maxFileBytes int64
	maxLineBytes int
}

// JSONLSinkOption configures a JSONLSink.
type JSONLSinkOption func(*JSONLSink)

// WithMaxFileBytes overrides DefaultJSONLMaxFileBytes (10 MiB).
func WithMaxFileBytes(limit int64) JSONLSinkOption {
	return func(s *JSONLSink) {
		if limit > 0 {
			s.maxFileBytes = limit
		}
	}
}

// WithMaxLineBytes overrides DefaultJSONLMaxLineBytes (16 KiB).
func WithMaxLineBytes(limit int) JSONLSinkOption {
	return func(s *JSONLSink) {
		if limit > 0 {
			s.maxLineBytes = limit
		}
	}
}

// NewJSONLSink validates path and returns a bounded append-only JSONL sink.
func NewJSONLSink(path string, opts ...JSONLSinkOption) (*JSONLSink, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("feedback: JSONL file path must not be empty")
	}
	if strings.HasSuffix(trimmed, string(os.PathSeparator)) || strings.HasSuffix(trimmed, "/") {
		return nil, fmt.Errorf("feedback: JSONL file path %q must refer to a file, not a directory", path)
	}
	cleaned := filepath.Clean(trimmed)
	base := filepath.Base(cleaned)
	if base == "" || base == "." || base == ".." || base == string(os.PathSeparator) {
		return nil, fmt.Errorf("feedback: invalid JSONL file path %q", path)
	}
	sink := &JSONLSink{
		path:         cleaned,
		maxFileBytes: DefaultJSONLMaxFileBytes,
		maxLineBytes: DefaultJSONLMaxLineBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(sink)
		}
	}
	return sink, nil
}

// Write marshals entry as a single JSON line and appends it to the configured
// file, enforcing line and total file size bounds while refusing parent and
// target symlinks atomically via os.OpenRoot.
func (s *JSONLSink) Write(ctx context.Context, entry Entry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshaling feedback entry: %w", err)
	}
	line = append(line, '\n')
	if len(line) > s.maxLineBytes {
		return fmt.Errorf("%w: encoded line size %d exceeds max %d bytes", ErrSinkCapacityExceeded, len(line), s.maxLineBytes)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dir := filepath.Dir(s.path)
	base := filepath.Base(s.path)

	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat feedback directory %q: %w", dir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("feedback: refusing to write through symlinked directory %q", dir)
	}
	if !dirInfo.IsDir() {
		return fmt.Errorf("feedback: parent path %q is not a directory", dir)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("opening feedback directory %q: %w", dir, err)
	}
	defer root.Close()

	rootInfo, err := root.Stat(".")
	if err != nil {
		return fmt.Errorf("stat opened feedback directory %q: %w", dir, err)
	}
	if !os.SameFile(dirInfo, rootInfo) {
		return fmt.Errorf("feedback: refusing to write after directory swap on %q", dir)
	}

	if info, err := root.Lstat(base); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("feedback: refusing to write to symlink %q", s.path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("feedback: refusing to write to non-regular file %q", s.path)
		}
		if info.Size()+int64(len(line)) > s.maxFileBytes {
			return fmt.Errorf("%w: file %q would exceed max %d bytes", ErrSinkCapacityExceeded, s.path, s.maxFileBytes)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat feedback file %q: %w", s.path, err)
	}

	file, err := root.OpenFile(base, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("opening feedback file %q: %w", s.path, err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat opened feedback file %q: %w", s.path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("feedback: refusing to write to non-regular file %q", s.path)
	}
	if info.Size()+int64(len(line)) > s.maxFileBytes {
		return fmt.Errorf("%w: file %q would exceed max %d bytes", ErrSinkCapacityExceeded, s.path, s.maxFileBytes)
	}

	if _, err := file.Write(line); err != nil {
		return fmt.Errorf("appending feedback entry to %q: %w", s.path, err)
	}
	return nil
}

// WebhookSink forwards feedback entries as HTTP POST JSON payloads. By default
// it enforces HTTPS endpoints and uses netsec.SafeHTTPClient() for SSRF defense.
type WebhookSink struct {
	endpoint          string
	client            *http.Client
	headers           http.Header
	timeout           time.Duration
	allowInsecureHTTP bool
}

// WebhookSinkOption configures a WebhookSink.
type WebhookSinkOption func(*WebhookSink)

// WithHTTPClient overrides the HTTP client used by WebhookSink. When unset,
// netsec.SafeHTTPClient() is used.
func WithHTTPClient(client *http.Client) WebhookSinkOption {
	return func(s *WebhookSink) {
		s.client = client
	}
}

// WithWebhookHeader adds an HTTP header to every outbound webhook POST request
// (for example, an Authorization bearer token).
func WithWebhookHeader(name, value string) WebhookSinkOption {
	return func(s *WebhookSink) {
		if strings.TrimSpace(name) == "" {
			return
		}
		if s.headers == nil {
			s.headers = make(http.Header)
		}
		s.headers.Set(name, value)
	}
}

// WithWebhookTimeout overrides the timeout passed to netsec.SafeHTTPClient()
// when no custom HTTP client is supplied (default 5s).
func WithWebhookTimeout(timeout time.Duration) WebhookSinkOption {
	return func(s *WebhookSink) {
		if timeout > 0 {
			s.timeout = timeout
		}
	}
}

// WithAllowInsecureHTTP permits http:// webhook endpoints (intended for local
// development or tests; production endpoints should use https://).
func WithAllowInsecureHTTP() WebhookSinkOption {
	return func(s *WebhookSink) {
		s.allowInsecureHTTP = true
	}
}

// NewWebhookSink validates endpoint and constructs an SSRF-safe WebhookSink.
func NewWebhookSink(endpoint string, opts ...WebhookSinkOption) (*WebhookSink, error) {
	sink := &WebhookSink{
		endpoint: strings.TrimSpace(endpoint),
		timeout:  defaultWebhookTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(sink)
		}
	}

	parsed, err := url.Parse(sink.endpoint)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("feedback: invalid webhook URL %q", endpoint)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && !(sink.allowInsecureHTTP && scheme == "http") {
		return nil, fmt.Errorf("feedback: webhook URL %q must use https scheme", endpoint)
	}

	if sink.client == nil {
		sink.client = netsec.SafeHTTPClient(netsec.WithTimeout(sink.timeout))
	}
	return sink, nil
}

func (s *WebhookSink) openWorld() bool {
	return true
}

// Write POSTs entry as JSON to the configured webhook endpoint and returns an
// error if the remote server responds with a non-2xx HTTP status.
func (s *WebhookSink) Write(ctx context.Context, entry Entry) error {
	payload, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshaling webhook feedback entry: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("creating webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for key, values := range s.headers {
		for _, headerVal := range values {
			req.Header.Add(key, headerVal)
		}
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("sending feedback webhook: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWebhookResponseReadSize))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("feedback webhook returned HTTP status %d", resp.StatusCode)
	}
	return nil
}
