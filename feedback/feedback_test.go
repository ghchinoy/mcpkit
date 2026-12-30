package feedback

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ghchinoy/mcpkit/telemetry"
	"github.com/ghchinoy/mcpkit/transport"
	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type memorySink struct {
	mu        sync.Mutex
	entries   []Entry
	writeErr  error
	isOpenWld bool
}

func (m *memorySink) Write(_ context.Context, entry Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.writeErr != nil {
		return m.writeErr
	}
	m.entries = append(m.entries, entry)
	return nil
}

func (m *memorySink) openWorld() bool {
	return m.isOpenWld
}

func (m *memorySink) snapshot() []Entry {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Entry, len(m.entries))
	copy(out, m.entries)
	return out
}

func TestAttach_ValidationErrors(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1.0.0"}, nil)
	sink := &memorySink{}

	tests := []struct {
		name    string
		server  *mcp.Server
		opts    *Options
		wantErr error
	}{
		{name: "nil_server", server: nil, opts: &Options{Sink: sink}, wantErr: ErrNilServer},
		{name: "nil_options", server: server, opts: nil, wantErr: ErrNilSink},
		{name: "nil_sink", server: server, opts: &Options{}, wantErr: ErrNilSink},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Attach(tc.server, tc.opts)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Attach(%v, %+v) err = %v, want %v", tc.server != nil, tc.opts, err, tc.wantErr)
			}
		})
	}
}

func withTokenInfo(t *testing.T, ctx context.Context, info *sdkauth.TokenInfo) context.Context {
	t.Helper()
	var enriched context.Context
	mw := sdkauth.RequireBearerToken(func(_ context.Context, _ string, _ *http.Request) (*sdkauth.TokenInfo, error) {
		return info, nil
	}, nil)
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer test-token")
	mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		enriched = r.Context()
	})).ServeHTTP(httptest.NewRecorder(), req)
	if enriched == nil {
		t.Fatalf("withTokenInfo(%+v) did not attach TokenInfo", info)
	}
	return enriched
}

func startTestMCPClient(t *testing.T, server *mcp.Server, tokenFunc func() *sdkauth.TokenInfo) *mcp.ClientSession {
	t.Helper()
	mux := transport.NewMultiplexer(
		func(*http.Request) *mcp.Server { return server },
		&transport.MultiplexerOptions{Logger: slog.New(slog.DiscardHandler)},
	)
	var handler http.Handler = mux
	if tokenFunc != nil {
		bearerMW := sdkauth.RequireBearerToken(func(_ context.Context, _ string, _ *http.Request) (*sdkauth.TokenInfo, error) {
			info := tokenFunc()
			if info == nil {
				return nil, sdkauth.ErrInvalidToken
			}
			return info, nil
		}, nil)
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tokenFunc() == nil {
				mux.ServeHTTP(w, r)
				return
			}
			r.Header.Set("Authorization", "Bearer test-token")
			bearerMW(mux).ServeHTTP(w, r)
		})
	}

	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	client := mcp.NewClient(&mcp.Implementation{Name: "test-host", Version: "9.8.7"}, nil)
	cs, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             ts.URL,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("client.Connect(%q) err = %v, want nil", ts.URL, err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func TestAttach_EndToEndMetadataAndAnnotations(t *testing.T) {
	sink := &memorySink{}
	fixedTime := time.Date(2026, 12, 28, 12, 30, 0, 0, time.UTC)

	server := mcp.NewServer(&mcp.Implementation{Name: "demo-srv", Version: "2.3.0"}, nil)
	err := Attach(server, &Options{
		Sink:          sink,
		ServerName:    "demo-srv",
		ServerVersion: "2.3.0",
		now:           func() time.Time { return fixedTime },
	})
	if err != nil {
		t.Fatalf("Attach(server, opts) err = %v, want nil", err)
	}

	cs := startTestMCPClient(t, server, func() *sdkauth.TokenInfo {
		return &sdkauth.TokenInfo{
			UserID:     "user-42",
			Scopes:     []string{"feedback:write"},
			Expiration: time.Now().Add(time.Hour),
			Extra:      map[string]any{"client_id": "oauth-client-7"},
		}
	})

	listRes, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatalf("cs.ListTools() err = %v, want nil", err)
	}
	if len(listRes.Tools) != 1 {
		t.Fatalf("cs.ListTools() len = %d, want 1", len(listRes.Tools))
	}
	tool := listRes.Tools[0]
	if tool.Name != DefaultToolName {
		t.Errorf("tool.Name = %q, want %q", tool.Name, DefaultToolName)
	}
	if tool.Annotations == nil {
		t.Fatal("tool.Annotations = nil, want populated annotations")
	}
	if tool.Annotations.ReadOnlyHint {
		t.Error("tool.Annotations.ReadOnlyHint = true, want false")
	}
	if tool.Annotations.DestructiveHint == nil || *tool.Annotations.DestructiveHint {
		t.Errorf("tool.Annotations.DestructiveHint = %v, want false", tool.Annotations.DestructiveHint)
	}
	if tool.Annotations.IdempotentHint {
		t.Error("tool.Annotations.IdempotentHint = true, want false")
	}
	if tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint {
		t.Errorf("tool.Annotations.OpenWorldHint = %v, want false", tool.Annotations.OpenWorldHint)
	}
	if !strings.Contains(tool.Description, "client name and version") {
		t.Errorf("tool.Description = %q, want transparent metadata disclosure", tool.Description)
	}

	callRes, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name: DefaultToolName,
		Arguments: map[string]any{
			"message":   "Dictionary entry for 'star' could cite etymology.",
			"category":  "DATA",
			"tool_name": "dictionary_lookup",
			"rating":    5,
			"context":   map[string]string{"word": "star", "locale": "en"},
		},
	})
	if err != nil {
		t.Fatalf("cs.CallTool(%q) err = %v, want nil", DefaultToolName, err)
	}
	if callRes.IsError {
		t.Fatalf("cs.CallTool(%q).IsError = true, want false; content=%+v", DefaultToolName, callRes.Content)
	}
	if callRes.StructuredContent == nil {
		t.Fatalf("cs.CallTool(%q).StructuredContent = nil, want dual-emit Result", DefaultToolName)
	}

	entries := sink.snapshot()
	if len(entries) != 1 {
		t.Fatalf("sink entries len = %d, want 1", len(entries))
	}
	got := entries[0]
	if !strings.HasPrefix(got.ID, "fb_") {
		t.Errorf("entry.ID = %q, want prefix %q", got.ID, "fb_")
	}
	if !got.Timestamp.Equal(fixedTime) {
		t.Errorf("entry.Timestamp = %v, want %v", got.Timestamp, fixedTime)
	}
	if got.Category != "data" {
		t.Errorf("entry.Category = %q, want %q", got.Category, "data")
	}
	if got.ToolName != "dictionary_lookup" {
		t.Errorf("entry.ToolName = %q, want %q", got.ToolName, "dictionary_lookup")
	}
	if got.Rating == nil || *got.Rating != 5 {
		t.Errorf("entry.Rating = %v, want 5", got.Rating)
	}
	if got.Context["word"] != "star" || got.Context["locale"] != "en" {
		t.Errorf("entry.Context = %+v, want word=star locale=en", got.Context)
	}
	if got.ServerName != "demo-srv" || got.ServerVersion != "2.3.0" {
		t.Errorf("entry server = (%q, %q), want (%q, %q)", got.ServerName, got.ServerVersion, "demo-srv", "2.3.0")
	}
	if got.Subject != "user-42" || got.ClientID != "oauth-client-7" {
		t.Errorf("entry caller = (%q, %q), want (%q, %q)", got.Subject, got.ClientID, "user-42", "oauth-client-7")
	}
	if got.ProtocolVersion == "" {
		t.Error("entry.ProtocolVersion = \"\", want negotiated protocol version")
	}
	if got.ClientName == "" {
		t.Error("entry.ClientName = \"\", want captured client name or fallback")
	}
}

func TestAttach_CustomSubjectExtractorAndOpenWorldDefault(t *testing.T) {
	sink := &memorySink{isOpenWld: true}
	server := mcp.NewServer(&mcp.Implementation{Name: "custom-srv", Version: "1.0.0"}, nil)
	err := Attach(server, &Options{
		Sink:     sink,
		ToolName: "report_issue",
		SubjectExtractor: func(context.Context) (string, string) {
			return "firebase-uid-99", "candir-web"
		},
	})
	if err != nil {
		t.Fatalf("Attach(custom) err = %v, want nil", err)
	}

	cs := startTestMCPClient(t, server, nil)
	listRes, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatalf("cs.ListTools() err = %v, want nil", err)
	}
	if len(listRes.Tools) != 1 || listRes.Tools[0].Name != "report_issue" {
		t.Fatalf("cs.ListTools() = %+v, want single tool %q", listRes.Tools, "report_issue")
	}
	if listRes.Tools[0].Annotations.OpenWorldHint == nil || !*listRes.Tools[0].Annotations.OpenWorldHint {
		t.Errorf("OpenWorldHint = %v, want true for open-world sink", listRes.Tools[0].Annotations.OpenWorldHint)
	}

	callRes, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "report_issue",
		Arguments: map[string]any{"message": "Custom extractor works"},
	})
	if err != nil || callRes.IsError {
		t.Fatalf("cs.CallTool(report_issue) err=%v isError=%v, want success", err, callRes.IsError)
	}
	entries := sink.snapshot()
	if len(entries) != 1 {
		t.Fatalf("sink entries len = %d, want 1", len(entries))
	}
	if entries[0].Subject != "firebase-uid-99" || entries[0].ClientID != "candir-web" {
		t.Errorf("entry caller = (%q, %q), want (%q, %q)", entries[0].Subject, entries[0].ClientID, "firebase-uid-99", "candir-web")
	}
	if entries[0].Category != "other" {
		t.Errorf("default entry.Category = %q, want %q", entries[0].Category, "other")
	}
}

func TestExtractClientInfo_MetaAndNilParams(t *testing.T) {
	// 1. Nil Params must not panic and should fall back to context fallback.
	ctx := telemetry.ContextWithClientFallback(t.Context(), "curl")
	gotName, gotVer := extractClientInfo(ctx, &mcp.CallToolRequest{Params: nil})
	if gotName != "curl" || gotVer != "" {
		t.Errorf("extractClientInfo(nil params) = (%q, %q), want (%q, %q)", gotName, gotVer, "curl", "")
	}

	// 2. MCP 2026-07-28 per-request _meta["io.modelcontextprotocol/clientInfo"] wins.
	reqWithMeta := &mcp.CallToolRequest{
		Params: &mcp.CallToolParamsRaw{
			Meta: mcp.Meta{
				clientInfoMetaKey: map[string]any{
					"name":    "agy-cli",
					"version": "2.0.1",
				},
			},
		},
	}
	gotName, gotVer = extractClientInfo(ctx, reqWithMeta)
	if gotName != "agy-cli" || gotVer != "2.0.1" {
		t.Errorf("extractClientInfo(_meta clientInfo) = (%q, %q), want (%q, %q)", gotName, gotVer, "agy-cli", "2.0.1")
	}
}

func TestSanitizeInlineField_UTF8AndControls(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		maxBytes int
		want     string
	}{
		{name: "elvish_diacritics", input: "círdúnad", maxBytes: 64, want: "círdúnad"},
		{name: "elvish_plural_list", input: "Dúnedain, Dún-edain, Dúnedein", maxBytes: 64, want: "Dúnedain, Dún-edain, Dúnedein"},
		{name: "quenya_diaeresis", input: "Namárië", maxBytes: 64, want: "Namárië"},
		{name: "cjk_and_cyrillic", input: "日本語 / Привет", maxBytes: 64, want: "日本語 / Привет"},
		{name: "strip_c0_del_c1_and_separators", input: "Dún\r\nadan\x00\x7f\u0085\u2028\u2029!", maxBytes: 64, want: "Dúnadan!"},
		{name: "strip_invalid_utf8_byte", input: "Dún\xffadan", maxBytes: 64, want: "Dúnadan"},
		{name: "truncate_before_multibyte_rune", input: "círdúnad", maxBytes: 2, want: "c"},
		{name: "truncate_exact_multibyte_rune", input: "círdúnad", maxBytes: 3, want: "cí"},
		{name: "zero_max_bytes", input: "Dúnadan", maxBytes: 0, want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeInlineField(tc.input, tc.maxBytes)
			if got != tc.want {
				t.Errorf("sanitizeInlineField(%q, %d) = %q, want %q", tc.input, tc.maxBytes, got, tc.want)
			}
			if !utf8.ValidString(got) {
				t.Errorf("sanitizeInlineField(%q, %d) produced invalid UTF-8 %q", tc.input, tc.maxBytes, got)
			}
		})
	}
}

func TestFeedbackHandler_PreservesUTF8InMessageAndContext(t *testing.T) {
	sink := &memorySink{}
	h := newFeedbackHandler(normalizeOptions(&Options{
		Sink:      sink,
		RateLimit: RateLimitConfig{Disabled: true},
	}))

	res, out, err := h.handle(t.Context(), nil, Args{
		Message:  "Check lemma 'círdúnad' and 'Dúnadan' (Namárië).",
		Category: "data",
		Context: map[string]string{
			"query":    "círdúnad\r\n\x00\x7f",
			"lemma":    "Dúnadan",
			"forms":    "Dúnedain, Dún-edain, Dúnedein",
			"greeting": "Namárië",
		},
	})
	if err != nil || res.IsError || out == nil || !out.Accepted {
		t.Fatalf("handle(UTF-8 feedback) err=%v isError=%v out=%+v, want accepted", err, res.IsError, out)
	}

	entries := sink.snapshot()
	if len(entries) != 1 {
		t.Fatalf("sink entries len = %d, want 1", len(entries))
	}
	got := entries[0]
	if got.Message != "Check lemma 'círdúnad' and 'Dúnadan' (Namárië)." {
		t.Errorf("entry.Message = %q, want UTF-8 preserved", got.Message)
	}
	wantCtx := map[string]string{
		"query":    "círdúnad",
		"lemma":    "Dúnadan",
		"forms":    "Dúnedain, Dún-edain, Dúnedein",
		"greeting": "Namárië",
	}
	for key, wantVal := range wantCtx {
		if gotVal := got.Context[key]; gotVal != wantVal {
			t.Errorf("entry.Context[%q] = %q, want %q", key, gotVal, wantVal)
		}
	}
}

func TestFeedbackHandler_InputValidation(t *testing.T) {
	sink := &memorySink{}
	h := newFeedbackHandler(normalizeOptions(&Options{
		Sink:                 sink,
		MaxMessageBytes:      32,
		MaxContextEntries:    2,
		MaxContextTotalBytes: 20,
		RateLimit:            RateLimitConfig{Disabled: true},
	}))

	zero := 0
	six := 6
	three := 3

	tests := []struct {
		name        string
		args        Args
		wantIsError bool
		wantSubstr  string
	}{
		{
			name:        "empty_message",
			args:        Args{Message: "   "},
			wantIsError: true,
			wantSubstr:  "message is required",
		},
		{
			name:        "oversized_message",
			args:        Args{Message: strings.Repeat("a", 33)},
			wantIsError: true,
			wantSubstr:  "exceeds maximum size of 32 bytes",
		},
		{
			name:        "invalid_category",
			args:        Args{Message: "hello", Category: "billing"},
			wantIsError: true,
			wantSubstr:  "invalid category",
		},
		{
			name:        "rating_too_low",
			args:        Args{Message: "hello", Rating: &zero},
			wantIsError: true,
			wantSubstr:  "out of range",
		},
		{
			name:        "rating_too_high",
			args:        Args{Message: "hello", Rating: &six},
			wantIsError: true,
			wantSubstr:  "out of range",
		},
		{
			name:        "oversized_tool_name",
			args:        Args{Message: "hello", ToolName: strings.Repeat("t", DefaultMaxToolNameBytes+1)},
			wantIsError: true,
			wantSubstr:  "tool_name exceeds maximum",
		},
		{
			name:        "too_many_context_entries",
			args:        Args{Message: "hello", Context: map[string]string{"a": "1", "b": "2", "c": "3"}},
			wantIsError: true,
			wantSubstr:  "maximum allowed is 2",
		},
		{
			name:        "empty_context_key",
			args:        Args{Message: "hello", Context: map[string]string{"  ": "val"}},
			wantIsError: true,
			wantSubstr:  "keys cannot be empty",
		},
		{
			name:        "context_total_bytes_exceeded",
			args:        Args{Message: "hello", Context: map[string]string{"k1": "1234567890", "k2": "1234567890"}},
			wantIsError: true,
			wantSubstr:  "total size exceeds",
		},
		{
			name:        "valid_entry",
			args:        Args{Message: "Works cleanly", Category: "ux", Rating: &three, Context: map[string]string{"k": "v"}},
			wantIsError: false,
			wantSubstr:  "Feedback recorded",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, out, err := h.handle(t.Context(), nil, tc.args)
			if err != nil {
				t.Fatalf("handle(%+v) err = %v, want nil", tc.args, err)
			}
			if res.IsError != tc.wantIsError {
				t.Errorf("handle(%+v).IsError = %v, want %v", tc.args, res.IsError, tc.wantIsError)
			}
			if tc.wantIsError && out != nil {
				t.Errorf("handle(%+v) structured Result = %+v, want nil on error", tc.args, out)
			}
			if !tc.wantIsError && (out == nil || !out.Accepted) {
				t.Errorf("handle(%+v) structured Result = %+v, want Accepted=true", tc.args, out)
			}
			text := res.Content[0].(*mcp.TextContent).Text
			if !strings.Contains(text, tc.wantSubstr) {
				t.Errorf("handle(%+v) text = %q, want substring %q", tc.args, text, tc.wantSubstr)
			}
		})
	}
}

func TestFeedbackHandler_RateLimitAndIsolation(t *testing.T) {
	sink := &memorySink{}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	h := newFeedbackHandler(normalizeOptions(&Options{
		Sink: sink,
		RateLimit: RateLimitConfig{
			PerHour:    2,
			Burst:      2,
			MaxEntries: 2,
		},
		now: clock,
	}))

	ctxFor := func(user string) context.Context {
		return withTokenInfo(t, t.Context(), &sdkauth.TokenInfo{
			UserID:     user,
			Expiration: time.Now().Add(time.Hour),
		})
	}

	for attempt := range 2 {
		res, _, err := h.handle(ctxFor("alice"), nil, Args{Message: fmt.Sprintf("msg %d", attempt)})
		if err != nil || res.IsError {
			t.Fatalf("alice attempt %d: err=%v isError=%v, want accepted", attempt, err, res.IsError)
		}
	}

	// Third call for alice exceeds burst=2.
	res, _, err := h.handle(ctxFor("alice"), nil, Args{Message: "burst exceeded"})
	if err != nil || !res.IsError {
		t.Fatalf("alice 3rd attempt: err=%v isError=%v, want rate-limited error", err, res.IsError)
	}

	// Bob gets an independent bucket.
	res, _, err = h.handle(ctxFor("bob"), nil, Args{Message: "bob first"})
	if err != nil || res.IsError {
		t.Fatalf("bob 1st attempt: err=%v isError=%v, want accepted", err, res.IsError)
	}

	// Flood beyond MaxEntries=2 routes through shared overflow bucket without evicting active alice/bob.
	for i := range 3 {
		_, _, _ = h.handle(ctxFor(fmt.Sprintf("flood-%d", i)), nil, Args{Message: "flood"})
	}
	res, _, _ = h.handle(ctxFor("flood-final"), nil, Args{Message: "overflow exhausted"})
	if !res.IsError {
		t.Error("overflow caller after burst = accepted, want rate-limited")
	}

	// Advance clock by 30 minutes (refills 1 token at 2/hour) -> alice is allowed again.
	mu.Lock()
	now = now.Add(30 * time.Minute)
	mu.Unlock()

	res, _, err = h.handle(ctxFor("alice"), nil, Args{Message: "after refill"})
	if err != nil || res.IsError {
		t.Fatalf("alice after 30m refill: err=%v isError=%v, want accepted", err, res.IsError)
	}
}

func TestFeedbackHandler_SpoofedClientNameCannotBypassRateLimit(t *testing.T) {
	sink := &memorySink{}
	h := newFeedbackHandler(normalizeOptions(&Options{
		Sink: sink,
		RateLimit: RateLimitConfig{
			PerHour:    2,
			Burst:      2,
			MaxEntries: 4,
		},
	}))

	// Unauthenticated caller rotating _meta clientInfo.name and User-Agent fallback
	// must share the single "anonymous" bucket and cannot fill MaxEntries.
	for i := range 6 {
		ctx := telemetry.ContextWithClientFallback(t.Context(), fmt.Sprintf("spoof-ua-%d", i))
		req := &mcp.CallToolRequest{
			Params: &mcp.CallToolParamsRaw{
				Meta: mcp.Meta{
					clientInfoMetaKey: map[string]any{
						"name": fmt.Sprintf("spoof-client-%d", i),
					},
				},
			},
		}
		res, _, err := h.handle(ctx, req, Args{Message: fmt.Sprintf("probe %d", i)})
		if err != nil {
			t.Fatalf("handle(spoof %d) err = %v, want nil", i, err)
		}
		wantErr := i >= 2
		if res.IsError != wantErr {
			t.Errorf("handle(spoof %d).IsError = %v, want %v", i, res.IsError, wantErr)
		}
	}

	// Authenticated caller must still get its own fresh bucket (not starved by overflow).
	authCtx := withTokenInfo(t, t.Context(), &sdkauth.TokenInfo{
		UserID:     "legit-user",
		Expiration: time.Now().Add(time.Hour),
	})
	res, _, err := h.handle(authCtx, nil, Args{Message: "authenticated user feedback"})
	if err != nil || res.IsError {
		t.Fatalf("handle(legit-user after spoof probes) err=%v isError=%v, want accepted", err, res.IsError)
	}
	entries := sink.snapshot()
	if len(entries) != 3 {
		t.Fatalf("sink entries = %d, want 3 (2 anonymous + 1 legit-user)", len(entries))
	}
	if entries[0].ClientName != "spoof-client-0" {
		t.Errorf("entries[0].ClientName = %q, want telemetry metadata preserved", entries[0].ClientName)
	}
}

func TestAttach_RequiredScopeAndAuthorizer(t *testing.T) {
	sink := &memorySink{}
	server := mcp.NewServer(&mcp.Implementation{Name: "auth-srv", Version: "1.0.0"}, nil)
	err := Attach(server, &Options{
		Sink:          sink,
		RequiredScope: "feedback:write",
		Authorizer: func(ctx context.Context) error {
			info := sdkauth.TokenInfoFromContext(ctx)
			if info != nil && info.UserID == "blocked-user" {
				return errors.New("account suspended")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Attach(auth) err = %v, want nil", err)
	}

	var currentToken *sdkauth.TokenInfo
	var tokenMu sync.Mutex
	setToken := func(info *sdkauth.TokenInfo) {
		tokenMu.Lock()
		defer tokenMu.Unlock()
		currentToken = info
	}

	cs := startTestMCPClient(t, server, func() *sdkauth.TokenInfo {
		tokenMu.Lock()
		defer tokenMu.Unlock()
		return currentToken
	})

	// 1. Missing required scope.
	setToken(&sdkauth.TokenInfo{UserID: "u1", Scopes: []string{"tools:read"}, Expiration: time.Now().Add(time.Hour)})
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      DefaultToolName,
		Arguments: map[string]any{"message": "no scope"},
	})
	if err != nil || !res.IsError {
		t.Fatalf("CallTool without scope: err=%v isError=%v, want IsError=true", err, res.IsError)
	}

	// 2. Has scope but rejected by Authorizer.
	setToken(&sdkauth.TokenInfo{UserID: "blocked-user", Scopes: []string{"feedback:write"}, Expiration: time.Now().Add(time.Hour)})
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      DefaultToolName,
		Arguments: map[string]any{"message": "blocked"},
	})
	if err != nil || !res.IsError {
		t.Fatalf("CallTool for blocked-user: err=%v isError=%v, want IsError=true", err, res.IsError)
	}
	if len(sink.snapshot()) != 0 {
		t.Fatalf("sink entries after denied calls = %d, want 0", len(sink.snapshot()))
	}

	// 3. Allowed caller succeeds.
	setToken(&sdkauth.TokenInfo{UserID: "good-user", Scopes: []string{"feedback:write"}, Expiration: time.Now().Add(time.Hour)})
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      DefaultToolName,
		Arguments: map[string]any{"message": "authorized feedback"},
	})
	if err != nil || res.IsError {
		t.Fatalf("CallTool for good-user: err=%v isError=%v, want accepted", err, res.IsError)
	}
	if len(sink.snapshot()) != 1 {
		t.Fatalf("sink entries after allowed call = %d, want 1", len(sink.snapshot()))
	}
}

func TestAttach_SharedRateLimiterAcrossPerRequestServers(t *testing.T) {
	sink := &memorySink{}
	sharedLimiter := NewRateLimiter(RateLimitConfig{PerHour: 1, Burst: 2})

	// Simulate a stateless server that constructs a fresh *mcp.Server per HTTP POST.
	mux := transport.NewMultiplexer(
		func(*http.Request) *mcp.Server {
			srv := mcp.NewServer(&mcp.Implementation{Name: "per-req-srv", Version: "1.0.0"}, nil)
			if err := Attach(srv, &Options{
				Sink:        sink,
				RateLimiter: sharedLimiter,
			}); err != nil {
				t.Errorf("Attach(per-request server) err = %v, want nil", err)
			}
			return srv
		},
		&transport.MultiplexerOptions{Logger: slog.New(slog.DiscardHandler)},
	)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	client := mcp.NewClient(&mcp.Implementation{Name: "stateless-client", Version: "1.0.0"}, nil)
	cs, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             ts.URL,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("client.Connect(%q) err = %v, want nil", ts.URL, err)
	}
	t.Cleanup(func() { _ = cs.Close() })

	for attempt := range 2 {
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
			Name:      DefaultToolName,
			Arguments: map[string]any{"message": fmt.Sprintf("attempt %d", attempt)},
		})
		if err != nil || res.IsError {
			t.Fatalf("per-request CallTool attempt %d: err=%v isError=%v, want accepted", attempt, err, res.IsError)
		}
	}

	// Third request hits a brand-new *mcp.Server instance but shares the exhausted limiter.
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      DefaultToolName,
		Arguments: map[string]any{"message": "exceeds shared burst"},
	})
	if err != nil || !res.IsError {
		t.Fatalf("per-request CallTool 3rd attempt: err=%v isError=%v, want rate-limited error", err, res.IsError)
	}
	if len(sink.snapshot()) != 2 {
		t.Errorf("sink entries = %d, want 2", len(sink.snapshot()))
	}

	disabledLimiter := NewRateLimiter(RateLimitConfig{Disabled: true})
	if !disabledLimiter.Allow("any-caller") {
		t.Error("NewRateLimiter(Disabled: true).Allow(\"any-caller\") = false, want true")
	}
}

func TestAttach_RequiredScopesORAndTokenInfoExtractor(t *testing.T) {
	type customTokenKey struct{}

	sink := &memorySink{}
	server := mcp.NewServer(&mcp.Implementation{Name: "pat-srv", Version: "1.0.0"}, nil)
	err := Attach(server, &Options{
		Sink:           sink,
		RequiredScope:  "feedback:write",
		RequiredScopes: []string{"mcp:write", "feedback:write"},
		TokenInfoExtractor: func(ctx context.Context) *sdkauth.TokenInfo {
			info, _ := ctx.Value(customTokenKey{}).(*sdkauth.TokenInfo)
			return info
		},
		RateLimit: RateLimitConfig{Disabled: true},
	})
	if err != nil {
		t.Fatalf("Attach(RequiredScopes + TokenInfoExtractor) err = %v, want nil", err)
	}

	var currentToken *sdkauth.TokenInfo
	var tokenMu sync.Mutex
	setToken := func(info *sdkauth.TokenInfo) {
		tokenMu.Lock()
		defer tokenMu.Unlock()
		currentToken = info
	}

	mux := transport.NewMultiplexer(
		func(*http.Request) *mcp.Server { return server },
		&transport.MultiplexerOptions{Logger: slog.New(slog.DiscardHandler)},
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenMu.Lock()
		tok := currentToken
		tokenMu.Unlock()
		if tok != nil {
			r = r.WithContext(context.WithValue(r.Context(), customTokenKey{}, tok))
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)

	client := mcp.NewClient(&mcp.Implementation{Name: "pat-host", Version: "1.0.0"}, nil)
	cs, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             ts.URL,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("client.Connect(%q) err = %v, want nil", ts.URL, err)
	}
	t.Cleanup(func() { _ = cs.Close() })

	// 1. Missing token in custom context key is rejected.
	setToken(nil)
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      DefaultToolName,
		Arguments: map[string]any{"message": "unauthenticated"},
	})
	if err != nil || !res.IsError {
		t.Fatalf("CallTool(nil custom token): err=%v isError=%v, want IsError=true", err, res.IsError)
	}

	// 2. Insufficient scope is rejected with OR scope list.
	setToken(&sdkauth.TokenInfo{UserID: "pat-user-1", Scopes: []string{"books:read"}})
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      DefaultToolName,
		Arguments: map[string]any{"message": "read-only token"},
	})
	if err != nil || !res.IsError {
		t.Fatalf("CallTool(insufficient scope): err=%v isError=%v, want IsError=true", err, res.IsError)
	}
	deniedText := res.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(deniedText, `"feedback:write", "mcp:write"`) {
		t.Errorf("CallTool(insufficient scope) text = %q, want both scopes listed", deniedText)
	}

	// 3. Matching second OR scope succeeds and populates Subject + ClientID via TokenInfoExtractor.
	setToken(&sdkauth.TokenInfo{
		UserID: "pat-user-2",
		Scopes: []string{"mcp:write"},
		Extra:  map[string]any{"client_id": "bookmobile-pat"},
	})
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      DefaultToolName,
		Arguments: map[string]any{"message": "accepted via mcp:write"},
	})
	if err != nil || res.IsError {
		t.Fatalf("CallTool(mcp:write): err=%v isError=%v, want accepted", err, res.IsError)
	}

	entries := sink.snapshot()
	if len(entries) != 1 {
		t.Fatalf("sink entries = %d, want 1", len(entries))
	}
	if entries[0].Subject != "pat-user-2" || entries[0].ClientID != "bookmobile-pat" {
		t.Errorf("entry caller = (%q, %q), want (%q, %q)", entries[0].Subject, entries[0].ClientID, "pat-user-2", "bookmobile-pat")
	}

	// 4. Default go-sdk TokenInfoFromContext path also honors RequiredScopes OR.
	sink2 := &memorySink{}
	srv2 := mcp.NewServer(&mcp.Implementation{Name: "sdk-or-srv", Version: "1.0.0"}, nil)
	if err := Attach(srv2, &Options{
		Sink:           sink2,
		RequiredScopes: []string{"feedback:write", "books:write"},
		RateLimit:      RateLimitConfig{Disabled: true},
	}); err != nil {
		t.Fatalf("Attach(sdk RequiredScopes) err = %v, want nil", err)
	}
	cs2 := startTestMCPClient(t, srv2, func() *sdkauth.TokenInfo {
		return &sdkauth.TokenInfo{
			UserID:     "oauth-user",
			Scopes:     []string{"books:write"},
			Expiration: time.Now().Add(time.Hour),
		}
	})
	res, err = cs2.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      DefaultToolName,
		Arguments: map[string]any{"message": "accepted via sdk RequiredScopes"},
	})
	if err != nil || res.IsError {
		t.Fatalf("CallTool(sdk books:write): err=%v isError=%v, want accepted", err, res.IsError)
	}
	if len(sink2.snapshot()) != 1 {
		t.Errorf("sink2 entries = %d, want 1", len(sink2.snapshot()))
	}
}

func TestFeedbackHandler_SinkErrorRedacted(t *testing.T) {
	var logBuf bytes.Buffer
	logger := telemetry.NewCloudLoggingLogger(&logBuf, slog.LevelInfo)
	sink := &memorySink{writeErr: errors.New("dial tcp 10.0.0.5:5432: connection refused /secret/path")}

	h := newFeedbackHandler(normalizeOptions(&Options{
		Sink:   sink,
		Logger: logger,
	}))

	res, out, err := h.handle(t.Context(), nil, Args{Message: "trigger sink error"})
	if err != nil {
		t.Fatalf("handle(sink error) err = %v, want nil", err)
	}
	if !res.IsError || out != nil {
		t.Fatalf("handle(sink error) isError=%v out=%v, want IsError=true and nil Result", res.IsError, out)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	if strings.Contains(text, "10.0.0.5") || strings.Contains(text, "/secret/path") {
		t.Errorf("handle(sink error) text = %q, leaked internal sink error", text)
	}
	if !strings.Contains(logBuf.String(), "mcp_feedback_write_failed") {
		t.Errorf("server log = %q, want event mcp_feedback_write_failed", logBuf.String())
	}
}

func TestSlogSink(t *testing.T) {
	var logBuf bytes.Buffer
	baseLogger := telemetry.NewCloudLoggingLogger(&logBuf, slog.LevelInfo)
	reqLogger := baseLogger.With("logging.googleapis.com/trace", "projects/demo/traces/0123456789abcdef0123456789abcdef")

	sink := NewSlogSink(slog.New(slog.DiscardHandler))
	rating := 4
	entry := Entry{
		ID:            "fb_1234",
		Timestamp:     time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		Message:       "Great speed",
		Category:      "ux",
		ToolName:      "echo",
		Rating:        &rating,
		ClientName:    "claude-code",
		ClientVersion: "1.2.3",
		Subject:       "user-1",
	}

	ctx := telemetry.ContextWithLogger(t.Context(), reqLogger)
	if err := sink.Write(ctx, entry); err != nil {
		t.Fatalf("SlogSink.Write(%+v) err = %v, want nil", entry, err)
	}

	var rec map[string]any
	if err := json.Unmarshal(logBuf.Bytes(), &rec); err != nil {
		t.Fatalf("json.Unmarshal(slog output) err = %v; raw=%q", err, logBuf.String())
	}
	if rec["event"] != "mcp_feedback_received" {
		t.Errorf("slog event = %v, want %q", rec["event"], "mcp_feedback_received")
	}
	if rec["feedback_id"] != "fb_1234" || rec["sub"] != "user-1" {
		t.Errorf("slog record = %+v, want feedback_id=fb_1234 sub=user-1", rec)
	}
	if rec["logging.googleapis.com/trace"] == "" {
		t.Errorf("slog record = %+v, want Cloud Trace field preserved", rec)
	}
}

func TestJSONLSink_ConcurrentBoundsAndSymlinkRefusal(t *testing.T) {
	if _, err := NewJSONLSink("   "); err == nil {
		t.Fatal("NewJSONLSink(\"   \") err = nil, want error")
	}

	dir := t.TempDir()
	outPath := filepath.Join(dir, "feedback.jsonl")
	sink, err := NewJSONLSink(outPath)
	if err != nil {
		t.Fatalf("NewJSONLSink(%q) err = %v, want nil", outPath, err)
	}

	const workers = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			entry := Entry{
				ID:        fmt.Sprintf("fb_%02d", idx),
				Timestamp: time.Now().UTC(),
				Message:   fmt.Sprintf("concurrent entry %d", idx),
				Category:  "bug",
			}
			errCh <- sink.Write(t.Context(), entry)
		}(i)
	}
	wg.Wait()
	close(errCh)

	for writeErr := range errCh {
		if writeErr != nil {
			t.Fatalf("concurrent JSONLSink.Write err = %v, want nil", writeErr)
		}
	}

	file, err := os.Open(outPath)
	if err != nil {
		t.Fatalf("os.Open(%q) err = %v", outPath, err)
	}
	defer file.Close()

	lineCount := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var decoded Entry
		if err := json.Unmarshal(scanner.Bytes(), &decoded); err != nil {
			t.Fatalf("invalid JSONL line %q: %v", scanner.Text(), err)
		}
		lineCount++
	}
	if lineCount != workers {
		t.Errorf("JSONL line count = %d, want %d", lineCount, workers)
	}

	// Verify MaxFileBytes cap.
	cappedPath := filepath.Join(dir, "capped.jsonl")
	cappedSink, err := NewJSONLSink(cappedPath, WithMaxFileBytes(120))
	if err != nil {
		t.Fatalf("NewJSONLSink(capped) err = %v", err)
	}
	sample := Entry{ID: "fb_cap", Timestamp: time.Now().UTC(), Message: "short", Category: "other"}
	if err := cappedSink.Write(t.Context(), sample); err != nil {
		t.Fatalf("cappedSink 1st Write err = %v, want nil", err)
	}
	if err := cappedSink.Write(t.Context(), sample); !errors.Is(err, ErrSinkCapacityExceeded) {
		t.Errorf("cappedSink 2nd Write err = %v, want ErrSinkCapacityExceeded", err)
	}

	// Verify MaxLineBytes cap.
	smallLineSink, err := NewJSONLSink(filepath.Join(dir, "small.jsonl"), WithMaxLineBytes(32))
	if err != nil {
		t.Fatalf("NewJSONLSink(small) err = %v", err)
	}
	if err := smallLineSink.Write(t.Context(), sample); !errors.Is(err, ErrSinkCapacityExceeded) {
		t.Errorf("smallLineSink.Write err = %v, want ErrSinkCapacityExceeded", err)
	}

	// Verify symlink refusal.
	linkPath := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(outPath, linkPath); err != nil {
		t.Fatalf("os.Symlink(%q, %q) err = %v", outPath, linkPath, err)
	}
	linkSink, err := NewJSONLSink(linkPath)
	if err != nil {
		t.Fatalf("NewJSONLSink(symlink) err = %v", err)
	}
	if err := linkSink.Write(t.Context(), sample); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("linkSink.Write(%q) err = %v, want symlink refusal", linkPath, err)
	}

	// Verify directory-like paths are rejected at construction.
	for _, badPath := range []string{dir + "/", ".", ".."} {
		if _, err := NewJSONLSink(badPath); err == nil {
			t.Errorf("NewJSONLSink(%q) err = nil, want validation error", badPath)
		}
	}

	// Verify parent-directory symlink refusal.
	outsideDir := t.TempDir()
	linkDir := filepath.Join(dir, "parent-link")
	if err := os.Symlink(outsideDir, linkDir); err != nil {
		t.Fatalf("os.Symlink(%q, %q) err = %v", outsideDir, linkDir, err)
	}
	parentLinkSink, err := NewJSONLSink(filepath.Join(linkDir, "canary.jsonl"))
	if err != nil {
		t.Fatalf("NewJSONLSink(parent symlink) err = %v", err)
	}
	if err := parentLinkSink.Write(t.Context(), sample); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("parentLinkSink.Write() err = %v, want symlink refusal", err)
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "canary.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("parent-directory symlink wrote outside file: stat err = %v, want ErrNotExist", err)
	}

	// Verify concurrent final-component symlink TOCTOU swap never writes to out-of-root canary.
	raceDir := t.TempDir()
	raceTarget := filepath.Join(raceDir, "feedback.jsonl")
	canaryPath := filepath.Join(outsideDir, "toctou-canary.jsonl")
	if err := os.WriteFile(canaryPath, nil, 0o600); err != nil {
		t.Fatalf("os.WriteFile(%q) err = %v", canaryPath, err)
	}
	raceSink, err := NewJSONLSink(raceTarget)
	if err != nil {
		t.Fatalf("NewJSONLSink(%q) err = %v", raceTarget, err)
	}
	var stop atomic.Bool
	var swapWG sync.WaitGroup
	swapWG.Add(1)
	go func() {
		defer swapWG.Done()
		for !stop.Load() {
			_ = os.Remove(raceTarget)
			_ = os.Symlink(canaryPath, raceTarget)
			_ = os.Remove(raceTarget)
		}
	}()
	for i := range 60 {
		_ = raceSink.Write(t.Context(), Entry{
			ID:        fmt.Sprintf("fb_race_%d", i),
			Timestamp: time.Now().UTC(),
			Message:   "canary-toctou-race",
			Category:  "bug",
		})
	}
	stop.Store(true)
	swapWG.Wait()

	canaryBytes, err := os.ReadFile(canaryPath)
	if err != nil {
		t.Fatalf("os.ReadFile(%q) err = %v", canaryPath, err)
	}
	if len(canaryBytes) != 0 {
		t.Errorf("TOCTOU race wrote %d bytes to out-of-root canary %q: %q", len(canaryBytes), canaryPath, string(canaryBytes))
	}
}

func TestWebhookSink_TLSHeadersErrorsAndSSRF(t *testing.T) {
	if _, err := NewWebhookSink("http://example.com/hook"); err == nil {
		t.Fatal("NewWebhookSink(http://) err = nil, want https scheme enforcement")
	}
	if _, err := NewWebhookSink("not a url"); err == nil {
		t.Fatal("NewWebhookSink(invalid) err = nil, want error")
	}

	var received Entry
	var gotAuth string
	statusCode := http.StatusAccepted

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(statusCode)
	}))
	defer ts.Close()

	sink, err := NewWebhookSink(
		ts.URL,
		WithHTTPClient(ts.Client()),
		WithWebhookHeader("Authorization", "Bearer test-secret"),
	)
	if err != nil {
		t.Fatalf("NewWebhookSink(%q) err = %v, want nil", ts.URL, err)
	}
	if !sink.openWorld() {
		t.Error("WebhookSink.openWorld() = false, want true")
	}

	sample := Entry{
		ID:        "fb_hook",
		Timestamp: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		Message:   "webhook delivery",
		Category:  "feature",
	}
	if err := sink.Write(t.Context(), sample); err != nil {
		t.Fatalf("WebhookSink.Write(%+v) err = %v, want nil", sample, err)
	}
	if gotAuth != "Bearer test-secret" {
		t.Errorf("webhook Authorization header = %q, want %q", gotAuth, "Bearer test-secret")
	}
	if received.ID != sample.ID || received.Message != sample.Message {
		t.Errorf("webhook received = %+v, want ID=%q Message=%q", received, sample.ID, sample.Message)
	}

	// Non-2xx returns error.
	statusCode = http.StatusBadGateway
	if err := sink.Write(t.Context(), sample); err == nil || !strings.Contains(err.Error(), "502") {
		t.Errorf("WebhookSink.Write(502) err = %v, want status 502 error", err)
	}

	// Default SafeHTTPClient blocks loopback SSRF.
	ssrfSink, err := NewWebhookSink(ts.URL, WithWebhookTimeout(2*time.Second))
	if err != nil {
		t.Fatalf("NewWebhookSink(ssrf) err = %v, want nil", err)
	}
	if err := ssrfSink.Write(t.Context(), sample); err == nil || !strings.Contains(err.Error(), "SSRF") {
		t.Errorf("default WebhookSink.Write(%q) err = %v, want SSRF loopback block", ts.URL, err)
	}
}
