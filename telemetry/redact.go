package telemetry

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
)

// RedactedValue is the default placeholder written in place of scrubbed secrets.
const RedactedValue = "[REDACTED]"

const maxAnyRedactionDepth = 8

var (
	bearerPattern = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{4,}`)
	apiKeyPattern = regexp.MustCompile(`\b(?:AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,})\b`)

	defaultSensitiveKeys = []string{
		"authorization",
		"proxy-authorization",
		"cookie",
		"set-cookie",
		"password",
		"passwd",
		"secret",
		"token",
		"api_key",
		"apikey",
		"access_token",
		"refresh_token",
		"id_token",
		"client_secret",
		"private_key",
		"x-api-key",
	}

	defaultSensitiveSuffixes = []string{
		"_api_key",
		"_apikey",
		"_token",
		"_secret",
		"_password",
		"_passwd",
		"_private_key",
		"_credential",
		"_credentials",
	}
)

type redactionConfig struct {
	replacement string
	exactKeys   map[string]struct{}
	suffixes    []string
	literals    []string
}

// RedactionOption configures NewRedactingHandler.
type RedactionOption func(*redactionConfig)

// WithRedactedLiterals registers exact secret strings (such as runtime API keys
// or static Bearer tokens) to scrub from log messages, string attributes, and
// error values. Empty strings are ignored.
func WithRedactedLiterals(secrets ...string) RedactionOption {
	return func(c *redactionConfig) {
		for _, s := range secrets {
			if s != "" {
				c.literals = append(c.literals, s)
			}
		}
	}
}

// WithSensitiveKeys adds case-insensitive exact attribute keys whose values
// will be replaced with the redaction placeholder.
func WithSensitiveKeys(keys ...string) RedactionOption {
	return func(c *redactionConfig) {
		for _, k := range keys {
			if norm := strings.ToLower(strings.TrimSpace(k)); norm != "" {
				c.exactKeys[norm] = struct{}{}
			}
		}
	}
}

// WithSensitiveKeySuffixes adds case-insensitive attribute key suffixes whose
// values will be replaced with the redaction placeholder.
func WithSensitiveKeySuffixes(suffixes ...string) RedactionOption {
	return func(c *redactionConfig) {
		for _, s := range suffixes {
			if norm := strings.ToLower(strings.TrimSpace(s)); norm != "" {
				c.suffixes = append(c.suffixes, norm)
			}
		}
	}
}

// WithReplacement overrides RedactedValue as the placeholder string.
func WithReplacement(placeholder string) RedactionOption {
	return func(c *redactionConfig) {
		if placeholder != "" {
			c.replacement = placeholder
		}
	}
}

type redactingHandler struct {
	next           slog.Handler
	replacement    string
	exactKeys      map[string]struct{}
	maxExactKeyLen int
	suffixes       []string
	replacer       *strings.Replacer
	redactAll      bool
}

// NewRedactingHandler wraps next so sensitive attribute keys, Authorization
// Bearer tokens, common API key patterns, and caller-supplied literal secrets
// are scrubbed from log messages, string attributes, error values, WithAttrs,
// and nested slog groups before records reach next.
//
// Because it wraps any slog.Handler without replacing HandlerOptions.ReplaceAttr,
// it composes cleanly with NewCloudLoggingLogger, NewStderrLogger, and
// WithMinLevel.
func NewRedactingHandler(next slog.Handler, opts ...RedactionOption) slog.Handler {
	if next == nil {
		next = slog.Default().Handler()
	}
	cfg := redactionConfig{
		replacement: RedactedValue,
		exactKeys:   make(map[string]struct{}, len(defaultSensitiveKeys)),
		suffixes:    append([]string(nil), defaultSensitiveSuffixes...),
	}
	for _, k := range defaultSensitiveKeys {
		cfg.exactKeys[k] = struct{}{}
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	maxExact := 0
	for k := range cfg.exactKeys {
		if len(k) > maxExact {
			maxExact = len(k)
		}
	}

	var replacer *strings.Replacer
	if len(cfg.literals) > 0 {
		pairs := make([]string, 0, len(cfg.literals)*2)
		for _, lit := range cfg.literals {
			pairs = append(pairs, lit, cfg.replacement)
		}
		replacer = strings.NewReplacer(pairs...)
	}

	return &redactingHandler{
		next:           next,
		replacement:    cfg.replacement,
		exactKeys:      cfg.exactKeys,
		maxExactKeyLen: maxExact,
		suffixes:       cfg.suffixes,
		replacer:       replacer,
	}
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *redactingHandler) Handle(ctx context.Context, r slog.Record) error {
	scrubbedMsg := h.scrubString(r.Message)
	changed := scrubbedMsg != r.Message

	numAttrs := r.NumAttrs()
	if numAttrs == 0 {
		if !changed {
			return h.next.Handle(ctx, r)
		}
		cloned := slog.NewRecord(r.Time, r.Level, scrubbedMsg, r.PC)
		return h.next.Handle(ctx, cloned)
	}

	var stackAttrs [16]slog.Attr
	attrs := stackAttrs[:0]
	if numAttrs > len(stackAttrs) {
		attrs = make([]slog.Attr, 0, numAttrs)
	}
	r.Attrs(func(a slog.Attr) bool {
		clean, attrChanged := h.scrubAttr(a)
		if attrChanged {
			changed = true
		}
		attrs = append(attrs, clean)
		return true
	})
	if !changed {
		return h.next.Handle(ctx, r)
	}

	cloned := slog.NewRecord(r.Time, r.Level, scrubbedMsg, r.PC)
	cloned.AddAttrs(attrs...)
	return h.next.Handle(ctx, cloned)
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	scrubbed := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		scrubbed[i], _ = h.scrubAttr(a)
	}
	return &redactingHandler{
		next:           h.next.WithAttrs(scrubbed),
		replacement:    h.replacement,
		exactKeys:      h.exactKeys,
		maxExactKeyLen: h.maxExactKeyLen,
		suffixes:       h.suffixes,
		replacer:       h.replacer,
		redactAll:      h.redactAll,
	}
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &redactingHandler{
		next:           h.next.WithGroup(name),
		replacement:    h.replacement,
		exactKeys:      h.exactKeys,
		maxExactKeyLen: h.maxExactKeyLen,
		suffixes:       h.suffixes,
		replacer:       h.replacer,
		redactAll:      h.redactAll || h.isSensitiveKey(name),
	}
}

func (h *redactingHandler) scrubAttr(a slog.Attr) (slog.Attr, bool) {
	wasLogValuer := a.Value.Kind() == slog.KindLogValuer
	v := a.Value.Resolve()
	if h.redactAll || h.isSensitiveKey(a.Key) {
		return slog.String(a.Key, h.replacement), true
	}
	switch v.Kind() {
	case slog.KindString:
		orig := v.String()
		cleaned := h.scrubString(orig)
		if cleaned != orig {
			return slog.String(a.Key, cleaned), true
		}
		return slog.Attr{Key: a.Key, Value: v}, wasLogValuer
	case slog.KindGroup:
		groupAttrs := v.Group()
		var scrubbed []slog.Attr
		for i, child := range groupAttrs {
			cleanChild, childChanged := h.scrubAttr(child)
			if childChanged {
				if scrubbed == nil {
					scrubbed = make([]slog.Attr, len(groupAttrs))
					copy(scrubbed[:i], groupAttrs[:i])
				}
				scrubbed[i] = cleanChild
				continue
			}
			if scrubbed != nil {
				scrubbed[i] = cleanChild
			}
		}
		if scrubbed != nil {
			return slog.GroupAttrs(a.Key, scrubbed...), true
		}
		return slog.Attr{Key: a.Key, Value: v}, wasLogValuer
	case slog.KindAny:
		if clean, changed := h.scrubAny(v.Any(), 0); changed {
			return slog.Any(a.Key, clean), true
		}
	}
	return slog.Attr{Key: a.Key, Value: v}, wasLogValuer
}

func (h *redactingHandler) scrubAny(val any, depth int) (any, bool) {
	if val == nil || depth >= maxAnyRedactionDepth {
		return val, false
	}
	switch x := val.(type) {
	case string:
		cleaned := h.scrubString(x)
		return cleaned, cleaned != x
	case error:
		orig := x.Error()
		cleaned := h.scrubString(orig)
		return cleaned, cleaned != orig
	case http.Header:
		return h.scrubHTTPHeader(x)
	case map[string]string:
		return h.scrubStringMap(x)
	case map[string]any:
		return h.scrubAnyMap(x, depth+1)
	case []string:
		return h.scrubStringSlice(x)
	case fmt.Stringer:
		orig := x.String()
		cleaned := h.scrubString(orig)
		return cleaned, cleaned != orig
	}
	return val, false
}

func (h *redactingHandler) scrubHTTPHeader(hdr http.Header) (http.Header, bool) {
	var out http.Header
	for k, vals := range hdr {
		if h.isSensitiveKey(k) {
			if out == nil {
				out = cloneHTTPHeader(hdr)
			}
			out[k] = []string{h.replacement}
			continue
		}
		if cleaned, changed := h.scrubStringSlice(vals); changed {
			if out == nil {
				out = cloneHTTPHeader(hdr)
			}
			out[k] = cleaned
		}
	}
	if out == nil {
		return hdr, false
	}
	return out, true
}

func cloneHTTPHeader(hdr http.Header) http.Header {
	cloned := make(http.Header, len(hdr))
	for k, v := range hdr {
		cloned[k] = append([]string(nil), v...)
	}
	return cloned
}

func (h *redactingHandler) scrubStringMap(m map[string]string) (map[string]string, bool) {
	var out map[string]string
	for k, v := range m {
		if h.isSensitiveKey(k) {
			if out == nil {
				out = cloneStringMap(m)
			}
			out[k] = h.replacement
			continue
		}
		if cleaned := h.scrubString(v); cleaned != v {
			if out == nil {
				out = cloneStringMap(m)
			}
			out[k] = cleaned
		}
	}
	if out == nil {
		return m, false
	}
	return out, true
}

func cloneStringMap(m map[string]string) map[string]string {
	cloned := make(map[string]string, len(m))
	for k, v := range m {
		cloned[k] = v
	}
	return cloned
}

func (h *redactingHandler) scrubAnyMap(m map[string]any, depth int) (map[string]any, bool) {
	var out map[string]any
	for k, v := range m {
		if h.isSensitiveKey(k) {
			if out == nil {
				out = cloneAnyMap(m)
			}
			out[k] = h.replacement
			continue
		}
		if cleaned, changed := h.scrubAny(v, depth); changed {
			if out == nil {
				out = cloneAnyMap(m)
			}
			out[k] = cleaned
		}
	}
	if out == nil {
		return m, false
	}
	return out, true
}

func cloneAnyMap(m map[string]any) map[string]any {
	cloned := make(map[string]any, len(m))
	for k, v := range m {
		cloned[k] = v
	}
	return cloned
}

func (h *redactingHandler) scrubStringSlice(ss []string) ([]string, bool) {
	var out []string
	for i, s := range ss {
		if cleaned := h.scrubString(s); cleaned != s {
			if out == nil {
				out = make([]string, len(ss))
				copy(out, ss)
			}
			out[i] = cleaned
		}
	}
	if out == nil {
		return ss, false
	}
	return out, true
}

func (h *redactingHandler) isSensitiveKey(key string) bool {
	if key == "" {
		return false
	}

	isASCII := true
	hasUpper := false
	for i := range len(key) {
		c := key[i]
		if c >= 0x80 {
			isASCII = false
			break
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}

	if !isASCII {
		lower := strings.ToLower(key)
		if _, ok := h.exactKeys[lower]; ok {
			return true
		}
		for _, suffix := range h.suffixes {
			if strings.HasSuffix(lower, suffix) {
				return true
			}
		}
		return false
	}

	if len(key) <= h.maxExactKeyLen && h.matchesExactKeyASCII(key, hasUpper) {
		return true
	}

	for _, suffix := range h.suffixes {
		if hasSuffixFoldASCII(key, suffix) {
			return true
		}
	}
	return false
}

func (h *redactingHandler) matchesExactKeyASCII(key string, hasUpper bool) bool {
	if !hasUpper {
		_, ok := h.exactKeys[key]
		return ok
	}
	if len(key) <= 64 {
		var buf [64]byte
		for i := range len(key) {
			c := key[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[i] = c
		}
		_, ok := h.exactKeys[string(buf[:len(key)])]
		return ok
	}
	_, ok := h.exactKeys[strings.ToLower(key)]
	return ok
}

func hasSuffixFoldASCII(s, lowerSuffix string) bool {
	n := len(lowerSuffix)
	if len(s) < n {
		return false
	}
	start := len(s) - n
	for i := range n {
		c := s[start+i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerSuffix[i] {
			return false
		}
	}
	return true
}

func (h *redactingHandler) scrubString(s string) string {
	if s == "" {
		return s
	}
	if h.replacer != nil {
		s = h.replacer.Replace(s)
	}
	if containsBearerFold(s) {
		s = bearerPattern.ReplaceAllString(s, "Bearer "+h.replacement)
	}
	if strings.Contains(s, "AIza") || strings.Contains(s, "sk-") || containsGitHubTokenPrefix(s) {
		s = apiKeyPattern.ReplaceAllString(s, h.replacement)
	}
	return s
}

func containsBearerFold(s string) bool {
	for i := 0; i <= len(s)-6; i++ {
		if (s[i]|0x20) == 'b' &&
			(s[i+1]|0x20) == 'e' &&
			(s[i+2]|0x20) == 'a' &&
			(s[i+3]|0x20) == 'r' &&
			(s[i+4]|0x20) == 'e' &&
			(s[i+5]|0x20) == 'r' {
			return true
		}
	}
	return false
}

func containsGitHubTokenPrefix(s string) bool {
	for offset := 0; offset < len(s); {
		idx := strings.Index(s[offset:], "gh")
		if idx < 0 {
			return false
		}
		pos := offset + idx
		if pos+4 <= len(s) && s[pos+3] == '_' {
			switch s[pos+2] {
			case 'p', 'o', 'u', 's', 'r':
				return true
			}
		}
		offset = pos + 2
	}
	return false
}
