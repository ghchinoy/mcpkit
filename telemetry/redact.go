package telemetry

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
)

// RedactedValue is the default placeholder written in place of scrubbed secrets.
const RedactedValue = "[REDACTED]"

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
	next        slog.Handler
	replacement string
	exactKeys   map[string]struct{}
	suffixes    []string
	replacer    *strings.Replacer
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

	var replacer *strings.Replacer
	if len(cfg.literals) > 0 {
		pairs := make([]string, 0, len(cfg.literals)*2)
		for _, lit := range cfg.literals {
			pairs = append(pairs, lit, cfg.replacement)
		}
		replacer = strings.NewReplacer(pairs...)
	}

	return &redactingHandler{
		next:        next,
		replacement: cfg.replacement,
		exactKeys:   cfg.exactKeys,
		suffixes:    cfg.suffixes,
		replacer:    replacer,
	}
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *redactingHandler) Handle(ctx context.Context, r slog.Record) error {
	cloned := slog.NewRecord(r.Time, r.Level, h.scrubString(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		cloned.AddAttrs(h.scrubAttr(a))
		return true
	})
	return h.next.Handle(ctx, cloned)
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	scrubbed := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		scrubbed[i] = h.scrubAttr(a)
	}
	return &redactingHandler{
		next:        h.next.WithAttrs(scrubbed),
		replacement: h.replacement,
		exactKeys:   h.exactKeys,
		suffixes:    h.suffixes,
		replacer:    h.replacer,
	}
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &redactingHandler{
		next:        h.next.WithGroup(name),
		replacement: h.replacement,
		exactKeys:   h.exactKeys,
		suffixes:    h.suffixes,
		replacer:    h.replacer,
	}
}

func (h *redactingHandler) scrubAttr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	if h.isSensitiveKey(a.Key) {
		return slog.String(a.Key, h.replacement)
	}
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, h.scrubString(v.String()))
	case slog.KindGroup:
		groupAttrs := v.Group()
		scrubbed := make([]any, len(groupAttrs))
		for i, child := range groupAttrs {
			scrubbed[i] = h.scrubAttr(child)
		}
		return slog.Group(a.Key, scrubbed...)
	case slog.KindAny:
		if err, ok := v.Any().(error); ok && err != nil {
			return slog.String(a.Key, h.scrubString(err.Error()))
		}
	}
	return slog.Attr{Key: a.Key, Value: v}
}

func (h *redactingHandler) isSensitiveKey(key string) bool {
	if key == "" {
		return false
	}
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

func (h *redactingHandler) scrubString(s string) string {
	if s == "" {
		return s
	}
	if h.replacer != nil {
		s = h.replacer.Replace(s)
	}
	if strings.Contains(strings.ToLower(s), "bearer") {
		s = bearerPattern.ReplaceAllString(s, "Bearer "+h.replacement)
	}
	if strings.Contains(s, "AIza") || strings.Contains(s, "sk-") || strings.Contains(s, "gh") {
		s = apiKeyPattern.ReplaceAllString(s, h.replacement)
	}
	return s
}
