package skills

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// parseFrontmatter extracts the leading YAML frontmatter block from a SKILL.md
// document and renders it verbatim as a JSON-compatible map[string]any.
func parseFrontmatter(raw string) (map[string]any, error) {
	// Normalize CRLF to LF for delimiter scanning without altering the raw
	// file bytes hashed for the SEP-2640 SHA-256 digest.
	content := strings.ReplaceAll(raw, "\r\n", "\n")
	content = strings.TrimPrefix(content, "\xef\xbb\xbf") // Strip optional UTF-8 BOM

	if !strings.HasPrefix(content, "---\n") {
		return nil, errors.New("SKILL.md must begin with YAML frontmatter delimited by ---")
	}
	rest := content[len("---\n"):]

	idx := strings.Index(rest, "\n---\n")
	endLen := 0
	if idx >= 0 {
		endLen = idx
	}
	if idx < 0 && strings.HasSuffix(rest, "\n---") {
		endLen = len(rest) - len("\n---")
		idx = endLen
	}
	if idx < 0 {
		return nil, errors.New("SKILL.md YAML frontmatter is missing closing --- delimiter")
	}

	var decoded any
	if err := yaml.Unmarshal([]byte(rest[:endLen]), &decoded); err != nil {
		return nil, fmt.Errorf("parsing SKILL.md YAML frontmatter: %w", err)
	}

	normalized := normalizeYAMLValue(decoded)
	fm, ok := normalized.(map[string]any)
	if !ok {
		return nil, errors.New("SKILL.md YAML frontmatter must decode to a mapping")
	}

	name, _ := fm["name"].(string)
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("SKILL.md frontmatter missing required non-empty string field \"name\"")
	}
	desc, _ := fm["description"].(string)
	if strings.TrimSpace(desc) == "" {
		return nil, errors.New("SKILL.md frontmatter missing required non-empty string field \"description\"")
	}
	return fm, nil
}

// normalizeYAMLValue converts YAML-decoded values into encoding/json-safe Go
// types while preserving every author-written field verbatim.
func normalizeYAMLValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[k] = normalizeYAMLValue(item)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[fmt.Sprint(k)] = normalizeYAMLValue(item)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = normalizeYAMLValue(item)
		}
		return out
	case time.Time:
		return val.Format(time.RFC3339)
	default:
		return v
	}
}
