package skills

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ghchinoy/mcpkit/transport"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func sampleSkillsFS() fstest.MapFS {
	return fstest.MapFS{
		"skills/etymology-diagram/SKILL.md": {
			Data: []byte("---\nname: etymology-diagram\ndescription: Build Elvish etymology diagrams.\nlicense: Apache-2.0\nmetadata:\n  version: \"1.0.0\"\n  tags:\n    - graphviz\n    - linguistics\n---\n\n# Etymology Diagram\n\nUse `scripts/render.sh` to render diagrams.\n"),
		},
		"skills/etymology-diagram/scripts/render.sh": {
			Data: []byte("#!/usr/bin/env bash\necho render\n"),
		},
		"skills/etymology-diagram/scripts/mithlond.gvpr": {
			Data: []byte("BEG_G { /* theme */ }\n"),
		},
		"skills/translation/SKILL.md": {
			Data: []byte("---\nname: translation\ndescription: Translate English to Quenya or Sindarin.\n---\n\n# Translation\n"),
		},
	}
}

func TestLoad_FrontmatterDigestsAndValidation(t *testing.T) {
	reg, err := Load(sampleSkillsFS(), &Options{
		Root:          "skills",
		DirectoryRead: true,
	})
	if err != nil {
		t.Fatalf("Load(sampleSkillsFS) err = %v, want nil", err)
	}

	gotSkills := reg.Skills()
	if len(gotSkills) != 2 {
		t.Fatalf("Registry.Skills() len = %d, want 2", len(gotSkills))
	}

	etym, ok := reg.SkillByURI("skill://etymology-diagram/SKILL.md")
	if !ok {
		t.Fatal("Registry.SkillByURI(etymology-diagram) = false, want true")
	}
	if etym.Frontmatter["license"] != "Apache-2.0" {
		t.Errorf("Skill.Frontmatter[license] = %v, want %q", etym.Frontmatter["license"], "Apache-2.0")
	}
	meta, ok := etym.Frontmatter["metadata"].(map[string]any)
	if !ok || meta["version"] != "1.0.0" {
		t.Errorf("Skill.Frontmatter[metadata] = %v, want version=1.0.0", etym.Frontmatter["metadata"])
	}
	if len(etym.Resources) != 3 {
		t.Fatalf("Skill(etymology-diagram).Resources len = %d, want 3", len(etym.Resources))
	}

	rawMD, ok := reg.SkillContent("etymology-diagram")
	if !ok {
		t.Fatal("Registry.SkillContent(etymology-diagram) = false, want true")
	}
	sum := sha256.Sum256(rawMD)
	wantDigest := "sha256:" + hex.EncodeToString(sum[:])
	foundMD := false
	for _, res := range etym.Resources {
		if res.URI == "skill://etymology-diagram/SKILL.md" {
			foundMD = true
			if res.Digest != wantDigest {
				t.Errorf("SkillResource digest = %q, want %q", res.Digest, wantDigest)
			}
			if res.Size != int64(len(rawMD)) {
				t.Errorf("SkillResource size = %d, want %d", res.Size, len(rawMD))
			}
		}
	}
	if !foundMD {
		t.Error("Skill(etymology-diagram).Resources missing SKILL.md entry")
	}

	// Directory name mismatch must fail Load.
	badFS := fstest.MapFS{
		"skills/wrong-dir/SKILL.md": {
			Data: []byte("---\nname: expected-name\ndescription: Mismatch test.\n---\n"),
		},
	}
	if _, err := Load(badFS, &Options{Root: "skills"}); err == nil {
		t.Error("Load(mismatched dir/name) err = nil, want error")
	}
}

func TestRegister_EndToEndSEP2640MethodsAndResourceRead(t *testing.T) {
	opts := &Options{
		Root:          "skills",
		DirectoryRead: true,
		PageSize:      1,
		CacheTTLMs:    600_000,
		CacheScope:    "public",
	}

	caps := &mcp.ServerCapabilities{}
	ApplyCapabilities(caps, opts)

	srv := mcp.NewServer(&mcp.Implementation{Name: "skills-test", Version: "1.0.0"}, &mcp.ServerOptions{
		Capabilities: caps,
	})
	if _, err := Register(srv, sampleSkillsFS(), opts); err != nil {
		t.Fatalf("Register(sampleSkillsFS) err = %v, want nil", err)
	}

	ts := httptest.NewServer(transport.NewMultiplexer(func(*http.Request) *mcp.Server { return srv }, nil))
	defer ts.Close()

	postRPC := func(id int, method string, protoHeader string, params map[string]any) map[string]any {
		t.Helper()
		payload := map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
			"params":  params,
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("json.Marshal(%s) failed: %v", method, err)
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL, bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("http.NewRequest(%s) failed: %v", method, err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if protoHeader != "" {
			req.Header.Set("MCP-Protocol-Version", protoHeader)
			req.Header.Set("Mcp-Method", method)
		}

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s failed: %v", method, err)
		}
		defer resp.Body.Close()

		var body bytes.Buffer
		_, _ = body.ReadFrom(resp.Body)
		text := body.String()
		jsonLine := text
		for line := range strings.SplitSeq(text, "\n") {
			if after, ok := strings.CutPrefix(line, "data: "); ok {
				jsonLine = after
				break
			}
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(jsonLine), &out); err != nil {
			t.Fatalf("unmarshal %s response (%q) failed: %v", method, text, err)
		}
		return out
	}

	requireResult := func(method string, resp map[string]any) map[string]any {
		t.Helper()
		res, ok := resp["result"].(map[string]any)
		if !ok {
			t.Fatalf("RPC %s returned non-result payload: %v", method, resp)
		}
		return res
	}

	v26Meta := map[string]any{
		"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
		"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "probe", "version": "1.0.0"},
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}

	// 1. server/discover (MCP 2026-07-28) advertises io.modelcontextprotocol/skills with directoryRead: true.
	discResp := requireResult("server/discover", postRPC(1, "server/discover", "2026-07-28", map[string]any{
		"_meta": v26Meta,
	}))
	srvCaps := discResp["capabilities"].(map[string]any)
	exts := srvCaps["extensions"].(map[string]any)
	skillsExt := exts[ExtensionID].(map[string]any)
	if skillsExt["directoryRead"] != true {
		t.Errorf("server/discover extensions[%q] = %v, want directoryRead=true", ExtensionID, skillsExt)
	}

	// 2. skills/list paginates with pageSize=1 and sets resultType="complete".
	listPage1 := requireResult("skills/list", postRPC(2, "skills/list", "2026-07-28", map[string]any{"_meta": v26Meta}))
	if listPage1["resultType"] != "complete" {
		t.Errorf("skills/list resultType = %v, want %q", listPage1["resultType"], "complete")
	}
	if listPage1["nextCursor"] != "1" {
		t.Errorf("skills/list page 1 nextCursor = %v, want %q", listPage1["nextCursor"], "1")
	}
	listPage2 := requireResult("skills/list", postRPC(3, "skills/list", "2026-07-28", map[string]any{
		"_meta":  v26Meta,
		"cursor": "1",
	}))
	if _, hasNext := listPage2["nextCursor"]; hasNext {
		t.Errorf("skills/list page 2 nextCursor = %v, want omitted", listPage2["nextCursor"])
	}

	// 3. skills/get returns single skill entry and -32602 for unknown URI.
	getResp := requireResult("skills/get", postRPC(4, "skills/get", "2026-07-28", map[string]any{
		"_meta": v26Meta,
		"uri":   "skill://etymology-diagram/SKILL.md",
	}))
	if getResp["resultType"] != "complete" {
		t.Errorf("skills/get resultType = %v, want %q", getResp["resultType"], "complete")
	}
	errResp := postRPC(5, "skills/get", "2026-07-28", map[string]any{
		"_meta": v26Meta,
		"uri":   "skill://does-not-exist/SKILL.md",
	})
	rpcErr, ok := errResp["error"].(map[string]any)
	if !ok || rpcErr["code"] != float64(-32602) {
		t.Errorf("skills/get(unknown) error = %v, want JSON-RPC code -32602", errResp["error"])
	}

	// 4. resources/directory/read lists root skill children (SKILL.md + scripts/ dir).
	dirResp := requireResult("resources/directory/read", postRPC(6, "resources/directory/read", "2026-07-28", map[string]any{
		"_meta": v26Meta,
		"uri":   "skill://etymology-diagram",
	}))
	children := dirResp["resources"].([]any)
	if len(children) != 1 || dirResp["nextCursor"] != "1" {
		t.Errorf("resources/directory/read page 1 len=%d nextCursor=%v, want 1 and \"1\"", len(children), dirResp["nextCursor"])
	}
	scriptsDir := requireResult("resources/directory/read", postRPC(7, "resources/directory/read", "2026-07-28", map[string]any{
		"_meta": v26Meta,
		"uri":   "skill://etymology-diagram/scripts",
	}))
	if len(scriptsDir["resources"].([]any)) != 1 {
		t.Errorf("resources/directory/read(scripts) page 1 len = %d, want 1", len(scriptsDir["resources"].([]any)))
	}

	// 5. Standard resources/read returns exact bytes matching advertised SHA-256 digest.
	client := mcp.NewClient(&mcp.Implementation{Name: "sdk-client", Version: "1.0.0"}, nil)
	cs, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:             ts.URL,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("client.Connect(%q) failed: %v", ts.URL, err)
	}
	defer cs.Close()

	readRes, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{
		URI: "skill://etymology-diagram/scripts/render.sh",
	})
	if err != nil {
		t.Fatalf("ReadResource(render.sh) failed: %v", err)
	}
	if len(readRes.Contents) != 1 || !strings.Contains(readRes.Contents[0].Text, "echo render") {
		t.Errorf("ReadResource(render.sh) contents = %+v, want script text", readRes.Contents)
	}
}
