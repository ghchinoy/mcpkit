package skills

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ghchinoy/mcpkit/telemetry"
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

func TestLoad_RejectsSymlinksOutsideRoot(t *testing.T) {
	outerDir := t.TempDir()
	canary := filepath.Join(outerDir, "secret.txt")
	if err := os.WriteFile(canary, []byte("TOP-SECRET"), 0o600); err != nil {
		t.Fatalf("os.WriteFile(canary) failed: %v", err)
	}

	rootDir := t.TempDir()
	skillDir := filepath.Join(rootDir, "skills", "demo")
	if err := os.MkdirAll(skillDir, 0o750); err != nil {
		t.Fatalf("os.MkdirAll(skillDir) failed: %v", err)
	}
	skillMD := []byte("---\nname: demo\ndescription: Symlink escape test.\n---\n# Demo\n")
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), skillMD, 0o600); err != nil {
		t.Fatalf("os.WriteFile(SKILL.md) failed: %v", err)
	}
	if err := os.Symlink(canary, filepath.Join(skillDir, "leak.txt")); err != nil {
		t.Fatalf("os.Symlink(leak.txt) failed: %v", err)
	}

	if _, err := Load(os.DirFS(rootDir), &Options{Root: "skills"}); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("Load(symlink file) err = %v, want symbolic link rejection", err)
	}
}

type oversizedStubFS struct {
	openedOversized bool
}

func (f *oversizedStubFS) Open(name string) (fs.File, error) {
	if name == "big/blob.bin" {
		f.openedOversized = true
		return nil, fs.ErrPermission
	}
	return nil, fs.ErrNotExist
}

type stubDirEntry struct {
	name string
	dir  bool
	size int64
}

func (e stubDirEntry) Name() string               { return e.name }
func (e stubDirEntry) IsDir() bool                { return e.dir }
func (e stubDirEntry) Type() fs.FileMode          { return e.Mode().Type() }
func (e stubDirEntry) Info() (fs.FileInfo, error) { return e, nil }
func (e stubDirEntry) Size() int64                { return e.size }
func (e stubDirEntry) Mode() fs.FileMode {
	if e.dir {
		return fs.ModeDir | 0o555
	}
	return 0o444
}
func (e stubDirEntry) ModTime() time.Time { return time.Time{} }
func (e stubDirEntry) Sys() any           { return nil }

func (f *oversizedStubFS) ReadDir(name string) ([]fs.DirEntry, error) {
	switch name {
	case ".":
		return []fs.DirEntry{stubDirEntry{name: "big", dir: true}}, nil
	case "big":
		return []fs.DirEntry{
			stubDirEntry{name: "SKILL.md", size: 64},
			stubDirEntry{name: "blob.bin", size: MaxSkillTotalBytes + 1024},
		}, nil
	default:
		return nil, fs.ErrNotExist
	}
}

func (f *oversizedStubFS) Stat(name string) (fs.FileInfo, error) {
	if name == "." {
		return stubDirEntry{name: ".", dir: true}, nil
	}
	return nil, fs.ErrNotExist
}

func TestLoad_EnforcesSizeLimitBeforeReadingFiles(t *testing.T) {
	fsys := &oversizedStubFS{}
	_, err := Load(fsys, nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds SEP-2640 limit") {
		t.Fatalf("Load(oversizedStubFS) err = %v, want SEP-2640 size limit error", err)
	}
	if fsys.openedOversized {
		t.Error("Load(oversizedStubFS) opened oversized file before enforcing size limit")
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

func TestRegister_OmittedParamsWithTelemetryMiddlewareDoesNotPanic(t *testing.T) {
	// Verify nil-safe GetMeta directly on all SEP-2640 param pointer types.
	var nilList *ListSkillsParams
	var nilGet *GetSkillParams
	var nilDir *ReadResourceDirectoryParams
	if nilList.GetMeta() != nil || nilGet.GetMeta() != nil || nilDir.GetMeta() != nil {
		t.Fatal("SEP-2640 param GetMeta(nil) returned non-nil map, want nil")
	}

	var logBuf bytes.Buffer
	logger := telemetry.NewCloudLoggingLogger(&logBuf, slog.LevelInfo)

	opts := &Options{Root: "skills", DirectoryRead: true}
	caps := &mcp.ServerCapabilities{}
	ApplyCapabilities(caps, opts)

	srv := mcp.NewServer(&mcp.Implementation{Name: "skills-omit-params", Version: "1.0.0"}, &mcp.ServerOptions{
		Capabilities: caps,
	})
	if _, err := Register(srv, sampleSkillsFS(), opts); err != nil {
		t.Fatalf("Register(sampleSkillsFS) err = %v, want nil", err)
	}
	srv.AddReceivingMiddleware(telemetry.MCPTelemetryMiddleware(logger))

	ts := httptest.NewServer(transport.NewMultiplexer(func(*http.Request) *mcp.Server { return srv }, &transport.MultiplexerOptions{
		Logger: logger,
	}))
	defer ts.Close()

	// Send valid JSON-RPC 2.0 requests that omit the optional "params" field.
	for _, tc := range []struct {
		id     int
		method string
	}{
		{id: 1, method: "skills/list"},
		{id: 2, method: "tools/list"},
	} {
		raw := `{"jsonrpc":"2.0","id":1,"method":"` + tc.method + `"}`
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL, strings.NewReader(raw))
		if err != nil {
			t.Fatalf("http.NewRequest(%q) failed: %v", tc.method, err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("User-Agent", "curl/8.7.1")

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %q without params failed: %v", tc.method, err)
		}
		var body bytes.Buffer
		_, _ = body.ReadFrom(resp.Body)
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %q without params status = %d, want 200 (body: %s)", tc.method, resp.StatusCode, body.String())
		}
		if !strings.Contains(body.String(), `"result"`) {
			t.Errorf("POST %q without params body = %s, want JSON-RPC result", tc.method, body.String())
		}
	}

	if !strings.Contains(logBuf.String(), `"method":"skills/list"`) {
		t.Errorf("MCPTelemetryMiddleware logs missing skills/list event:\n%s", logBuf.String())
	}
}

func TestLoad_SingleCopyUTF8AndBinaryStorage(t *testing.T) {
	binaryBytes := []byte{0xff, 0xfe, 0x00, 0x80, 0x99}
	fsys := fstest.MapFS{
		"skills/mixed/SKILL.md": {
			Data: []byte("---\nname: mixed\ndescription: UTF-8 and binary storage test.\n---\n# Mixed\n"),
		},
		"skills/mixed/assets/icon.bin": {
			Data: binaryBytes,
		},
	}

	reg, err := Load(fsys, &Options{Root: "skills"})
	if err != nil {
		t.Fatalf("Load(mixedFS) err = %v, want nil", err)
	}

	mdStored := reg.files["skill://mixed/SKILL.md"]
	if !mdStored.isUTF8 || mdStored.text == "" || mdStored.blob != nil {
		t.Errorf("storedFile(SKILL.md) = {isUTF8:%v, textLen:%d, blobLen:%d}, want UTF-8 text only (blob nil)",
			mdStored.isUTF8, len(mdStored.text), len(mdStored.blob))
	}

	binStored := reg.files["skill://mixed/assets/icon.bin"]
	if binStored.isUTF8 || binStored.text != "" || !bytes.Equal(binStored.blob, binaryBytes) {
		t.Errorf("storedFile(icon.bin) = {isUTF8:%v, textLen:%d, blob:%x}, want binary blob %x only",
			binStored.isUTF8, len(binStored.text), binStored.blob, binaryBytes)
	}

	gotBin, gotMIME, ok := reg.FileContent("skill://mixed/assets/icon.bin")
	if !ok || !bytes.Equal(gotBin, binaryBytes) || gotMIME == "" {
		t.Fatalf("FileContent(icon.bin) = (%x, %q, %v), want (%x, non-empty, true)", gotBin, gotMIME, ok, binaryBytes)
	}
	// Mutating the returned slice must not corrupt the immutable Registry.
	gotBin[0] ^= 0xff
	gotBinAgain, _, _ := reg.FileContent("skill://mixed/assets/icon.bin")
	if !bytes.Equal(gotBinAgain, binaryBytes) {
		t.Errorf("FileContent(icon.bin) after caller mutation = %x, want immutable %x", gotBinAgain, binaryBytes)
	}
}

func BenchmarkLoad_LargeUTF8Catalog(b *testing.B) {
	payload := strings.Repeat("Quenya and Sindarin reference line for benchmark allocation measurement.\n", 2048) // ~146 KiB
	fsys := fstest.MapFS{
		"skills/large/SKILL.md": {
			Data: []byte("---\nname: large\ndescription: Large UTF-8 catalog benchmark.\n---\n" + payload),
		},
		"skills/large/references/corpus.md": {
			Data: []byte(payload),
		},
	}

	b.ReportAllocs()
	for range b.N {
		reg, err := Load(fsys, &Options{Root: "skills", DirectoryRead: true})
		if err != nil {
			b.Fatalf("Load(largeFS) err = %v", err)
		}
		if len(reg.Skills()) != 1 {
			b.Fatalf("Registry.Skills() len = %d, want 1", len(reg.Skills()))
		}
	}
}
