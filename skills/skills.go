// Package skills implements the Model Context Protocol Skills Extension
// (SEP-2640, io.modelcontextprotocol/skills) over any fs.FS (such as embed.FS
// or os.DirFS).
//
// It scans skill directories containing SKILL.md, renders YAML frontmatter
// verbatim as JSON, computes SHA-256 digests and byte sizes for all files,
// enforces SEP-2640 resource and size limits, and wires skills/list,
// skills/get, optional resources/directory/read, and standard skill://
// resources/read handlers onto a go-sdk mcp.Server.
package skills

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// ExtensionID is the normative SEP-2640 MCP extension identifier.
	ExtensionID = "io.modelcontextprotocol/skills"

	// SchemePrefix is the conventional resource URI prefix for MCP skills.
	SchemePrefix = "skill://"

	// DirectoryMIMEType is the normative MIME type for directory resources
	// returned by resources/directory/read.
	DirectoryMIMEType = "inode/directory"

	// MaxResourcesPerSkill is the SEP-2640 per-skill resource count limit.
	MaxResourcesPerSkill = 512

	// MaxSkillTotalBytes is the SEP-2640 per-skill total raw byte size limit (16 MiB).
	MaxSkillTotalBytes = 16 * 1024 * 1024

	defaultPageSize   = 50
	defaultCacheTTLMs = 300_000
	defaultCacheScope = "public"
)

// Options configures skill loading, URI layout, caching, and directory listing.
type Options struct {
	// Root is the root directory within fsys to scan (e.g. "skills" or
	// "runtime_skills"). Defaults to "." when empty.
	Root string

	// Prefix is an optional organizational path prefix prepended to skill URIs
	// (for example, "acme/billing" yields "skill://acme/billing/<name>/SKILL.md").
	Prefix string

	// DirectoryRead advertises {"directoryRead": true} on the extension
	// capability and registers the resources/directory/read method.
	DirectoryRead bool

	// PageSize sets the maximum items returned per page for skills/list and
	// resources/directory/read (default 50).
	PageSize int

	// CacheTTLMs sets the SEP-2549 ttlMs hint on skills/list, skills/get, and
	// resources/directory/read results (default 300000, i.e. 5 minutes).
	// Set CacheTTLMs to -1 for explicit zero TTL (0ms).
	CacheTTLMs int

	// CacheScope sets the SEP-2549 cacheScope hint ("public" or "private",
	// default "public").
	CacheScope string
}

func (o *Options) normalized() Options {
	var cfg Options
	if o != nil {
		cfg = *o
	}
	cfg.Root = strings.TrimSpace(cfg.Root)
	if cfg.Root == "" {
		cfg.Root = "."
	}
	cfg.Root = path.Clean(cfg.Root)
	cfg.Prefix = strings.Trim(strings.TrimSpace(cfg.Prefix), "/")
	if cfg.PageSize <= 0 {
		cfg.PageSize = defaultPageSize
	}
	if cfg.CacheTTLMs == 0 {
		cfg.CacheTTLMs = defaultCacheTTLMs
	}
	if cfg.CacheTTLMs < 0 {
		cfg.CacheTTLMs = 0
	}
	if cfg.CacheScope == "" {
		cfg.CacheScope = defaultCacheScope
	}
	return cfg
}

// SkillResource represents one file belonging to a skill, carrying its URI,
// exact raw byte size, and SHA-256 digest ("sha256:<64-lowercase-hex>").
type SkillResource struct {
	URI    string `json:"uri"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// Skill is the wire representation of an Agent Skill entry returned by
// skills/list and skills/get.
type Skill struct {
	URI         string          `json:"uri"`
	Frontmatter map[string]any  `json:"frontmatter"`
	Resources   []SkillResource `json:"resources"`
	Meta        mcp.Meta        `json:"_meta,omitempty"`
}

// ListSkillsParams defines parameters for the skills/list RPC.
type ListSkillsParams struct {
	mcp.ParamsBase
	Cursor string `json:"cursor,omitempty"`
}

// GetMeta returns metadata from p, or nil when p is nil (for example, when a
// JSON-RPC request omits the optional "params" field).
func (p *ListSkillsParams) GetMeta() map[string]any {
	if p == nil {
		return nil
	}
	return p.Meta.GetMeta()
}

// ListSkillsResult defines the SEP-2640 response envelope for skills/list.
type ListSkillsResult struct {
	mcp.ResultBase
	mcp.Cacheable
	ResultType string  `json:"resultType"`
	Skills     []Skill `json:"skills"`
	NextCursor string  `json:"nextCursor,omitempty"`
}

// GetSkillParams defines parameters for the skills/get RPC.
type GetSkillParams struct {
	mcp.ParamsBase
	URI string `json:"uri"`
}

// GetMeta returns metadata from p, or nil when p is nil.
func (p *GetSkillParams) GetMeta() map[string]any {
	if p == nil {
		return nil
	}
	return p.Meta.GetMeta()
}

// GetSkillResult defines the SEP-2640 response envelope for skills/get.
type GetSkillResult struct {
	mcp.ResultBase
	mcp.Cacheable
	ResultType string `json:"resultType"`
	Skill      Skill  `json:"skill"`
}

// ReadResourceDirectoryParams defines parameters for resources/directory/read.
type ReadResourceDirectoryParams struct {
	mcp.ParamsBase
	URI    string `json:"uri"`
	Cursor string `json:"cursor,omitempty"`
}

// GetMeta returns metadata from p, or nil when p is nil.
func (p *ReadResourceDirectoryParams) GetMeta() map[string]any {
	if p == nil {
		return nil
	}
	return p.Meta.GetMeta()
}

// ReadResourceDirectoryResult defines the SEP-2640 response envelope for
// resources/directory/read.
type ReadResourceDirectoryResult struct {
	mcp.ResultBase
	mcp.Cacheable
	ResultType string         `json:"resultType"`
	Resources  []mcp.Resource `json:"resources"`
	NextCursor string         `json:"nextCursor,omitempty"`
}

type storedFile struct {
	uri         string
	name        string
	description string
	mimeType    string
	size        int64
	blob        []byte // populated only when !isUTF8
	text        string // populated only when isUTF8
	isUTF8      bool
	digest      string
}

type cachedFile struct {
	size   int64
	blob   []byte // populated only when !isUTF8
	text   string // populated only when isUTF8
	isUTF8 bool
	digest string
}

// Registry holds an immutable, pre-hashed catalog of Agent Skills loaded from
// an fs.FS and ready to serve over MCP.
type Registry struct {
	opts      Options
	skills    []Skill
	byURI     map[string]Skill
	byName    map[string]string // skill name -> SKILL.md URI (first match)
	files     map[string]storedFile
	fileOrder []string
	dirs      map[string][]mcp.Resource // dir URI (no trailing slash) -> sorted direct children
}

// ApplyCapabilities registers the io.modelcontextprotocol/skills extension on
// caps. Call this before passing caps to mcp.NewServer.
func ApplyCapabilities(caps *mcp.ServerCapabilities, opts *Options) {
	if caps == nil {
		return
	}
	cfg := opts.normalized()
	var settings map[string]any
	if cfg.DirectoryRead {
		settings = map[string]any{"directoryRead": true}
	}
	caps.AddExtension(ExtensionID, settings)
}

// IsSkillResourceURI reports whether uri uses the skill:// scheme.
func IsSkillResourceURI(uri string) bool {
	return strings.HasPrefix(uri, SchemePrefix)
}

// Load walks fsys under opts.Root, validates every discovered SKILL.md and its
// supporting files, computes SHA-256 digests and sizes, enforces SEP-2640
// resource limits, and returns an immutable Registry.
func Load(fsys fs.FS, opts *Options) (*Registry, error) {
	if fsys == nil {
		return nil, errors.New("skills filesystem must not be nil")
	}
	cfg := opts.normalized()

	subFS := fsys
	if cfg.Root != "." {
		var err error
		subFS, err = fs.Sub(fsys, cfg.Root)
		if err != nil {
			return nil, fmt.Errorf("opening skills root %q: %w", cfg.Root, err)
		}
	}

	// 1. Pass 1: Walk metadata only (no file reads). Reject symlinks and
	//    non-regular files, record sizes, and discover SKILL.md directories.
	var allPaths []string
	fileSizes := make(map[string]int64)
	var skillDirs []string
	err := fs.WalkDir(subFS, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("skill path %q is a symbolic link, which is not permitted", p)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("skill path %q is not a regular file", p)
		}
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("inspecting skill file %q: %w", p, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("skill path %q is not a regular file", p)
		}
		clean := path.Clean(p)
		allPaths = append(allPaths, clean)
		fileSizes[clean] = info.Size()
		if path.Base(clean) == "SKILL.md" {
			dir := path.Dir(clean)
			if dir == "." {
				return errors.New("SKILL.md must live inside a named skill directory, not at root")
			}
			skillDirs = append(skillDirs, dir)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walking skills filesystem: %w", err)
	}

	sort.Strings(allPaths)
	sort.Strings(skillDirs)

	reg := &Registry{
		opts:   cfg,
		byURI:  make(map[string]Skill, len(skillDirs)),
		byName: make(map[string]string, len(skillDirs)),
		files:  make(map[string]storedFile, len(allPaths)),
		dirs:   make(map[string][]mcp.Resource),
	}

	// Cache single-copy content, UTF-8 validity, size, and SHA-256 digest per
	// file path so nested skills never re-read or re-hash shared files.
	readCache := make(map[string]cachedFile)
	copyBuf := make([]byte, 32*1024)
	hasher := sha256.New()
	loadFile := func(fp string, maxBytes int64) (cachedFile, error) {
		if cf, ok := readCache[fp]; ok {
			return cf, nil
		}
		f, err := subFS.Open(fp)
		if err != nil {
			return cachedFile{}, fmt.Errorf("opening skill file %q: %w", fp, err)
		}
		defer f.Close()

		info, err := f.Stat()
		if err != nil {
			return cachedFile{}, fmt.Errorf("stat skill file %q: %w", fp, err)
		}
		if !info.Mode().IsRegular() {
			return cachedFile{}, fmt.Errorf("skill path %q is not a regular file", fp)
		}

		var buf strings.Builder
		if hint := info.Size(); hint > 0 {
			buf.Grow(int(min(hint, maxBytes)))
		}
		hasher.Reset()
		n, err := io.CopyBuffer(&buf, io.TeeReader(io.LimitReader(f, maxBytes+1), hasher), copyBuf)
		if err != nil {
			return cachedFile{}, fmt.Errorf("reading skill file %q: %w", fp, err)
		}
		if n > maxBytes {
			return cachedFile{}, fmt.Errorf("skill file %q exceeds remaining SEP-2640 size limit (%d bytes)", fp, maxBytes)
		}

		var sum [sha256.Size]byte
		hasher.Sum(sum[:0])

		raw := buf.String()
		isUTF8 := utf8.ValidString(raw)
		cf := cachedFile{
			size:   n,
			isUTF8: isUTF8,
			digest: "sha256:" + hex.EncodeToString(sum[:]),
		}
		if isUTF8 {
			cf.text = raw
		}
		if !isUTF8 {
			cf.blob = []byte(raw)
		}
		readCache[fp] = cf
		return cf, nil
	}

	dirChildren := make(map[string]map[string]mcp.Resource)
	addDirChild := func(dirURI string, child mcp.Resource) {
		children, ok := dirChildren[dirURI]
		if !ok {
			children = make(map[string]mcp.Resource)
			dirChildren[dirURI] = children
		}
		children[child.URI] = child
	}

	for _, relDir := range skillDirs {
		// 2. Locate all member paths in O(log N + K) using the sorted path index
		//    and enforce SEP-2640 count and byte limits before reading any file.
		prefix := relDir + "/"
		start := sort.SearchStrings(allPaths, prefix)
		end := start
		for end < len(allPaths) && strings.HasPrefix(allPaths[end], prefix) {
			end++
		}
		memberPaths := allPaths[start:end]

		if len(memberPaths) > MaxResourcesPerSkill {
			return nil, fmt.Errorf("skill %q has %d resources, exceeding SEP-2640 limit of %d",
				relDir, len(memberPaths), MaxResourcesPerSkill)
		}

		var declaredTotal int64
		for _, fp := range memberPaths {
			sz := fileSizes[fp]
			if sz < 0 || declaredTotal > MaxSkillTotalBytes-sz {
				return nil, fmt.Errorf("skill %q total size exceeds SEP-2640 limit of %d bytes",
					relDir, MaxSkillTotalBytes)
			}
			declaredTotal += sz
		}

		skillMDPath := path.Join(relDir, "SKILL.md")
		mdFile, err := loadFile(skillMDPath, MaxSkillTotalBytes)
		if err != nil {
			return nil, fmt.Errorf("skill %q: %w", relDir, err)
		}
		mdText := mdFile.text
		if !mdFile.isUTF8 {
			mdText = string(mdFile.blob)
		}
		fm, err := parseFrontmatter(mdText)
		if err != nil {
			return nil, fmt.Errorf("skill %q: %w", relDir, err)
		}

		skillName := fm["name"].(string)
		skillDesc := fm["description"].(string)
		if path.Base(relDir) != skillName {
			return nil, fmt.Errorf("skill directory %q final segment must match frontmatter name %q", relDir, skillName)
		}

		skillPath := relDir
		if cfg.Prefix != "" {
			skillPath = path.Join(cfg.Prefix, relDir)
		}

		var totalBytes int64
		resources := make([]SkillResource, 0, len(memberPaths))
		for _, fp := range memberPaths {
			relToSkill := strings.TrimPrefix(fp, prefix)
			uri := SchemePrefix + skillPath + "/" + relToSkill
			remaining := MaxSkillTotalBytes - totalBytes
			cf, err := loadFile(fp, remaining)
			if err != nil {
				return nil, fmt.Errorf("skill %q: %w", skillName, err)
			}
			totalBytes += cf.size
			if totalBytes > MaxSkillTotalBytes {
				return nil, fmt.Errorf("skill %q total size exceeds SEP-2640 limit of %d bytes",
					skillName, MaxSkillTotalBytes)
			}

			resources = append(resources, SkillResource{
				URI:    uri,
				Digest: cf.digest,
				Size:   cf.size,
			})

			mimeType := detectMIMEType(relToSkill, cf.isUTF8)
			resName := relToSkill
			resDesc := ""
			if relToSkill == "SKILL.md" {
				mimeType = "text/markdown"
				resName = skillName
				resDesc = skillDesc
			}

			if _, exists := reg.files[uri]; !exists {
				reg.files[uri] = storedFile{
					uri:         uri,
					name:        resName,
					description: resDesc,
					mimeType:    mimeType,
					size:        cf.size,
					blob:        cf.blob,
					text:        cf.text,
					isUTF8:      cf.isUTF8,
					digest:      cf.digest,
				}
				reg.fileOrder = append(reg.fileOrder, uri)
			}

			// Register file and intermediate directory hierarchy for resources/directory/read.
			parentRel := path.Dir(relToSkill)
			parentURI := SchemePrefix + skillPath
			if parentRel != "." {
				parentURI = SchemePrefix + skillPath + "/" + parentRel
			}
			addDirChild(parentURI, mcp.Resource{
				URI:         uri,
				Name:        path.Base(relToSkill),
				Description: resDesc,
				MIMEType:    mimeType,
				Size:        cf.size,
			})

			// Link each subdirectory up to the skill root directory.
			curRel := parentRel
			for curRel != "." && curRel != "" {
				curDirURI := SchemePrefix + skillPath + "/" + curRel
				upRel := path.Dir(curRel)
				upDirURI := SchemePrefix + skillPath
				if upRel != "." {
					upDirURI = SchemePrefix + skillPath + "/" + upRel
				}
				addDirChild(upDirURI, mcp.Resource{
					URI:      curDirURI,
					Name:     path.Base(curRel),
					MIMEType: DirectoryMIMEType,
				})
				curRel = upRel
			}
		}

		skillURI := SchemePrefix + skillPath + "/SKILL.md"
		entry := Skill{
			URI:         skillURI,
			Frontmatter: fm,
			Resources:   resources,
		}
		reg.skills = append(reg.skills, entry)
		reg.byURI[skillURI] = entry
		if _, exists := reg.byName[skillName]; !exists {
			reg.byName[skillName] = skillURI
		}
	}

	sort.Strings(reg.fileOrder)
	for dirURI, childMap := range dirChildren {
		list := make([]mcp.Resource, 0, len(childMap))
		for _, res := range childMap {
			list = append(list, res)
		}
		sort.Slice(list, func(i, j int) bool {
			return list[i].URI < list[j].URI
		})
		reg.dirs[dirURI] = list
	}

	return reg, nil
}

// Register loads Agent Skills from fsys and attaches all SEP-2640 handlers and
// skill:// resources onto server. Remember to call ApplyCapabilities on
// ServerOptions.Capabilities before constructing server.
func Register(server *mcp.Server, fsys fs.FS, opts *Options) (*Registry, error) {
	reg, err := Load(fsys, opts)
	if err != nil {
		return nil, err
	}
	if err := reg.Attach(server); err != nil {
		return nil, err
	}
	return reg, nil
}

// Attach wires skills/list, skills/get, optional resources/directory/read, and
// skill:// resource handlers from r onto server.
func (r *Registry) Attach(server *mcp.Server) error {
	if server == nil {
		return errors.New("mcp server must not be nil")
	}

	cacheHint := mcp.Cacheable{
		TTLMs:      r.opts.CacheTTLMs,
		CacheScope: r.opts.CacheScope,
	}

	if err := mcp.AddReceivingCustomMethod(server, "skills/list",
		func(_ context.Context, _ *mcp.ServerSession, params *ListSkillsParams) (*ListSkillsResult, error) {
			cursor := ""
			if params != nil {
				cursor = params.Cursor
			}
			start, err := parseCursor(cursor, len(r.skills))
			if err != nil {
				return nil, mcp.ResourceNotFoundError(cursor)
			}
			end := min(start+r.opts.PageSize, len(r.skills))
			page := make([]Skill, end-start)
			copy(page, r.skills[start:end])

			nextCursor := ""
			if end < len(r.skills) {
				nextCursor = strconv.Itoa(end)
			}
			return &ListSkillsResult{
				Cacheable:  cacheHint,
				ResultType: "complete",
				Skills:     page,
				NextCursor: nextCursor,
			}, nil
		},
	); err != nil {
		return fmt.Errorf("registering skills/list: %w", err)
	}

	if err := mcp.AddReceivingCustomMethod(server, "skills/get",
		func(_ context.Context, _ *mcp.ServerSession, params *GetSkillParams) (*GetSkillResult, error) {
			if params == nil || strings.TrimSpace(params.URI) == "" {
				return nil, mcp.ResourceNotFoundError("")
			}
			entry, ok := r.byURI[params.URI]
			if !ok {
				return nil, mcp.ResourceNotFoundError(params.URI)
			}
			return &GetSkillResult{
				Cacheable:  cacheHint,
				ResultType: "complete",
				Skill:      entry,
			}, nil
		},
	); err != nil {
		return fmt.Errorf("registering skills/get: %w", err)
	}

	if r.opts.DirectoryRead {
		if err := mcp.AddReceivingCustomMethod(server, "resources/directory/read",
			func(_ context.Context, _ *mcp.ServerSession, params *ReadResourceDirectoryParams) (*ReadResourceDirectoryResult, error) {
				if params == nil || strings.TrimSpace(params.URI) == "" {
					return nil, mcp.ResourceNotFoundError("")
				}
				dirURI := strings.TrimRight(params.URI, "/")
				children, ok := r.dirs[dirURI]
				if !ok {
					return nil, mcp.ResourceNotFoundError(params.URI)
				}
				start, err := parseCursor(params.Cursor, len(children))
				if err != nil {
					return nil, mcp.ResourceNotFoundError(params.Cursor)
				}
				end := min(start+r.opts.PageSize, len(children))
				page := make([]mcp.Resource, end-start)
				copy(page, children[start:end])

				nextCursor := ""
				if end < len(children) {
					nextCursor = strconv.Itoa(end)
				}
				return &ReadResourceDirectoryResult{
					Cacheable:  cacheHint,
					ResultType: "complete",
					Resources:  page,
					NextCursor: nextCursor,
				}, nil
			},
		); err != nil {
			return fmt.Errorf("registering resources/directory/read: %w", err)
		}
	}

	for _, uri := range r.fileOrder {
		file := r.files[uri]
		server.AddResource(&mcp.Resource{
			URI:         file.uri,
			Name:        file.name,
			Description: file.description,
			MIMEType:    file.mimeType,
			Size:        file.size,
		}, func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			contents := &mcp.ResourceContents{
				URI:      file.uri,
				MIMEType: file.mimeType,
				Blob:     file.blob,
			}
			if file.isUTF8 {
				contents.Text = file.text
				contents.Blob = nil
			}
			return &mcp.ReadResourceResult{
				Contents: []*mcp.ResourceContents{contents},
			}, nil
		})
	}

	return nil
}

// Skills returns a shallow copy of all loaded skill entries sorted by URI.
func (r *Registry) Skills() []Skill {
	out := make([]Skill, len(r.skills))
	copy(out, r.skills)
	return out
}

// SkillByURI looks up a loaded skill entry by its SKILL.md resource URI.
func (r *Registry) SkillByURI(uri string) (Skill, bool) {
	s, ok := r.byURI[uri]
	return s, ok
}

// SkillContent returns a copy of the raw SKILL.md bytes for the first loaded
// skill matching frontmatter name. Useful when a server reuses embedded skills
// for both MCP SEP-2640 and local prompt/A2A instructions.
func (r *Registry) SkillContent(name string) ([]byte, bool) {
	uri, ok := r.byName[name]
	if !ok {
		return nil, false
	}
	f, ok := r.files[uri]
	if !ok {
		return nil, false
	}
	if f.isUTF8 {
		return []byte(f.text), true
	}
	return slices.Clone(f.blob), true
}

// FileContent returns a copy of the raw bytes and MIME type for any registered
// skill:// URI.
func (r *Registry) FileContent(uri string) ([]byte, string, bool) {
	f, ok := r.files[uri]
	if !ok {
		return nil, "", false
	}
	if f.isUTF8 {
		return []byte(f.text), f.mimeType, true
	}
	return slices.Clone(f.blob), f.mimeType, true
}

func parseCursor(cursor string, total int) (int, error) {
	if strings.TrimSpace(cursor) == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(cursor)
	if err != nil || n < 0 || n > total {
		return 0, fmt.Errorf("invalid pagination cursor %q", cursor)
	}
	return n, nil
}

func detectMIMEType(relPath string, isUTF8 bool) string {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".md", ".markdown":
		return "text/markdown"
	case ".json":
		return "application/json"
	case ".yaml", ".yml":
		return "application/yaml"
	case ".sh":
		return "application/x-sh"
	case ".py":
		return "text/x-python"
	case ".go":
		return "text/x-go"
	case ".dot", ".gv", ".gvpr", ".txt":
		return "text/plain"
	}
	if mt := mime.TypeByExtension(path.Ext(relPath)); mt != "" {
		return mt
	}
	if isUTF8 {
		return "text/plain"
	}
	return "application/octet-stream"
}
