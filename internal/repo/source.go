// Package repo fetches a public GitHub repository (or reads a local folder)
// and runs static security checks on its contents. Nothing is extracted to
// disk and nothing from the repository is executed.
package repo

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	MaxArchiveBytes = 150 << 20 // compressed download cap
	MaxFileBytes    = 1 << 20   // files larger than this are listed but not scanned
	MaxFiles        = 20000
	MaxTotalBytes   = 300 << 20 // total uncompressed bytes read
)

// File is one repository file. Data is nil when the file was too large or binary.
type File struct {
	Path string // slash-separated, relative to the repo root
	Size int64
	Data []byte
}

// Ref identifies a GitHub repository and an optional branch/tag/commit.
type Ref struct {
	Owner string
	Name  string
	Rev   string
}

func (r Ref) String() string {
	s := "https://github.com/" + r.Owner + "/" + r.Name
	if r.Rev != "" {
		s += "/tree/" + r.Rev
	}
	return s
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)

// ParseGitHubURL accepts https://github.com/owner/repo, with optional .git
// suffix, trailing slash or /tree/<ref>, plus the schemeless and owner/repo forms.
func ParseGitHubURL(raw string) (Ref, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Ref{}, errors.New("empty repository URL")
	}
	if !strings.Contains(s, "://") {
		s = strings.TrimPrefix(s, "github.com/")
		s = strings.TrimPrefix(s, "www.github.com/")
		s = "https://github.com/" + strings.TrimPrefix(s, "/")
	}
	u, err := url.Parse(s)
	if err != nil {
		return Ref{}, err
	}
	host := strings.ToLower(u.Hostname())
	if u.Scheme != "https" && u.Scheme != "http" {
		return Ref{}, errors.New("only github.com URLs are supported")
	}
	if host != "github.com" && host != "www.github.com" {
		return Ref{}, fmt.Errorf("only github.com repositories are supported, got %q", host)
	}
	if u.User != nil {
		return Ref{}, errors.New("credentials in URL are not allowed")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return Ref{}, errors.New("URL must look like https://github.com/<owner>/<repo>")
	}
	r := Ref{Owner: parts[0], Name: strings.TrimSuffix(parts[1], ".git")}
	if !nameRe.MatchString(r.Owner) || !nameRe.MatchString(r.Name) || r.Name == "." || r.Name == ".." {
		return Ref{}, errors.New("invalid owner or repository name")
	}
	if len(parts) >= 4 && parts[2] == "tree" {
		r.Rev = strings.Join(parts[3:], "/")
		if strings.Contains(r.Rev, "..") || strings.ContainsAny(r.Rev, "?#\\ ") {
			return Ref{}, errors.New("invalid ref")
		}
	}
	return r, nil
}

// Fetcher downloads repository archives from GitHub.
type Fetcher struct {
	BaseURL string // default https://api.github.com
	Token   string // optional, raises the API rate limit
	Client  *http.Client
}

func trustedHost(h string) bool {
	h = strings.ToLower(h)
	return h == "github.com" || strings.HasSuffix(h, ".github.com") ||
		h == "githubusercontent.com" || strings.HasSuffix(h, ".githubusercontent.com")
}

// Fetch downloads the archive for ref (default branch when ref.Rev is empty)
// and returns its files with the archive's top-level folder stripped.
func (f Fetcher) Fetch(ctx context.Context, ref Ref) ([]File, error) {
	base := f.BaseURL
	if base == "" {
		base = "https://api.github.com"
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/zipball", strings.TrimRight(base, "/"), ref.Owner, ref.Name)
	if ref.Rev != "" {
		endpoint += "/" + (&url.URL{Path: ref.Rev}).EscapedPath()
	}
	client := f.Client
	if client == nil {
		client = &http.Client{
			Timeout: 3 * time.Minute,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) > 5 {
					return errors.New("too many redirects")
				}
				if req.URL.Scheme != "https" || !trustedHost(req.URL.Hostname()) {
					return fmt.Errorf("refusing redirect to %s", req.URL.Host)
				}
				return nil
			},
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "KURO/0.2 (repo-audit)")
	req.Header.Set("Accept", "application/vnd.github+json")
	if f.Token != "" {
		req.Header.Set("Authorization", "Bearer "+f.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("repository %s/%s (ref %q) not found or not public", ref.Owner, ref.Name, ref.Rev)
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
		return nil, errors.New("GitHub refused the request (likely API rate limit); set GITHUB_TOKEN or pass -token and retry")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("GitHub returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxArchiveBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxArchiveBytes {
		return nil, fmt.Errorf("archive larger than %d MB, refusing", MaxArchiveBytes>>20)
	}
	return ReadZip(data)
}

// ReadZip reads an archive fully in memory. Entry names are only used as
// labels, so path traversal in the archive cannot touch the filesystem.
func ReadZip(data []byte) ([]File, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("invalid archive: %w", err)
	}
	var files []File
	var total int64
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() || !zf.Mode().IsRegular() {
			continue
		}
		name := strings.ReplaceAll(zf.Name, "\\", "/")
		if i := strings.Index(name, "/"); i >= 0 {
			name = name[i+1:] // strip "<owner>-<repo>-<sha>/"
		}
		if name == "" || strings.HasPrefix(name, "/") || hasDotDot(name) {
			continue
		}
		if len(files) >= MaxFiles {
			return files, nil
		}
		f := File{Path: name, Size: int64(zf.UncompressedSize64)}
		if zf.UncompressedSize64 <= MaxFileBytes && total+f.Size <= MaxTotalBytes {
			rc, err := zf.Open()
			if err == nil {
				b, err := io.ReadAll(io.LimitReader(rc, MaxFileBytes+1))
				rc.Close()
				if err == nil && len(b) <= MaxFileBytes && !isBinary(b) {
					f.Data = b
					total += f.Size
				}
			}
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		return nil, errors.New("archive is empty")
	}
	return files, nil
}

// ReadDir loads a local folder with the same limits. .git is skipped.
func ReadDir(root string) ([]File, error) {
	st, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	var files []File
	var total int64
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // skip symlinks and devices
		}
		if len(files) >= MaxFiles {
			return filepath.SkipAll
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		f := File{Path: filepath.ToSlash(rel), Size: info.Size()}
		if info.Size() <= MaxFileBytes && total+info.Size() <= MaxTotalBytes {
			if b, err := os.ReadFile(p); err == nil && !isBinary(b) {
				f.Data = b
				total += f.Size
			}
		}
		files = append(files, f)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("no files found")
	}
	return files, nil
}

func hasDotDot(p string) bool {
	for _, s := range strings.Split(p, "/") {
		if s == ".." {
			return true
		}
	}
	return false
}

func isBinary(b []byte) bool {
	n := len(b)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}
