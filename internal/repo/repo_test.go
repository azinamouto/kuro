package repo

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseGitHubURL(t *testing.T) {
	ok := map[string]Ref{
		"https://github.com/golang/go":          {Owner: "golang", Name: "go"},
		"https://github.com/golang/go.git":      {Owner: "golang", Name: "go"},
		"github.com/golang/go/":                 {Owner: "golang", Name: "go"},
		"golang/go":                             {Owner: "golang", Name: "go"},
		"https://github.com/o/r/tree/feature/x": {Owner: "o", Name: "r", Rev: "feature/x"},
	}
	for in, want := range ok {
		got, err := ParseGitHubURL(in)
		if err != nil || got != want {
			t.Errorf("%q: got %+v, %v want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "https://evil.com/a/b", "https://github.com/a", "https://u:p@github.com/a/b", "https://github.com.evil.com/a/b", "https://github.com/a/..", "file:///etc/passwd"} {
		if _, err := ParseGitHubURL(in); err == nil {
			t.Errorf("%q should be rejected", in)
		}
	}
}

func makeZip(t *testing.T, files map[string]string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, c := range files {
		w, _ := zw.Create(n)
		w.Write([]byte(c))
	}
	zw.Close()
	return buf.Bytes()
}

var sample = map[string]string{
	"o-r-abc/main.go":                 "package main\nvar c = &tls.Config{InsecureSkipVerify: true}\n",
	"o-r-abc/config.py":               "key = 'AKIAABCDEFGHIJKLMNOP'\nrequests.get(u, verify=False)\n",
	"o-r-abc/.env":                    "X=1\n",
	"o-r-abc/Dockerfile":              "FROM ubuntu\nRUN curl http://x | sh\n",
	"o-r-abc/.github/workflows/a.yml": "on: pull_request_target\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n",
	"o-r-abc/node_modules/x/index.js": "eval('x')",
	"o-r-abc/../evil.txt":             "x",
}

func ids(r Result) map[string]bool {
	m := map[string]bool{}
	for _, f := range r.Findings {
		m[f.ID] = true
	}
	return m
}

func TestAnalyzeZip(t *testing.T) {
	files, err := ReadZip(makeZip(t, sample))
	if err != nil {
		t.Fatal(err)
	}
	r := Analyze("test", files)
	got := ids(r)
	for _, want := range []string{"CODE-001", "SEC-001", "REPO-002", "CODE-009", "CI-001", "CI-002", "DOCKER-001", "DOCKER-002", "REPO-001", "REPO-004"} {
		if !got[want] {
			t.Errorf("missing finding %s; got %v", want, got)
		}
	}
	if got["CODE-002"] {
		t.Error("node_modules must be skipped")
	}
	for _, f := range r.Findings {
		if f.ID == "SEC-001" && bytes.Contains([]byte(f.Evidence), []byte("AKIAABCDEFGHIJKLMNOP")) {
			t.Error("secret must be redacted")
		}
	}
	for _, f := range files {
		if f.Path == "evil.txt" || f.Path == "../evil.txt" {
			t.Error("traversal entry kept")
		}
	}
}

func TestFetch(t *testing.T) {
	z := makeZip(t, sample)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/zipball":
			w.Write(z)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := Fetcher{BaseURL: srv.URL, Client: srv.Client()}
	files, err := f.Fetch(context.Background(), Ref{Owner: "o", Name: "r"})
	if err != nil || len(files) == 0 {
		t.Fatalf("fetch: %v", err)
	}
	if _, err := f.Fetch(context.Background(), Ref{Owner: "o", Name: "missing"}); err == nil {
		t.Fatal("expected not-found error")
	}
}
