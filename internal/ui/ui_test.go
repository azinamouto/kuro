package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/azinamouto/kuro/internal/scanner"
	"github.com/azinamouto/kuro/internal/scope"
)

const host = "127.0.0.1:9000"

func check(h http.Handler, origin, target string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(target)
	r := httptest.NewRequest(http.MethodPost, "http://"+host+"/check", strings.NewReader(string(body)))
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestInspector(t *testing.T) {
	var calls atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.Path != "/page" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "Nosniff")
		w.WriteHeader(http.StatusOK)
	}))
	defer local.Close()
	const origin = "http://" + host
	locked := handler(host, &scope.Policy{Version: 1, Origin: local.URL, MaxRequests: 1})
	unlocked := handler(host, nil)
	for _, tc := range []struct {
		h              http.Handler
		origin, target string
		want           int
	}{
		{locked, "https://other.invalid", local.URL, 403},
		{locked, "", local.URL, 403},
		{locked, origin, origin + "/demo", 400},
		{unlocked, origin, "http://example.org:80", 400},
		{unlocked, origin, "http://127.0.0.1:65536", 400},
		{unlocked, origin, "http://127.0.0.1:0", 400},
		{locked, origin, local.URL + "/page", 200},
	} {
		got := check(tc.h, tc.origin, tc.target)
		if got.Code != tc.want {
			t.Errorf("%s: got %d, want %d: %s", tc.target, got.Code, tc.want, got.Body)
		}
		if tc.want == 200 {
			var result scanner.Result
			if err := json.Unmarshal(got.Body.Bytes(), &result); err != nil || result.Status != 200 || result.Target != tc.target || len(result.Findings) != 0 {
				t.Errorf("unexpected report: %s", got.Body)
			}
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one GET, got %d", calls.Load())
	}
}

func TestEmbeddedUI(t *testing.T) {
	h := handler(host, nil)
	for _, path := range []string{"/", "/static/app.js", "/static/style.css", "/static/landscape.js", "/static/kuro.svg", "/config", "/demo"} {
		r := httptest.NewRequest("GET", "http://"+host+path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Errorf("%s: %d, %d bytes", path, w.Code, w.Body.Len())
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://unexpected.invalid/config", nil))
	if w.Code != http.StatusForbidden {
		t.Fatal("accepted unexpected host")
	}
}
