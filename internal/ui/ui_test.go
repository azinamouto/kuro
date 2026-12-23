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

func TestSessionBudget(t *testing.T) {
	const origin = "http://" + host
	var calls atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer local.Close()
	policy := &scope.Policy{Version: 1, Origin: local.URL, MaxRequests: 2}
	locked := handler(host, policy)
	assertRemaining := func(h http.Handler, want string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", origin+"/config", nil))
		if got := w.Header().Get(remainingHeader); got != want {
			t.Fatalf("remaining = %q, want %q", got, want)
		}
	}
	assertRemaining(locked, "2")
	for _, tc := range []struct {
		target string
		status int
		left   string
	}{
		{origin, http.StatusBadRequest, "2"},
		{local.URL, http.StatusOK, "1"},
		{local.URL + "/other", http.StatusOK, "0"},
		{local.URL, http.StatusTooManyRequests, "0"},
	} {
		w := check(locked, origin, tc.target)
		if w.Code != tc.status || w.Header().Get(remainingHeader) != tc.left {
			t.Fatalf("check %s: got %d, %v", tc.target, w.Code, w.Header())
		}
		assertRemaining(locked, tc.left)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected two requests, got %d", calls.Load())
	}
	assertRemaining(handler(host, policy), "2")
	unlocked := handler(host, nil)
	assertRemaining(unlocked, "")
	for range 3 {
		w := check(unlocked, origin, local.URL)
		if w.Code != http.StatusOK || w.Header().Get(remainingHeader) != "" {
			t.Fatalf("unexpected unlocked response: %d, %v", w.Code, w.Header())
		}
	}
}

func TestBusyCheckAndFailedAttempt(t *testing.T) {
	const origin = "http://" + host
	started, release := make(chan struct{}), make(chan struct{})
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		panic(http.ErrAbortHandler) // Close the connection without a response.
	}))
	defer local.Close()
	h := handler(host, &scope.Policy{Version: 1, Origin: local.URL, MaxRequests: 2})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- check(h, origin, local.URL) }()
	select {
	case <-started:
	case w := <-done:
		t.Fatalf("first check failed to start: %d", w.Code)
	}
	busy := check(h, origin, local.URL)
	close(release)
	if busy.Code != http.StatusConflict || busy.Header().Get(remainingHeader) != "1" {
		t.Errorf("busy response: %d, %v", busy.Code, busy.Header())
	}
	if w := <-done; w.Code != http.StatusBadGateway || w.Header().Get(remainingHeader) != "1" {
		t.Errorf("failed response: %d, %v", w.Code, w.Header())
	}
}
