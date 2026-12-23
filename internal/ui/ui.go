// Package ui serves the embedded inspector on a private loopback listener.
package ui

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/azinamouto/kuro/internal/scanner"
	"github.com/azinamouto/kuro/internal/scope"
)

//go:embed static/*
var assets embed.FS

const remainingHeader = "Kuro-Requests-Remaining"

func Run(policy *scope.Policy, open bool) error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	host := ln.Addr().String()
	addr := "http://" + host
	s := &http.Server{
		Handler:      handler(host, policy),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  time.Minute,
	}
	fmt.Printf("Kuro is running at %s\nPress Ctrl+C to stop.\n", addr)
	if open {
		var cmd *exec.Cmd
		switch runtime.GOOS {
		case "windows":
			cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", addr)
		case "darwin":
			cmd = exec.Command("open", addr)
		default:
			cmd = exec.Command("xdg-open", addr)
		}
		if err := cmd.Start(); err != nil {
			fmt.Println("Open the address above in your browser.")
		} else {
			go cmd.Wait()
		}
	}
	return s.Serve(ln)
}

func handler(host string, locked *scope.Policy) http.Handler {
	origin := "http://" + host
	// Checks are serialized by busy, but other tabs can read /config mid-check.
	var remaining atomic.Int32
	if locked != nil {
		remaining.Store(int32(locked.MaxRequests))
	}
	setRemaining := func(w http.ResponseWriter) {
		if locked != nil {
			w.Header().Set(remainingHeader, strconv.Itoa(int(remaining.Load())))
		}
	}
	mux := http.NewServeMux()
	mux.Handle("GET /static/{asset}", http.FileServerFS(assets))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, assets, "static/index.html")
	})
	mux.HandleFunc("GET /config", func(w http.ResponseWriter, r *http.Request) {
		setRemaining(w)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(locked)
	})

	var busy atomic.Bool
	mux.HandleFunc("POST /check", func(w http.ResponseWriter, r *http.Request) {
		// Browser form submissions and cross-origin fetches must never trigger a request.
		if r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "Check must come from this inspector.", http.StatusForbidden)
			return
		}
		setRemaining(w)
		var target string
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
		if err != nil || json.Unmarshal(body, &target) != nil || target == "" {
			http.Error(w, "Enter a valid local HTTP URL.", http.StatusBadRequest)
			return
		}
		p := scope.Policy{Version: 1, Origin: target, MaxRequests: 1}
		if locked != nil {
			p = *locked
		}
		if err := p.Check(target); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !busy.CompareAndSwap(false, true) {
			http.Error(w, "A check is already running.", http.StatusConflict)
			return
		}
		defer busy.Store(false)
		if locked != nil {
			if remaining.Load() <= 0 {
				setRemaining(w)
				http.Error(w, "This session has reached its request limit.", http.StatusTooManyRequests)
				return
			}
			// Charge accepted attempts even when the service fails to respond.
			remaining.Add(-1)
			setRemaining(w)
		}
		res, err := scanner.Scan(r.Context(), p, target)
		if err != nil {
			msg := "Could not reach the service. Check that it is running on this port and accepts HTTP."
			if errors.Is(err, context.DeadlineExceeded) {
				msg = "No response within five seconds."
			}
			http.Error(w, msg, http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(res)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host {
			http.Error(w, "Invalid host", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// Deliberately bare, static example with no script, links or user content.
		if locked == nil && r.Method == http.MethodGet && r.URL.Path == "/demo" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, "<!doctype html><title>Kuro demo</title><p>Local example for Kuro's header checks.</p>")
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}
