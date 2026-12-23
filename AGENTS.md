# Working on Kuro

- Run commands from the directory containing `go.mod`. Keep changes compatible with Go 1.23.
- The CLI starts in `cmd/kuro`. The inspector in `internal/ui` embeds plain HTML, CSS and JavaScript from `static/`. Restart `go run ./cmd/kuro ui -no-open` after editing assets.
- Keep HTTP checks limited to one GET to a literal loopback IP and explicit port. Preserve scope validation, the dial guard, redirect blocking and the locked session's request limit. Use `httptest` fixtures for network tests.
- Treat imported reports as untrusted data. Render their contents as text and keep them in the browser. Keep local policies, tokens, generated reports and binaries out of commits.
- Format changed Go files with `gofmt`. Run `go test ./...` and `go vet ./...`. For UI changes, check the demo and a locked session in the browser. Update the README when behavior changes.
