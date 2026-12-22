package repo

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

type Finding struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Severity       string `json:"severity"`
	Confidence     string `json:"confidence"`
	File           string `json:"file,omitempty"`
	Line           int    `json:"line,omitempty"`
	Evidence       string `json:"evidence,omitempty"`
	Recommendation string `json:"recommendation"`
}

type Result struct {
	Source       string         `json:"source"`
	FilesTotal   int            `json:"files_total"`
	FilesScanned int            `json:"files_scanned"`
	Summary      map[string]int `json:"summary"`
	Findings     []Finding      `json:"findings"`
	CheckedAt    time.Time      `json:"checked_at"`
}

type rule struct {
	id, title, severity, confidence, fix string
	re                                   *regexp.Regexp
	exts                                 map[string]bool // nil = any text file
	names                                map[string]bool // match on base name (e.g. dockerfile)
	skipMarkup                           bool            // skip docs/lock files
	secret                               bool            // redact evidence
	skipLine                             *regexp.Regexp  // lines to ignore
}

func set(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

var (
	scriptExts  = set(".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".php", ".rb")
	shellExts   = set(".sh", ".bash", ".yml", ".yaml", ".dockerfile", ".mk", ".makefile")
	placeholder = regexp.MustCompile(`(?i)example|changeme|change_me|your[_-]|xxx|<[^>]+>|\$\{|\{\{|process\.env|os\.getenv|getenv|env\[|dummy|placeholder|sample|test|\*\*\*`)
)

var rules = []rule{
	{id: "SEC-001", title: "AWS access key ID", severity: "high", confidence: "high", secret: true,
		re:  regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
		fix: "Revoke and rotate the key, remove it from history, and load credentials from the environment or a secrets manager"},
	{id: "SEC-002", title: "Private key committed", severity: "high", confidence: "high",
		re:  regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----`),
		fix: "Revoke the key pair, remove it from history, and store keys outside the repository"},
	{id: "SEC-003", title: "GitHub token", severity: "high", confidence: "high", secret: true,
		re:  regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`),
		fix: "Revoke the token in GitHub settings and use repository secrets instead"},
	{id: "SEC-004", title: "Slack token", severity: "high", confidence: "high", secret: true,
		re:  regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`),
		fix: "Revoke the token in Slack and store it in a secrets manager"},
	{id: "SEC-005", title: "Google API key", severity: "medium", confidence: "medium", secret: true,
		re:  regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`),
		fix: "Restrict the key by referrer/IP/API in Google Cloud and rotate it if it should be private"},
	{id: "SEC-006", title: "Stripe live key", severity: "high", confidence: "high", secret: true,
		re:  regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{24,}\b`),
		fix: "Roll the key in the Stripe dashboard and load it from the environment"},
	{id: "SEC-007", title: "Possible hardcoded credential", severity: "medium", confidence: "low", secret: true, skipMarkup: true,
		re:       regexp.MustCompile(`(?i)\b(password|passwd|secret|api_?key|access_?token|auth_?token)\b["']?\s*[:=]\s*["'][^"'\s]{8,}["']`),
		skipLine: placeholder,
		fix:      "If this is a real credential, rotate it and read it from the environment; otherwise ignore"},

	{id: "CODE-001", title: "TLS certificate verification disabled", severity: "medium", confidence: "medium",
		exts: set(".go"), re: regexp.MustCompile(`InsecureSkipVerify:\s*true`),
		fix: "Remove InsecureSkipVerify and trust the proper CA instead"},
	{id: "CODE-001", title: "TLS certificate verification disabled", severity: "medium", confidence: "medium",
		exts: set(".py", ".js", ".ts", ".rb", ".php"),
		re:   regexp.MustCompile(`verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|rejectUnauthorized:\s*false|CURLOPT_SSL_VERIFYPEER,\s*(false|0)`),
		fix:  "Keep certificate verification enabled and configure the CA bundle if needed"},
	{id: "CODE-002", title: "Dynamic code evaluation", severity: "medium", confidence: "low",
		exts: scriptExts, re: regexp.MustCompile(`\beval\s*\(|\bnew Function\s*\(`),
		fix: "Avoid eval; parse data with a safe parser and dispatch with explicit maps"},
	{id: "CODE-003", title: "Shell command execution", severity: "medium", confidence: "low",
		exts: set(".py", ".js", ".ts", ".go", ".rb", ".php"),
		re:   regexp.MustCompile(`\bos\.system\(|shell\s*=\s*True|child_process|\bexec\.Command\(\s*"(sh|bash|cmd|powershell)"|\bshell_exec\(|\bpassthru\(`),
		fix:  "Pass arguments as a list without a shell and never include untrusted input in command strings"},
	{id: "CODE-004", title: "Weak hash algorithm (MD5/SHA-1)", severity: "low", confidence: "medium",
		exts: set(".go", ".py", ".js", ".ts", ".java", ".php", ".rb"),
		re:   regexp.MustCompile(`hashlib\.(md5|sha1)\(|"crypto/(md5|sha1)"|createHash\(\s*['"](md5|sha1)['"]|getInstance\(\s*"(MD5|SHA-?1)"|\bmd5\(`),
		fix:  "Use SHA-256+ for integrity and bcrypt/scrypt/argon2 for passwords"},
	{id: "CODE-005", title: "Unsafe deserialization", severity: "medium", confidence: "medium",
		exts:     set(".py", ".php", ".java", ".rb"),
		re:       regexp.MustCompile(`\bpickle\.loads?\(|\byaml\.load\(|\bunserialize\(|new ObjectInputStream\(|Marshal\.load\(`),
		skipLine: regexp.MustCompile(`SafeLoader|safe_load`),
		fix:      "Use safe formats (JSON) or safe loaders, and never deserialize untrusted data"},
	{id: "CODE-006", title: "Potential DOM XSS sink", severity: "low", confidence: "low",
		exts: set(".js", ".jsx", ".ts", ".tsx", ".html", ".vue"),
		re:   regexp.MustCompile(`\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\(|v-html`),
		fix:  "Prefer textContent or a vetted sanitizer such as DOMPurify"},
	{id: "CODE-007", title: "SQL built by string concatenation or formatting", severity: "medium", confidence: "low",
		exts: set(".go", ".py", ".js", ".ts", ".java", ".php", ".rb"),
		re:   regexp.MustCompile(`(?i)(\b(select|insert into|delete from)\b.*["']\s*\+\s*\w)|(sprintf\(\s*["'][^"']*\b(select|insert into|delete from|update\s+\w+\s+set)\b[^"']*%[sdv])|(\b(execute|query)\(\s*f["'][^"']*\b(select|insert|update|delete)\b[^"']*\{)`),
		fix:  "Use parameterized queries / prepared statements"},
	{id: "CODE-008", title: "World-writable permissions", severity: "low", confidence: "medium",
		exts: shellExts, names: set("dockerfile", "makefile"), re: regexp.MustCompile(`chmod\s+(-R\s+)?0?777\b`),
		fix: "Grant the narrowest permissions required"},
	{id: "CODE-009", title: "Remote script piped to shell", severity: "medium", confidence: "medium",
		exts: shellExts, names: set("dockerfile", "makefile"),
		re:  regexp.MustCompile(`(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b`),
		fix: "Download, verify a checksum or signature, then execute"},
	{id: "CI-001", title: "Workflow uses pull_request_target", severity: "medium", confidence: "low",
		exts: set(".yml", ".yaml"), names: nil, re: regexp.MustCompile(`\bpull_request_target\b`),
		fix: "Avoid checking out or running untrusted PR code in pull_request_target workflows"},
	{id: "CI-002", title: "Untrusted GitHub event data used in workflow (script injection)", severity: "medium", confidence: "medium",
		exts: set(".yml", ".yaml"),
		re:   regexp.MustCompile(`\$\{\{\s*github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.ref|head\.label)|comment\.body|review\.body|head_commit\.message|commits\[[^\]]*\]\.message)`),
		fix:  "Pass the value through an environment variable and reference it as a shell variable"},
}

var skipDirs = set("node_modules", "vendor", ".git", "dist", "build", "third_party", "__pycache__")

func skipPath(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if skipDirs[seg] {
			return true
		}
	}
	base := path.Base(p)
	return strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".min.css") || strings.HasSuffix(base, ".map")
}

func isMarkup(base, ext string) bool {
	switch ext {
	case ".md", ".markdown", ".rst", ".txt", ".lock", ".sum":
		return true
	}
	return base == "package-lock.json" || base == "yarn.lock"
}

func (r rule) applies(base, ext string) bool {
	if r.exts == nil && r.names == nil {
		return true
	}
	return r.exts[ext] || r.names[base]
}

func redact(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + strings.Repeat("*", 8) + s[len(s)-2:]
}

func trunc(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 140 {
		return s[:140] + "..."
	}
	return s
}

// Analyze runs all checks over files. Findings are sorted by severity.
func Analyze(source string, files []File) Result {
	res := Result{Source: source, FilesTotal: len(files), Findings: []Finding{}, CheckedAt: time.Now().UTC()}
	lower := map[string]bool{}
	for _, f := range files {
		lower[strings.ToLower(f.Path)] = true
	}
	seen := map[string]bool{}
	add := func(f Finding) {
		key := fmt.Sprintf("%s|%s|%d", f.ID, f.File, f.Line)
		if seen[key] {
			return
		}
		seen[key] = true
		res.Findings = append(res.Findings, f)
	}

	for _, f := range files {
		if skipPath(f.Path) {
			continue
		}
		base := strings.ToLower(path.Base(f.Path))
		ext := path.Ext(base)

		// Repository hygiene checks on file names.
		if base == ".env" || (strings.HasPrefix(base, ".env.") && !hasAny(base, ".example", ".sample", ".template", ".dist", ".defaults")) {
			add(Finding{ID: "REPO-002", Title: "Environment file committed", Severity: "high", Confidence: "medium", File: f.Path,
				Recommendation: "Remove it from the repository and history, rotate its secrets, and commit a .env.example instead"})
		}
		switch {
		case set("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")[base]:
			add(Finding{ID: "REPO-003", Title: "SSH private key file committed", Severity: "high", Confidence: "high", File: f.Path,
				Recommendation: "Revoke the key and remove it from history"})
		case ext == ".pem" || ext == ".key" || ext == ".p12" || ext == ".pfx" || ext == ".jks":
			add(Finding{ID: "REPO-003", Title: "Key or keystore file committed", Severity: "medium", Confidence: "low", File: f.Path,
				Recommendation: "Confirm it holds no private key; if it does, rotate it and remove it from history"})
		}

		if f.Data == nil {
			continue
		}
		res.FilesScanned++

		if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || ext == ".dockerfile" {
			dockerChecks(f, add)
		}

		isMark := isMarkup(base, ext)
		lines := strings.Split(string(f.Data), "\n")
		for _, rl := range rules {
			if !rl.applies(base, ext) || (rl.skipMarkup && isMark) {
				continue
			}
			if rl.id[:3] != "SEC" && isMark {
				continue
			}
			if rl.id == "CI-001" || rl.id == "CI-002" {
				if !strings.HasPrefix(f.Path, ".github/workflows/") {
					continue
				}
			}
			for i, line := range lines {
				if len(line) > 2000 {
					continue
				}
				m := rl.re.FindString(line)
				if m == "" {
					continue
				}
				if rl.skipLine != nil && rl.skipLine.MatchString(line) {
					continue
				}
				ev := trunc(line)
				if rl.secret {
					ev = trunc(strings.Replace(line, m, redact(m), 1))
					if rl.id == "SEC-007" {
						ev = redactAssignment(line)
					}
				}
				add(Finding{ID: rl.id, Title: rl.title, Severity: rl.severity, Confidence: rl.confidence,
					File: f.Path, Line: i + 1, Evidence: ev, Recommendation: rl.fix})
			}
		}
	}

	if !lower[".gitignore"] {
		add(Finding{ID: "REPO-004", Title: "No .gitignore", Severity: "low", Confidence: "high",
			Recommendation: "Add a .gitignore to keep build output, env files and keys out of version control"})
	}
	if !lower["security.md"] && !lower[".github/security.md"] && !lower["docs/security.md"] {
		add(Finding{ID: "REPO-001", Title: "No SECURITY.md vulnerability reporting policy", Severity: "informational", Confidence: "high",
			Recommendation: "Add a SECURITY.md describing how to report vulnerabilities"})
	}

	res.Summary = map[string]int{"high": 0, "medium": 0, "low": 0, "informational": 0}
	for _, f := range res.Findings {
		res.Summary[f.Severity]++
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2, "informational": 3}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if rank[a.Severity] != rank[b.Severity] {
			return rank[a.Severity] < rank[b.Severity]
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	return res
}

var assignRe = regexp.MustCompile(`([:=]\s*)(["'])[^"'\s]{8,}(["'])`)

func redactAssignment(line string) string {
	return trunc(assignRe.ReplaceAllString(line, `$1$2********$3`))
}

func hasAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

var fromRe = regexp.MustCompile(`(?i)^\s*FROM\s+(--\S+\s+)*(\S+)`)

func dockerChecks(f File, add func(Finding)) {
	hasUser := false
	for i, line := range strings.Split(string(f.Data), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToUpper(t), "USER ") {
			hasUser = true
		}
		if m := fromRe.FindStringSubmatch(t); m != nil {
			img := m[2]
			if strings.EqualFold(img, "scratch") || strings.HasPrefix(img, "$") || strings.Contains(img, "@sha256:") {
				continue
			}
			name := img
			if j := strings.LastIndex(name, "/"); j >= 0 {
				name = name[j+1:]
			}
			if !strings.Contains(name, ":") || strings.HasSuffix(name, ":latest") {
				add(Finding{ID: "DOCKER-002", Title: "Base image not pinned to a version", Severity: "low", Confidence: "high",
					File: f.Path, Line: i + 1, Evidence: trunc(t), Recommendation: "Pin the base image to a specific version or digest"})
			}
		}
	}
	if !hasUser {
		add(Finding{ID: "DOCKER-001", Title: "Container runs as root (no USER instruction)", Severity: "low", Confidence: "medium",
			File: f.Path, Recommendation: "Add a non-root USER instruction"})
	}
}
