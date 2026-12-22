package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/azinamouto/kuro/internal/repo"
	"github.com/azinamouto/kuro/internal/report"
	"github.com/azinamouto/kuro/internal/scanner"
	"github.com/azinamouto/kuro/internal/scope"
	"github.com/azinamouto/kuro/internal/ui"
)

func main() {
	if len(os.Args) < 2 {
		runUI(nil)
		return
	}
	switch os.Args[1] {
	case "ui":
		runUI(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	case "scope":
		f := flag.NewFlagSet("scope", flag.ExitOnError)
		path := f.String("file", "scope.json", "scope policy")
		_ = f.Parse(os.Args[2:])
		p, err := scope.Load(*path)
		fatal(err)
		fmt.Printf("Valid loopback scope: %s (max %d requests)\n", p.Origin, p.MaxRequests)
	case "scan":
		f := flag.NewFlagSet("scan", flag.ExitOnError)
		path := f.String("scope", "scope.json", "scope policy")
		target := f.String("target", "", "target URL")
		out := f.String("out", "report.json", "report path")
		_ = f.Parse(os.Args[2:])
		p, err := scope.Load(*path)
		fatal(err)
		if *target == "" {
			*target = p.Origin
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		r, err := scanner.Scan(ctx, p, *target)
		fatal(err)
		fatal(report.Write(*out, r))
		fmt.Printf("Scanned %s: HTTP %d, %d observations; report: %s\n", r.Target, r.Status, len(r.Findings), *out)
	case "repo":
		runRepo(os.Args[2:])
	default:
		usage()
		os.Exit(1)
	}
}

func runUI(args []string) {
	f := flag.NewFlagSet("ui", flag.ExitOnError)
	path := f.String("scope", "", "restrict the inspector to this scope policy")
	noOpen := f.Bool("no-open", false, "print the local URL without opening a browser")
	_ = f.Parse(args)
	if f.NArg() != 0 {
		f.Usage()
		os.Exit(1)
	}
	var policy *scope.Policy
	if *path != "" {
		p, err := scope.Load(*path)
		fatal(err)
		policy = &p
	}
	fatal(ui.Run(policy, !*noOpen))
}

func runRepo(args []string) {
	f := flag.NewFlagSet("repo", flag.ExitOnError)
	rawURL := f.String("url", "", "public GitHub repository URL (https://github.com/owner/repo[/tree/ref])")
	dir := f.String("path", "", "local folder to check instead of a GitHub URL")
	rev := f.String("ref", "", "branch, tag or commit (default: repository default branch)")
	token := f.String("token", os.Getenv("GITHUB_TOKEN"), "optional GitHub token to raise API rate limits (or set GITHUB_TOKEN)")
	out := f.String("out", "repo-report.json", "report path")
	failOn := f.String("fail-on", "", "exit with code 2 if a finding of this severity or higher exists (high|medium|low)")
	timeout := f.Duration("timeout", 3*time.Minute, "download timeout")
	// Allow the URL as a bare positional argument: kuro repo https://github.com/o/r
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		args = append([]string{"-url", args[0]}, args[1:]...)
	}
	_ = f.Parse(args)
	if (*rawURL == "") == (*dir == "") {
		fmt.Fprintln(os.Stderr, "error: provide exactly one of -url or -path")
		os.Exit(1)
	}

	var files []repo.File
	var source string
	if *dir != "" {
		var err error
		files, err = repo.ReadDir(*dir)
		fatal(err)
		source = *dir
	} else {
		ref, err := repo.ParseGitHubURL(*rawURL)
		fatal(err)
		if *rev != "" {
			ref.Rev = *rev
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		fmt.Printf("Downloading %s ...\n", ref)
		files, err = repo.Fetcher{Token: *token}.Fetch(ctx, ref)
		fatal(err)
		source = ref.String()
	}

	res := repo.Analyze(source, files)
	fatal(report.Write(*out, res))

	fmt.Printf("\nChecked %s\n%d files (%d text files scanned)\n", res.Source, res.FilesTotal, res.FilesScanned)
	fmt.Printf("high: %d  medium: %d  low: %d  info: %d\n\n",
		res.Summary["high"], res.Summary["medium"], res.Summary["low"], res.Summary["informational"])
	shown := 0
	for _, fd := range res.Findings {
		if shown == 25 {
			fmt.Printf("... %d more in %s\n", len(res.Findings)-shown, *out)
			break
		}
		loc := fd.File
		if fd.Line > 0 {
			loc = fmt.Sprintf("%s:%d", fd.File, fd.Line)
		}
		fmt.Printf("[%s] %s %s (confidence %s)\n", fd.Severity, fd.ID, fd.Title, fd.Confidence)
		if loc != "" {
			fmt.Printf("    %s\n", loc)
		}
		if fd.Evidence != "" {
			fmt.Printf("    %s\n", fd.Evidence)
		}
		shown++
	}
	fmt.Printf("\nReport: %s\nThese are static observations; verify each manually.\n", *out)

	if *failOn != "" {
		order := []string{"high", "medium", "low"}
		for _, s := range order {
			if res.Summary[s] > 0 {
				os.Exit(2)
			}
			if s == *failOn {
				break
			}
		}
	}
}

func usage() {
	fmt.Println(`KURO alpha
  kuro ui    [-scope scope.json] [-no-open] (default command)
  kuro scope -file scope.json
  kuro scan  -scope scope.json [-target http://127.0.0.1:8080] [-out report.json]
  kuro repo  <github-url> [-ref branch] [-out repo-report.json] [-token T] [-fail-on high|medium|low]
  kuro repo  -path ./local/folder`)
}

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
