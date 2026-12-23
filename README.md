# Kuro

Kuro checks HTTP response headers on local services and displays the results in your browser. The command line can also generate reports for source repositories. Both use the same executable.

**Use Kuro only on services and projects you own or have permission to assess.** This alpha covers a small set of checks. Review each finding in context.

## Get started

If you already have `kuro.exe`, double-click it and skip to [Run your first check](#run-your-first-check).

### Build from source

Install [Go 1.23 or newer](https://go.dev/dl/). The browser interface is built into the executable. No Node.js installation or separate web server is required.

Clone the repository, or open a terminal in the folder containing `go.mod` if you already downloaded the source.

```sh
git clone https://github.com/azinamouto/kuro.git
cd kuro
```

**Windows PowerShell**

```powershell
go build -o kuro.exe ./cmd/kuro
.\kuro.exe
```

**macOS or Linux**

```sh
go build -o kuro ./cmd/kuro
./kuro
```

Kuro opens your default browser and prints its address in the terminal. Keep the terminal open. Press **Ctrl+C** there to stop Kuro when you're done. Closing the browser tab leaves the server running.

## Run your first check

1. **Try the demo.** The first page shows a real check of Kuro's built-in demo. Expect HTTP 200 and three findings. The demo deliberately omits several headers.
2. **Enter your service URL.** Replace the demo address with a running local endpoint, such as `http://127.0.0.1:8080/`. Use plain HTTP, a literal loopback IP and an explicit port. Leave credentials and sensitive query parameters out of the URL.
3. **Select Run check.** Kuro sends one GET request. It reads the response headers, skips the response body and never follows redirects.
4. **Review the results.** Confirm the URL and time above the findings. Search by rule ID, title, file path, evidence or recommendation. Combine search with a severity filter, then select a row for details. After changing your service, run the check again.

### Save and reopen reports

- **Export JSON** downloads the entire current report, including findings hidden by filters. Export before reloading the tab or replacing the report.
- **Open report** reads an HTTP or repository report from your device in the browser. The file limit is 32 MiB. Opening a report leaves the target field unchanged.
- Reports can contain full URLs, paths and source excerpts. Review them before sharing and keep private reports out of version control.

### Understand HTTP findings

| Rule | What Kuro observed |
| --- | --- |
| `HDR-001` | `X-Content-Type-Options` is missing or its value differs from `nosniff`. |
| `HDR-002` | The response has no `Content-Security-Policy` header. |
| `HDR-003` | An HTML response lacks both `X-Frame-Options` and a CSP `frame-ancestors` directive. |
| `SCOPE-001` | A redirect points outside the permitted scope. Kuro left it unfollowed. |

A successful HTTP status means the server answered. A report with zero findings means only that these checks found nothing to flag.

## Restrict checks to one service

By default, the browser accepts any valid loopback HTTP URL. To lock a session to one origin, copy [scope.example.json](scope.example.json) to `scope.json` and adjust the port to match your service.

```json
{
  "version": 1,
  "origin": "http://127.0.0.1:8080",
  "max_requests": 10
}
```

Run these commands from the folder containing your policy. On macOS and Linux, replace `.\kuro.exe` with `./kuro`.

```powershell
.\kuro.exe scope -file scope.json
.\kuro.exe ui -scope scope.json
```

The locked session skips the demo and waits for **Run check**. You can change the path while keeping the same scheme, IP and port.

`max_requests` sets a limit of 1 to 1000 requests shared by all tabs connected to that inspector. Each accepted check uses one request, even if the service fails to respond. Invalid targets and checks rejected while another check runs do not count. Reloading the page keeps the remaining count.

When the counter reaches zero, you can still open and export reports. Restart the inspector to begin a new session. The CLI `scan` command runs independently and makes one request per invocation.

## Command line

Run `.\kuro.exe --help` for a command overview or add `-h` after a command to see its options.

| Command | Purpose |
| --- | --- |
| `ui -no-open` | Start the inspector and print its URL without opening a tab. |
| `scope -file scope.json` | Validate a policy without contacting the target. |
| `scan -scope scope.json -out report.json` | Check the policy origin and save an HTTP report. Add `-target` for a different path on the same origin. |
| `repo -path . -out repo-report.json` | Review the current source folder and save a repository report. |

The `repo` command runs static checks on source files and project configuration. It also accepts a GitHub repository URL for an authorized project. That mode downloads an archive from GitHub into memory. The HTTP inspector stays loopback-only. Use **Open report** in the inspector to review either report format.

Choose a new `-out` filename to keep earlier reports. The CLI overwrites an existing output file.

## Troubleshooting

| Symptom | What to do |
| --- | --- |
| The browser didn't open or an old tab disconnected | Open the address printed in the current terminal. Kuro chooses a temporary port each time it starts. |
| The URL was rejected | Use a URL like `http://127.0.0.1:8080/`. Hostnames such as `localhost`, HTTPS, missing ports and URL fragments are unsupported. |
| Kuro can't reach the service | Start your application and confirm its HTTP port. The port in Kuro's browser address belongs to the inspector. Enter your application's port in the target field. |
| The target is out of scope | Check the IP and port in the policy. Restart the inspector after editing the file. |
| A report won't open | Choose an unmodified Kuro JSON report under the size limit. A scope policy is a separate file. |

## Development

```sh
go test ./...
go vet ./...
```

The entry point is [cmd/kuro](cmd/kuro). The [browser interface](internal/ui) uses the same [scope policy](internal/scope) and [HTTP checks](internal/scanner) as the CLI. Rebuild the executable after editing embedded assets. See the [roadmap](docs/ROADMAP.md) for planned work.
