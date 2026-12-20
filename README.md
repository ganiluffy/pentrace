# PENTRACE

**Pentest + Trace** - a live, terminal-first penetration-testing orchestration platform for
**Kali Linux**. Every target is checked against an authorized scope, every action is audited,
and every finding traces back to hashed, raw tool output.

> **Authorized testing only.** Only add targets you have written permission to test.

Built for **Kali Linux** (Python 3.12+, which current Kali ships).

![Home](docs/screenshots/1-home.svg)

## Quick start

```bash
git clone https://github.com/<you>/pentrace.git && cd pentrace
bash install.sh
```

Then open a new terminal and use it:

```bash
pentrace              # terminal interface: menus for every feature
pentrace dashboard    # web dashboard + reports: opens a private link in your browser
```

`install.sh` shows its plan and asks before changing anything. It installs:
- with apt: Nmap, TShark, Nuclei, FFUF, WhatWeb, ZAP, SQLMap, pipx and the PDF libraries;
- with pipx: PENTRACE, plus WeasyPrint (PDF), Playwright (screenshots) and the Anthropic SDK;
- then the Chromium browser for screenshots (about 150 MB) and the Nuclei templates.

Packages Kali already has are skipped.

- Run it as your normal user, **not** with `sudo` - it asks for your password when it needs it.
- If `pentrace` is "command not found" afterwards, log out and back in (pipx put it in
  `~/.local/bin`).
- No `sudo pentrace` either: Kali's Nmap already runs SYN scans and OS detection as a normal user.

| Option | What it does |
|---|---|
| `--with-burp` | Also installs Burp Suite Community |
| `--with-docker` | Also installs Docker, for the practice lab |
| `--with-seclists` | Also installs the SecLists wordlists |
| `--dry-run` | Prints what it would do, changes nothing |
| `-y` | Skips the confirmation |

**Practice lab.** With Docker installed (`--with-docker`), start OWASP Juice Shop, reachable only
from your machine:

```bash
sudo docker run -d --rm --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
pentrace assessment new --name "Juice Shop lab" --organization "My lab" --authorized-by "Me" -t 127.0.0.1 --lab
pentrace scan nmap        # lists the scan profiles; pick one
```

Stop it with `sudo docker stop juice-shop`.

## Status

| Milestone | Scope | State |
|---|---|---|
| **M1** | CLI + live TUI, assessments, scope engine, authorization, audit log, tool detection | **Done** |
| **M2** | Tool plugins, manuals, `explain`, safe profiles, command preview, Learning/Expert modes | **Done** |
| **M3** | Live Nmap scan end-to-end, jobs, evidence, findings, HTML report | **Done** |
| **M4** | TShark PCAP analysis, Nuclei JSONL streaming, OpenVAS / Nmap / Nuclei report import | **Done** (see verification notes) |
| **M5** | Web testing: WhatWeb, FFUF, built-in HTTP check, ZAP (passive / authorized active), screenshots, SQLMap (lab only) | **Done** (see verification notes) |
| **M6** | Burp: XML issue import, local token-protected API, Montoya extension (send selected issues) | **Done** (extension not compiled yet, see notes) |
| **M7** | Live web dashboard (FastAPI + SSE + React), PDF export | **Done** |
| **M8** | AI review: evidence-grounded explanations, false-positive hints, executive summary (opt-in) | **Done** (live API call not yet made, see notes) |
| **M9** | Release: Kali installer, CI + wheel smoke test, wheel/sdist + GitHub release on tag | **Done** (installer and CI not yet run for real, see notes) |

Menu items for unbuilt features are shown **disabled** with their milestone - nothing pretends to work.

## Install

`install.sh` (above) is the normal way. The rest of this section is for doing it by hand.

### By hand with pipx

Kali's system Python refuses `pip install` outside a virtual environment, so use
[pipx](https://pipx.pypa.io). It installs `pentrace` and `ptx` into their own environment.

```bash
sudo apt install pipx
pipx ensurepath                # then open a new terminal
pipx install .                 # from the cloned folder, or a release wheel
pentrace doctor
```

| Command | What it adds |
|---|---|
| `pipx inject pentrace weasyprint` | PDF reports (needs `libpango-1.0-0`, standard on Kali) |
| `pipx inject pentrace anthropic` | The AI review (`pentrace ai`) |
| `pipx inject --include-apps pentrace playwright`, then `playwright install --with-deps chromium` | Web screenshots. The browser is about 150 MB. |

**Upgrade:** `git pull`, then `bash install.sh` again (or `pipx install --force .`).

**Remove:** `pipx uninstall pentrace`. Your assessments, evidence and audit log stay in
`~/.local/share/pentrace`. Delete that folder yourself if you really want them gone.

### For development: from source

```bash
sudo apt install python3-venv git
git clone https://github.com/<you>/pentrace.git && cd pentrace
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,pdf,ai,screenshot]"
```

Without installing, `python -m pentrace ...` also works from the project folder.

The dashboard UI ships prebuilt in `pentrace/dashboard/static`, so Node.js is only needed to
change it. To build a wheel yourself: `pip install build`, then `python -m build`. Rebuild the
UI first if you changed it.

### Security tools

PENTRACE runs the Kali tools; `install.sh` installs them with your consent, and PENTRACE itself
never installs anything. `pentrace doctor` shows what is missing and the `apt` command for it.

| Tool | On Kali |
|---|---|
| Nmap, TShark, WhatWeb, SQLMap (lab only) | usually pre-installed |
| Nuclei, FFUF, ZAP | `install.sh`, or `sudo apt install nuclei ffuf zaproxy` |
| Burp Suite | `install.sh --with-burp`, or `sudo apt install burpsuite` |

### Releases

CI does the following (GitHub has no Kali runner, so it uses Ubuntu, which is also Debian-based):
- **Every push:** runs the tests (Python 3.12, 3.13 and 3.14), builds the dashboard from source,
  builds the wheel and sdist, and checks the wheel contains the UI, plugin files and report
  template.
- **Then a smoke test:** installs that wheel and uses it end to end. It runs doctor, creates an
  assessment, imports, verifies evidence, writes a report and runs an AI preview.
- **On a `v*` tag:** checks the tag matches `pentrace.__version__`, then publishes a GitHub
  release with the wheel, sdist and `pentrace-burp.jar`.

To release, bump `__version__` in `pentrace/__init__.py`, then tag:

```bash
git tag v0.1.0 && git push --tags
```

> **Verification status.**
> - The test suite passes on Kali (Python 3.13). The wheel was built and used from outside
>   the source tree on Kali.
> - `install.sh` has only been dry-run on Kali. Its first real run is still to come.
> - The workflow file parses, but it has **not run on GitHub yet**. The first push will be its
>   real test, including the `package`, `smoke` and `release` jobs and the Burp extension build.

## Use

```text
pentrace                         open the live terminal UI
pentrace doctor                  OS, data folder, installed/missing tools
pentrace tools                   installed / missing security tools + apt install hints
pentrace assessment new          create an authorized assessment (prompts for missing fields)
pentrace assessment list|show|use|close
pentrace check <target>          is an IP / CIDR / hostname / URL in scope? (always audited)
pentrace audit                   recent audit log entries
pentrace manual                  list tools with manuals
pentrace manual nmap             full manual: install, profiles, every argument, examples, sources
pentrace manual nmap -sV -p      explain specific options
pentrace manual nmap --live      the installed tool's own --help, verbatim
pentrace explain "nmap -sV -p 22 10.0.0.5"   explain any command + scope-check its targets
pentrace preview nmap            list safe profiles for a tool
pentrace preview nmap services -t 127.0.0.1 -p 22,80   full command preview (nothing runs)
pentrace scan nmap services -t 127.0.0.1 -p 22,80      preview, confirm, run live
pentrace jobs | jobs show J-1 | jobs tail J-1 -f       history, exact command, output
pentrace stop [J-1]              stop one job, or ALL running jobs (kill switch)
pentrace assets                  hosts and open services found
pentrace findings [--severity low] [--status new]       review findings
pentrace findings show F-1 | findings status F-1 confirmed --note "..."
pentrace evidence | evidence show E-1 | evidence verify  hashed raw output, tamper check
pentrace report [--open] [--pdf] HTML (or PDF) report of the active assessment
pentrace dashboard               live web dashboard on 127.0.0.1 (opens the browser)
pentrace scan tshark cleartext --pcap capture.pcapng   cleartext logins in a capture (offline)
pentrace scan nuclei safe -t 127.0.0.1                 Nuclei safe checks, findings stream live
pentrace import openvas|nmap|nuclei|zap|burp <file>    import a report (copied + hashed)
pentrace api                     local API for the PENTRACE Burp extension (127.0.0.1)
pentrace mode [learning|expert]  show or switch mode
pentrace version
```

`ptx` is a short alias for `pentrace`.

### Example

```text
> pentrace assessment new --name "Local Security Lab" --organization "Home lab" --authorized-by "Ganesh" -t 127.0.0.1 -t 172.20.0.0/24
Saved and set as active assessment (A-0001).

> pentrace check 127.0.0.1
IN SCOPE  127.0.0.1 is in scope  (A-0001 Local Security Lab)

> pentrace check 8.8.8.8
BLOCKED  8.8.8.8 is not in scope  (A-0001 Local Security Lab)

> pentrace check "127.0.0.1;whoami"
BLOCKED  not a valid hostname: '127.0.0.1;whoami'
```

In the TUI: **1 Network** -> **1 Assessment Scope** fills the same form; **4 Assessment
Management** lists assessments and checks targets live. Keys: arrows/number to choose,
`Enter` select, `Esc` back, `Ctrl+S` save, `n` new, `u` set active.

## Live scans (Milestone 3)

![Live scan](docs/screenshots/7-live-scan.svg)

```text
> pentrace scan nmap services -t 127.0.0.1 -p 22,80,443
  ...full preview: every argument explained, scope check, impact...
Run this command now? [y/N]: y
+-- LIVE ------------------------------------------------------+
| J-0001 nmap services · 4s · Ctrl+C to stop                   |
| ##########################..............  66.7% · 0:00:02 left |
| Open: 127.0.0.1:22/tcp, 127.0.0.1:80/tcp                     |
| Discovered open port 22/tcp on 127.0.0.1 ...                 |
+--------------------------------------------------------------+
1 host(s), 2 open service(s), 2 new finding(s), 0 seen again.
```

- **Re-checked at run time**: scope, authorization window, intrusive permission, allowed
  ports (an assessment that limits ports needs an explicit port list inside the limit) and
  the assessment's concurrency limit. Hostnames are replaced by the IPs the scope check
  approved, so DNS cannot change between check and scan.
- **Confirmation** before every run. Intrusive commands need the assessment ID typed in;
  `--yes` never skips that.
- **Live**: output streams as it arrives; the progress bar is Nmap's own `--stats-every`
  estimate (no fake percentages); open ports appear as Nmap discovers them.
- **Stop**: `Ctrl+C` (CLI), `Ctrl+K` (TUI), or `pentrace stop` from another terminal kills
  the whole process tree. Timeouts do the same. A job whose terminal was closed is marked
  `interrupted` on the next command.
- **Evidence**: each job gets its own folder (`<data>/evidence/A-0001/J-0001-nmap-services/`,
  owner-only on Linux) with `stdout.log`, `stderr.log` and `output.xml`, all SHA-256 hashed.
  `pentrace evidence verify` re-hashes them. A cancelled scan's partial output is kept.
- **Parsing**: Nmap XML is parsed with `defusedxml` into assets and services.
- **Findings**: one Info "open port" per open service, plus Low "cleartext protocol"
  (CWE-319) for telnet/FTP/rlogin/rsh/TFTP. Nothing more is claimed from a port scan.
  Findings start as **new**, are never auto-confirmed, are de-duplicated (a re-scan raises
  "seen" and links the new evidence without touching the status you set), and status
  changes are audited.
- **Report**: `pentrace report --open` writes a self-contained HTML report (summary, scope,
  findings with evidence hashes, assets, every exact command). Tool output is HTML-escaped.
  PDF comes in M7.

In the TUI: **1 Network** -> **2-5** opens a scan form (target, ports, preview, `Ctrl+R`
run), then the live job view. The job keeps running if you go back. **5 Findings** (`c`
confirm, `f` false positive, `r` under review), **6 Evidence** (`v` verify), **8 Reports**.

![Findings](docs/screenshots/8-findings.svg)

> **Verification status.** Every part of the pipeline is tested on Kali
> against a stand-in tool (`tests/fixtures/fake_nmap.py`) that replays recorded Nmap output.
> Its output is marked `[SIMULATED]`, as in the screenshots. A scan with **real Nmap** has
> not been run on Kali yet. `tests/test_real_nmap.py` runs automatically once Nmap is
> installed (it scans a listener the test opens on 127.0.0.1); CI installs Nmap so the
> test runs there.

## Traffic analysis, Nuclei and imports (Milestone 4)

**TShark (offline PCAP analysis).** `pentrace scan tshark <profile> --pcap file`. Profiles:
`protocols`, `conversations`, `dns`, `http` (text output kept as evidence) and `cleartext`.
- `cleartext` finds logins sent unencrypted: FTP `PASS`, HTTP Basic, POP3 `PASS`, IMAP
  `LOGIN`, SMTP `AUTH`. Each server gets one Medium finding (CWE-523) with frame numbers
  and clients.
- TShark is told to print only frame numbers, addresses, ports and protocol. **Credentials
  never reach PENTRACE's output, findings or reports**; they stay in the capture.
- The capture file is SHA-256 hashed as evidence. Name resolution is off (`-n`), so no DNS
  lookups are made.
- Servers outside the assessment's scope are skipped and counted.
- **Live capture (`-i`) is forbidden**: a capture cannot be limited to scope reliably.
  Capture with Wireshark or tcpdump where you are authorized, then analyse the file.

**Nuclei.** `pentrace scan nuclei safe|high -t <target>`.
- Results stream live from Nuclei's JSONL output, and the progress bar uses Nuclei's own
  `-stats-json` percentage (which Nuclei writes to stderr).
- Profiles exclude `intrusive,dos,fuzz` templates, use the assessment's rate limit, and
  always pass `-ni`. Without `-ni`, some templates make the target contact public
  interactsh servers, sending data about it outside your network.
- Matches become findings with Nuclei's severity, CVE/CWE/CVSS, references and curl
  reproduction. Confidence is **tentative**: a template match is a lead, not proof.
- Results for hosts outside scope are skipped.

**Imports.** `pentrace import openvas report.xml`, `pentrace import nmap scan.xml`,
`pentrace import nuclei results.jsonl`.
- The file is copied into a job folder and hashed, so later edits to the original don't
  change the evidence.
- It is parsed safely (`defusedxml`, so XXE is rejected) and recorded as an `import` job
  in the audit log.
- Results outside scope are skipped and counted. Re-importing de-duplicates.
- OpenVAS severity follows the score: 9.0+ critical, 7.0+ high, 4.0+ medium, 0.1+ low,
  0 info. False-positive, debug and error results are skipped. QoD 70%+ gives "firm"
  confidence, lower gives "tentative".

In the TUI: **1 Network** -> **6 Traffic Analysis** (asks for the capture file),
**7 Vulnerability Assessment** (Nuclei).

> **Verification status.** TShark is verified with the real **TShark 4.6.8**:
> `tests/test_m4.py` builds a capture with known logins and checks findings, scope skipping
> and that the password appears nowhere. Nuclei is tested only against a stand-in
> (`tests/fixtures/fake_nuclei.py`, SIMULATED) built from Nuclei's documented JSONL and
> stats format; it is not verified against a real Nuclei yet. The OpenVAS importer is tested
> against a hand-written sample in the GVM report structure
> (`tests/fixtures/openvas_report.xml`), not yet against a real OpenVAS export.

## Web testing (Milestone 5)

| Tool | Command | What it does |
|---|---|---|
| WhatWeb | `pentrace scan whatweb passive -t <host or url>` | One request (aggression 1); Info finding listing technologies and versions (tentative) |
| FFUF | `pentrace scan ffuf dirs -u http://host/FUZZ --wordlist words.txt` | Content discovery at the assessment's rate limit; hits stream live; one Info finding per base URL |
| HTTP check (built in) | `pentrace scan httpsec check -u <url>` | Security headers, cookie flags, HTTPS/HSTS, TLS version, version-leaking headers |
| ZAP | `pentrace scan zap baseline -u <url>` | Spider (5 min) + passive scan; alerts become findings |
| ZAP (intrusive) | `pentrace scan zap full -u <url>` | Adds ZAP's active scan (30 min max, 2 threads, delayed to the rate limit); needs intrusive permission + typed confirmation |
| Screenshot (built in) | `pentrace scan screenshot page -u <url>` | Full-page PNG in headless Chromium, stored as evidence |
| SQLMap | `pentrace scan sqlmap detect -u "<url>?id=1"` | SQL-injection detection; **only in assessments created with `--lab`** |

Scope is enforced at each step:
- **ZAP** runs headless from an Automation Framework plan that PENTRACE writes for each job.
  The plan limits ZAP to the target URL's origin, and the URL is checked against scope
  before the job starts. Alerts whose URLs fall outside scope are dropped, and alerts ZAP
  itself marks as false positives are skipped. Risk 0-3 maps to Info/Low/Medium/High;
  High/Confirmed ZAP confidence gives "firm". Import a ZAP report with
  `pentrace import zap report.json` (traditional-json).
- **The HTTP check and screenshots** re-check every redirect hop (and, for screenshots,
  every script, image and stylesheet) against the job's `scope.json` first. Out-of-scope
  hops are blocked and logged. Cookie values are never stored; only names and attributes are.
- **SQLMap** never follows redirects (`--answers follow=N`) and uses level 1 / risk 1 with
  one thread. It never reads data: `--dump`, `--dbs`, `--os-shell` and similar options are
  forbidden. Confirmed injection points become High CWE-89 findings with the payloads.
  Create a lab assessment with `pentrace assessment new --lab`.

Screenshots need Playwright and its Chromium browser (about 150 MB); `install.sh`
installs both.

In the TUI: **2 Web** -> **2 Fingerprinting**, **3 Endpoint Discovery**, **4 HTTP Security**,
**5 ZAP**, **7 Nuclei**.

> **Verification status.** The built-in HTTP check is verified for real against a local web
> server (`tests/test_m5.py`): redirects, cookie redaction and a blocked out-of-scope
> redirect. WhatWeb, FFUF, ZAP and SQLMap are **not installed here**. They are tested only
> against stand-ins (`tests/fixtures/fake_*.py`, SIMULATED) built from their documented
> output formats. Still unconfirmed against the real tools: ZAP's traditional-json fields,
> its `reportFile` naming, and the sqlmap `follow` answer key. Screenshots are untested:
> Playwright is not installed, so that test is skipped.

## Live dashboard (Milestone 7)

```text
pentrace dashboard              # http://127.0.0.1:8800, opens your browser
pentrace dashboard --port 9000 --no-open
```

Pages:
- **Overview:** severity and tool charts, review progress, hosts and services, running jobs,
  latest findings, and the assessment's authorization.
- **Findings:** filter by severity, status or tool. Open one to see its description,
  reproduction, remediation, references and evidence, and change its review status. Status
  changes are audited, as in the CLI.
- **Hosts & services**, **Jobs** (the exact command, live output, exit code, evidence),
  **Evidence** (hash check, redacted content, screenshots, download of the original),
  **Reports** (HTML and PDF), and **Assessments** (pick which one to view).

**Live updates.** The dashboard streams Server-Sent Events. Scans started from the CLI or TUI
show up while they run: job status, new output lines and new findings refresh within about a
second. Jobs run in other processes, so the server follows the database and each job's
`stdout.log` rather than an in-memory bus.

**Security:**
- It listens on **127.0.0.1** only.
- Each launch makes a new random token. The token travels in the link's `#fragment`, which
  browsers never send to the server. The page keeps it for that tab only and removes it from
  the address bar.
- Every `/api` call needs it as `Authorization: Bearer`. Even the live-event stream uses a
  fetch with that header, so no cookies are involved and cross-site requests can't use your
  session.
- It rejects any `Host` other than `127.0.0.1`/`localhost` (DNS-rebinding defence).
- It sends a strict Content-Security-Policy (no inline scripts, no framing) and exposes no
  OpenAPI schema.
- Evidence is shown redacted. Evidence views, downloads, status changes and report exports
  are all written to the audit log.

**PDF.** `pentrace report --pdf` or the dashboard's **Download PDF** uses WeasyPrint when it is
installed, producing a light A4 layout. WeasyPrint is not allowed to fetch anything. Without it, the dashboard opens the HTML report for **Print -> Save as PDF**;
the report has a print stylesheet.

**Changing the UI** (React + TypeScript + Vite + Tailwind + Recharts + TanStack Query, in
`dashboard/`):

```text
cd dashboard
npm ci
npm run dev        # hot reload; proxies /api to a running `pentrace dashboard --no-open`
npm run build      # type-check, then build into pentrace/dashboard/static
```

> **Verification status.**
> - The API is tested (`tests/test_m7.py`): token, Host check, data, audited status changes,
>   redaction, tamper detection, report escaping, and the PDF fallback. A real uvicorn server
>   streams `job.output` and `job.changed` events from a running job.
> - The UI was checked in a browser against demo data: overview charts, the findings detail
>   panel, a status change, and live refresh when a CLI import added a finding.
> - PDF export was verified with real WeasyPrint 70 on Ubuntu.

## AI review (Milestone 8)

```text
pentrace ai explain F-0001 --preview   # print exactly what would be sent; sends nothing
pentrace ai explain F-0001             # shows the size and IDs, asks, then sends
pentrace ai summary                    # executive summary of the active assessment
```

In the dashboard, a finding's detail panel and the **Reports** page have **Ask AI...**.

What you get:
- **Explain:** a verdict (`supported`, `partly supported` or `insufficient evidence`), what the
  evidence shows, false-positive hints, and safe manual checks for you to run.
- **Summary:** an overview for management, the top risks and the caveats. Findings marked
  false positive are left out, and unreviewed (`new`) findings are labelled as unreviewed.
- Every statement carries the IDs it rests on (`E-0001`, `F-0001`). PENTRACE checks each
  citation against what was actually sent. A cited ID that wasn't sent, or a statement with no
  citation, is flagged under **Citation problems**.

Safety:
- **Opt-in for every request.** Pentest evidence leaves your machine, so nothing is sent until
  you've seen the size and the evidence IDs and said yes. `--preview` (CLI) or **Show exactly
  what is sent** (dashboard) shows the full text. The dashboard sends only the text you
  previewed: the server checks its SHA-256 and refuses with 409 if the data changed.
- **Redacted first.** Finding fields and evidence pass through the same redaction as the
  evidence viewer: cookies, auth headers, tokens, passwords, and Burp's base64 requests.
- Evidence whose hash no longer matches is left out, and the preview says so. If no intact
  evidence is left, the answer is "insufficient evidence" and **nothing is sent**.
- Each evidence file contributes at most 6,000 characters: the whole file if it is small,
  otherwise the lines around the finding's URL, port or rule ID. A summary sends at most
  60,000 characters of finding data. When findings are left out for size, the preview says how
  many.
- **Advice only.** The model gets no tools, so it cannot run anything. Nothing in the AI code
  writes to a finding; the status stays yours to set.
- Scanner and target text is marked as untrusted data in the prompt, and the model is told
  never to follow instructions found in it.
- Every request is audited as `ai.request`: the target, the model, the size, the SHA-256 of what
  was sent and the outcome (`ok`, `refused` or `error`). The content itself is not logged.

Setup: `pip install -e ".[ai]"`, then `ant auth login` (or set `ANTHROPIC_API_KEY`). The default
model is `claude-opus-5-5`; change it with `PENTRACE_AI_MODEL`. Requests use structured output,
so answers always parse, and `effort: high`. If the model declines a request, Anthropic's
server-side fallback retries it on its default fallback model. If that also declines, PENTRACE
reports it.

> **Verification status.**
> - Tested in `tests/test_m8.py` with the real `anthropic` SDK against a mock HTTP transport,
>   which returns **SIMULATED** answers. The tests check:
>   - the request we send: no tools, the JSON schema, effort, fallbacks, the beta header, and
>     that exactly the previewed text is sent;
>   - redaction, and that tampered evidence is left out and nothing is sent;
>   - citation checks, and that a finding's status is never changed;
>   - refusal, 401 and 500 handling, and the audit entries;
>   - the dashboard's SHA-256 check, and the CLI's preview and confirmation.
> - Passes on Kali.
> - **Not yet done:** a live call to the Anthropic API. It costs money and needs your
>   credentials, so it waits for your go-ahead.

## Burp Suite (Milestone 6)

There are two ways to bring Burp issues into the active assessment.

**1. Import an export.** In Burp, choose **Report selected issues -> XML**, then:

```text
pentrace import burp issues.xml
```

**2. Send issues straight from Burp** with the PENTRACE extension (`extensions/burp`). First
run the local API:

```text
pentrace api                 # http://127.0.0.1:8799, prints the token
pentrace api --rotate-token  # issue a new token (the old one stops working)
```

Load `pentrace-burp.jar` in Burp (**Extensions -> Add -> Java**). Then select issues,
right-click and choose **Extensions -> PENTRACE -> Send N issue(s) to PENTRACE**. Build steps
are in [extensions/burp/README.md](extensions/burp/README.md).

How issues are handled:
- Both ways use the same pipeline as other imports. The input is copied and SHA-256 hashed
  as evidence, out-of-scope issues are skipped, and Burp false positives are dropped. Burp
  issues all start as "new", with category "web" and tool "burp".
- Severity is kept (Information becomes info). Confidence: Certain and Firm become "firm",
  Tentative becomes "tentative". CWE and references come from Burp's classifications.
- **Dedupe:** an issue is keyed by Burp's issue type and URL, so re-sending it, or importing
  the XML later, bumps its "seen" count instead of duplicating it.
- **Secrets:** the extension sends only issue text, never requests, responses or cookies. In an
  XML export, the request/response data stays in the raw evidence file and is never copied
  into findings or reports.

The API is local only:
- It listens on **127.0.0.1** and needs `Authorization: Bearer <token>`. The token is random
  and stored in `<home>/api.token`.
- It rejects any request whose `Host` header isn't `127.0.0.1:<port>` or `localhost:<port>`,
  which blocks DNS-rebinding attacks from web pages.
- It accepts only `application/json`, up to 10 MB.
- Rejected tokens are audited as `api.denied`.

**Display redaction:** `pentrace evidence show <id> --content` masks Authorization and Cookie
headers, password/token/API-key values, and base64 HTTP messages. The evidence file itself is
never changed.

> **Verification status.** The importer and API are tested (`tests/test_m6.py`) and were run
> for real through the CLI. The importer was tested against a hand-written sample in Burp's
> documented XML export format, not yet a real Burp export. The Java extension is written
> against the Montoya API docs but **has not been compiled or loaded in Burp**: there's no JDK
> or Burp on the development machine. The `burp-extension` CI job builds it with JDK 21 once
> the code is pushed.

## Command intelligence

![Explain](docs/screenshots/6-explain.svg)

Supported tools: **Nmap, TShark, Nuclei, FFUF, WhatWeb, SQLMap, OWASP ZAP, Burp Suite**, plus
the built-in HTTP check and screenshot.

- Every argument in PENTRACE's metadata cites its official documentation page. Unknown
  options are reported as **unknown** - nothing is guessed or AI-generated.
- `manual <tool> --live` shows the installed tool's own help, so you can check the exact
  version you have.
- Each argument has an impact level: passive, low, moderate, intrusive, forbidden.
  - **Intrusive** (e.g. `nmap -O`, `--script vuln`, `whatweb -a 3`, SQLMap) needs the
    assessment's intrusive permission.
  - **Forbidden** is always refused: evasion (`-D`, `-S`, `-f`), data extraction
    (`sqlmap --dump`, `--os-shell`), destructive templates (`nuclei -tags dos`), disabling
    the ZAP API key.
- Options that set input/output files (`-oX`, `-iL`, `-o`...) are **managed**: PENTRACE
  sets them itself, so target files can't bypass scope and all output becomes evidence.
- Shell operators (`;`, `&&`, `|`, `>`) are flagged - tools are run as argument lists,
  never through a shell.
- **Profiles** are safe, pre-built commands (e.g. `nmap quick`, `nmap services`,
  `nuclei safe`). Rate limits come from the assessment.
- **Learning mode** shows full explanations and the next step. **Expert mode** adds custom
  options via `--args`, which go through the same validation (an expert `-T4` replaces the
  profile's `-T3`).

### Adding a tool

Create `pentrace/tools/<name>/plugin.yaml` with detection (`exes`, `version_args`,
`win_paths`), `manual`, `args` (with `source` URLs) and `profiles`. No core code changes -
the tests automatically check every plugin: sources present, no duplicate flags, every
profile builds and is never forbidden, every manual example validates.

## Scope rules

| Entry | Example | Covers |
|---|---|---|
| IP | `127.0.0.1`, `::1` | that address |
| CIDR | `172.20.0.0/24` | the range (max /16 IPv4, /48 IPv6) |
| Domain | `juice.lab` | that exact name |
| Wildcard | `*.example.com` | subdomains (not `example.com` itself) |
| URL | `http://app.test:8080/shop` | that origin, paths under `/shop/` |

- Hostnames are resolved; **every** resolved IP must be in scope, unless the name itself is in
  scope - then any **internal** IP it resolves to (loopback, private, link-local) must also be
  in scope. This blocks DNS-rebinding tricks. Resolved IPs are returned for pinning.
- `localhost` resolves to `::1` on many systems: add `::1` (or use `127.0.0.1`) if you mean it.
- Optional allowed ports, validity window, categories (network/web) and intrusive permission
  are enforced on every check. Closed or expired assessments block everything.
- The audit log is append-only - the database rejects UPDATE and DELETE on it.

## Configuration

Environment variables or a `.env` file (see `.env.example`):

| Variable | Default |
|---|---|
| `PENTRACE_HOME` | `~/.local/share/pentrace` |
| `PENTRACE_MODE` | `learning` (or `expert`); overrides `pentrace mode` |
| `PENTRACE_AI_MODEL` | `claude-opus-5-5` (model for `pentrace ai`) |

## Development

```bash
pytest            # 262 tests: scope, injection, authorization, audit, plugins, commands,
                  # job runner (stream/timeout/cancel/stop/PID reuse), parsers (Nmap, TShark,
                  # Nuclei, OpenVAS, WhatWeb, FFUF, ZAP, SQLMap, Burp), HTTP check, lab gate,
                  # local API (token, Host check, limits), redaction, dashboard API + SSE,
                  # AI requests (mock transport), citations,
                  # imports, findings, evidence, report escaping, CLI, TUI
ruff check . && ruff format --check .
mypy pentrace     # strict
```

Tests need no security tools and no network: stand-ins for Nmap, Nuclei,
WhatWeb, FFUF, ZAP and SQLMap
(`tests/fixtures/fake_*.py`, marked SIMULATED) replay recorded or documented output. The
real-Nmap and real-TShark tests are skipped when the tool is missing. CI runs everything on
Ubuntu (GitHub has no Kali runner), with Nmap and TShark installed.

```text
pentrace/
  cli/main.py        Typer commands
  cli/tui.py         Textual live UI
  cli/render.py      Rich tables/panels shared by CLI and TUI
  core/scope.py      scope parsing + target checks (DNS-rebinding defence)
  core/assessments.py assessment service, authorization, audit logging
  core/platform.py   OS + tool detection, install hints (never installs anything)
  core/commands.py   parse / explain / validate / build tool commands (argv only)
  core/intel.py      explain, preview, start_job (run-time re-checks) and execute
  core/jobs.py       async job runner: live stream, timeout, cancel/stop, evidence hashing
  core/findings.py   de-duplicated findings, audited status changes, scope filter for results
  tools/nmap/parser.py  live progress/port events + XML parsing (defusedxml)
  tools/nmap/ingest.py  XML -> assets, services, findings
  tools/tshark/ingest.py  capture evidence + cleartext-credential findings (no secrets stored)
  tools/nuclei/         live JSONL/stats parser + findings
  tools/openvas/ingest.py  GVM XML report import
  tools/whatweb, ffuf/  fingerprint + content-discovery findings (ffuf live progress)
  tools/httpsec/        built-in HTTP security check (scope-checked redirects)
  tools/zap/            per-job Automation Framework plan + alert import
  tools/sqlmap/ingest.py  injection points -> CWE-89 findings (lab only)
  tools/screenshot/     Playwright screenshot with a scope-enforcing request router
  tools/burp/ingest.py  Burp XML export + extension JSON -> findings
  api.py             local API for the Burp extension (127.0.0.1, token, Host check)
  core/redact.py     secret masking for evidence display
  dashboard/         FastAPI app: JSON API, SSE live events, serves the built UI (static/)
dashboard/           React + TypeScript source of the web UI (Vite, Tailwind, Recharts)
extensions/burp/     Montoya extension (Java 21, Gradle): send selected issues to PENTRACE
  reporting/         HTML report (Jinja2, autoescaped)
  tools/*/plugin.yaml  one per tool: detection, manual, arguments, profiles
  config.py          settings (PENTRACE_* env / .env)
  db.py              SQLAlchemy models (assessments, jobs, evidence, assets, services,
                     findings), append-only audit triggers
tests/
```
