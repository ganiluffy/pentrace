# PENTRACE — Master Build Prompt (v2)

> **PENTRACE** = *Pentest + Trace.* A terminal-first, live, authorized penetration-testing
> orchestration platform where every finding traces back to real tool output.
> CLI command: `pentrace` (alias: `ptx`).

---

## 0. Role and rules of engagement for the coding agent

Act as a senior Python engineer and penetration-testing tool developer.

- Build working software in small, tested increments. No fake menus, no placeholder
  integrations that look successful.
- Never claim something works until a test or a real run proves it.
- Simulated/fixture output must be labelled **SIMULATED**.
- Prefer the standard library and already-chosen dependencies. Add a dependency only when it
  saves real work, and say why.
- Stop at the end of each milestone, show the demo, run the tests, and wait for approval.

---

## 1. What we are building

PENTRACE lets an authorized tester:

1. Define an assessment with a signed-off **scope** (IPs, CIDRs, domains, URLs, ports, dates,
   intrusive yes/no).
2. **Learn** a tool before using it: built-in manuals and per-argument explanations sourced from
   official docs and the installed tool's own `--help` — never invented by an LLM.
3. **Preview → confirm → run** tools (Nmap, TShark, Nuclei, ZAP, FFUF, WhatWeb, SQLMap, Burp
   import) with every target checked against scope.
4. **Watch it live**: streaming output, progress, hosts/ports/findings appearing as they are
   discovered, with a one-key kill switch.
5. Keep **evidence** (raw output, hashes, timestamps, tool version) linked to every finding.
6. **Correlate** findings across tools on the same asset without inflating them into "confirmed".
7. Produce **reports** (HTML/PDF/JSON) and a **live local dashboard**.
8. Optionally ask an **AI** to explain findings — grounded only in stored evidence.

Platforms: Windows 10/11, Kali, Ubuntu, Debian. The app must start with zero security tools
installed and tell the user what is missing and how to install it.

---

## 2. The "live experience" (core design goal)

This is what separates PENTRACE from a menu that shells out to Nmap.

| Feature | Requirement |
|---|---|
| Live TUI | Full-screen terminal UI (Textual) with panels: scope, running jobs, live log, discovered assets, findings counter. Keyboard-driven, mouse optional. |
| Streaming output | Tool stdout/stderr streamed line-by-line into the UI *and* written to the evidence file as it arrives. |
| Real progress | Use real progress signals where the tool provides them (e.g. `nmap --stats-every`, Nuclei `-stats -sj`, ZAP scan % API). Otherwise show an indeterminate spinner + elapsed time — never a fake percentage. |
| Incremental results | Parse partial results where possible (Nuclei/FFUF JSONL line-by-line); hosts/findings appear in the UI the moment they are parsed. |
| Kill switch | `Ctrl+K` in the TUI or `pentrace stop` from another terminal cancels all running jobs (process-tree kill on Windows and Linux). Logged in the audit trail. |
| Event bus | Every job emits events (`job.started`, `job.output`, `asset.found`, `finding.new`, `job.finished`, `job.failed`). The TUI and the dashboard both subscribe — one source of truth. |
| Live dashboard | Dashboard receives the same events over Server-Sent Events, so charts and tables update while a scan runs. |
| Notifications | Desktop notification + terminal bell when a long job finishes or a High/Critical finding appears (optional, toggle in settings). |
| Resume | Jobs and their state are persisted; reopening the app shows what finished, failed, or was interrupted. |
| Learning vs Expert mode | Learning mode narrates each step ("Nmap found 3 open ports; next step is service detection because…"). Expert mode hides narration and allows custom (validated) arguments. Same safety controls in both. |

---

## 3. Tech stack (trimmed to what earns its place)

**Core (Phase 1):** Python 3.12, Typer (subcommands), Textual + Rich (live TUI), Pydantic
(settings/validation), SQLAlchemy 2 + SQLite (WAL mode), Alembic, PyYAML, stdlib `logging`,
`ipaddress`, `asyncio.subprocess`.

**Dashboard / API (later phase):** FastAPI + Uvicorn, SSE for live events, Jinja2 report
templates, WeasyPrint for PDF (Linux; on Windows fall back to HTML + browser "Print to PDF" if
WeasyPrint's GTK deps are missing). React + TypeScript + Vite + Tailwind + Recharts + TanStack
Query for the dashboard UI.

**Security tools (each optional, detected at runtime):** Nmap (+ Npcap on Windows), TShark,
Greenbone/OpenVAS (report import first, API later), Nuclei, OWASP ZAP (daemon + API key, bound to
127.0.0.1), FFUF, WhatWeb (Ruby — on Windows run via WSL or Docker), SQLMap (lab only),
Playwright, Burp Suite (extension + report import).

**Burp extension:** Java + Gradle + official PortSwigger Montoya API (use the Java version the
current Montoya API requires). Separate project under `integrations/burp_extension/`.

**AI (optional, last):** provider interface with OpenAI, NVIDIA NIM, Ollama, or any
OpenAI-compatible endpoint. RAG over local manuals only if plain keyword search proves
insufficient.

**Dev:** Git, Pytest, Ruff, MyPy, GitHub Actions (Windows + Ubuntu matrix), Docker Compose for the
lab.

**Deferred until needed:** PostgreSQL (keep SQLAlchemy portable), PyInstaller packaging,
ChromaDB/FAISS, multi-user auth.

---

## 4. Non-negotiable safety architecture

1. **Scope engine** — every target (IP, CIDR, hostname, URL, redirect hop, browser navigation)
   is validated against the active assessment before *any* packet is sent. Hostnames are
   resolved and every resolved IP must be in scope (DNS-rebinding protection: resolve once, pin,
   re-check on redirect).
2. **Authorization record** — assessment has: organization/lab, authorizer name, validity window,
   allowed categories, intrusive permission, rate/concurrency limits. Expired = nothing runs.
3. **Safe execution** — `subprocess` with argument arrays only, never `shell=True`. Arguments
   come from YAML templates + an allow-list per tool; user-supplied values are type-validated.
   No free-form shell.
4. **Default passive** — intrusive actions (active ZAP scan, intrusive Nuclei templates, SQLMap,
   OS detection, high rates) need the assessment's intrusive flag **and** a typed confirmation.
   Exploitation/credential attacks/destructive actions are out of scope for the app, except
   SQLMap against targets marked as an isolated lab.
5. **Audit log** — append-only table: who, what command (exact argv), target, scope decision,
   start/end, exit code, evidence hash.
6. **Local-only services** — API/dashboard/ZAP bind to 127.0.0.1 with a random token per launch.
7. **Secrets** — `.env` only, never committed; redacted in display copies of evidence.

---

## 5. Architecture

```
pentrace/
  cli/            Typer commands + Textual TUI (screens: home, network, web, manuals,
                  assessments, findings, evidence, burp, reports, settings)
  core/           scope.py, authorization.py, jobs.py (async runner, cancel, timeouts),
                  events.py (in-process pub/sub), commands/ (builder, validator, explainer,
                  metadata), registry.py (tool plugins)
  tools/          one package per tool: plugin.yaml (metadata, args, docs URLs, OS support,
                  install hints) + adapter.py (detect/version/build argv) + parser.py
  manuals/        YAML manuals with a `source:` field (official URL or `--help` of version X)
  db/             models.py, repo.py, migrations/
  evidence/       store.py (content-addressed by SHA-256), redact.py
  findings/       normalize.py, dedupe.py, correlate.py
  reporting/      api/ (FastAPI + SSE), templates/ (Jinja2), dashboard/ (React app)
  ai/             provider.py, explain.py (evidence-grounded, cites evidence IDs)
  integrations/   burp_extension/ (Java/Gradle), burp_import.py
lab/              docker-compose.yml (OWASP Juice Shop, WebGoat, a small SSH/HTTP target)
tests/            unit/, integration/, security/, fixtures/ (real recorded tool output)
docs/
```

A new tool = add one folder under `tools/` with `plugin.yaml`, `adapter.py`, `parser.py`. No core
changes.

**Data model:** Assessment, ScopeTarget, Asset, Service(port), ToolExecution (job), Evidence,
Finding, FindingEvidence (link), AuditLog, Report, Setting. Raw tool output stored as Evidence,
never overwritten; parsed data stored separately.

**Finding fields:** id, assessment, asset, title, category, severity (Critical/High/Medium/Low/
Info), confidence, CVE, CVSS, CWE, URL/IP/port, evidence links, source tool + version, detected
at, reproduction, remediation, references, status (New/Open/Under Review/Confirmed/False
Positive/Accepted Risk/Resolved). Scanner output starts as **New**, never auto-Confirmed.

**Correlation:** findings from different tools on the same asset + endpoint + CWE/CVE are grouped
as one finding with multiple evidence sources (shown as "seen by: Nmap, ZAP, Burp"), not counted
as separate vulnerabilities.

---

## 6. Command surface

```
pentrace                      # opens the live TUI
pentrace doctor               # OS, Python, tool detection, versions, missing deps + install hints
pentrace tools                # installed / missing tools table
pentrace manual [tool] [arg]  # e.g. pentrace manual nmap -sV
pentrace explain "<command>"  # explain any supported command arg-by-arg, flag unknown args
pentrace assessment new|list|show|use|close
pentrace scan <profile>       # e.g. pentrace scan nmap-quick --target 127.0.0.1
pentrace jobs                 # running/finished jobs; pentrace jobs tail <id> streams live
pentrace stop [job-id]        # kill one job or all
pentrace findings [filters]
pentrace evidence show|verify <id>   # verify re-hashes the file
pentrace report --format html|pdf|json
pentrace dashboard            # starts local API + opens browser
pentrace import burp|zap|openvas <file>
```

**Command preview (shown before every run):**

```
COMMAND PREVIEW                                    [Learning mode]
Tool       Nmap 7.95 (detected)
Command    nmap -sV -p 22,80,443 -oX <evidence>.xml --stats-every 5s 192.168.56.10
  -sV          Service/version detection (sends probes; moderate noise)
  -p 22,80,443 Scan only these TCP ports
  -oX …        Save XML for parsing (evidence)
  192.168.56.10  Target — IN SCOPE (assessment "Local Lab", rule 192.168.56.0/24)
Impact     Non-intrusive · ~3 ports × 1 host · est. < 30 s
Source     nmap.org/book/man-version-detection.html · nmap --help (7.95)
Run? [y/N]
```

---

## 7. Milestones (each ends with a live demo + green tests)

**M1 — Foundation + live shell**
Project skeleton, settings, SQLite, assessment + scope + authorization, audit log, Textual home
screen with the 10-item menu, `doctor`, `tools`. Demo: create "Local Security Lab" with target
`127.0.0.1`, show its ID and scope; try an out-of-scope target and see it rejected.

**M2 — Command intelligence**
Tool plugin system, detection + version, YAML manuals with sources, `manual`, `explain`, command
builder/validator, preview screen, Learning/Expert modes.

**M3 — First live scan (Nmap) end-to-end** ← the real MVP
Async job runner with streaming + cancel + timeout, event bus, Nmap adapter + XML parser,
assets/services stored, evidence saved and hashed, jobs history, findings view, HTML report.
Demo: scan the Docker lab live, watch ports appear, kill a scan mid-run, generate a report.

**M4 — Network depth:** TShark PCAP analysis, Nuclei (JSONL streaming), OpenVAS report import.

**M5 — Web testing:** WhatWeb, FFUF, ZAP (passive → spider → authorized active), Playwright
screenshots, SQLMap (lab-only gate).

**M6 — Burp:** report import first, then Montoya extension posting selected issues to the local
API with dedupe.

**M7 — Dashboard:** FastAPI + SSE + React dashboard (overview, assessments, assets, findings,
evidence viewer, jobs, reports), PDF export.

**M8 — AI:** evidence-grounded explanations, false-positive hints, executive summary. Must cite
evidence IDs and say "insufficient evidence" when true. Never changes status, never runs commands.

**M9 — Release:** CI matrix (Windows + Ubuntu), install docs, optional packaging.

---

## 8. Testing rules

- Fake executables (small Python scripts on PATH in tests) that replay recorded real output, so
  tests never need real tools or external targets.
- Must cover: scope (IP, CIDR, IPv6, hostname, DNS rebinding, redirects), argv injection attempts
  (`;`, `&&`, `$( )`, newlines, `--script` smuggling), timeouts, cancellation, parsers against
  fixtures, dedupe, evidence hashing, API token check, Windows path handling.
- Live integration tests against the Docker lab are opt-in (`pytest -m lab`).

---

## 9. Start now: Milestone 1 only

1. Inspect the environment (Python version, OS, which tools are present).
2. Create the skeleton and `pyproject.toml` with the `pentrace` entry point.
3. Implement settings, DB, models for Assessment/ScopeTarget/AuditLog, scope validation,
   authorization checks, audit logging.
4. Build the Textual home screen + assessment creation flow, plus `doctor` and `tools`.
5. Write tests; run Ruff, MyPy, Pytest; fix everything.
6. Show the demo and exact setup/run commands for Windows (PowerShell) and Linux.
7. Report what is done and what is pending. **Do not start M2 until approved.**
