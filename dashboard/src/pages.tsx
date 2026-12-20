import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import {
  ApiError,
  blob,
  get,
  post,
  SEVERITIES,
  STATUSES,
  withAssessment,
  type Assessment,
  type AssetRow,
  type EvidenceItem,
  type EvidenceView,
  type Finding,
  type FindingDetail,
  type Job,
  type JobDetail,
  type Overview,
} from "./api";
import {
  bytes,
  Button,
  Card,
  Empty,
  JobStatus,
  Loading,
  Sev,
  SEV_COLOR,
  Stat,
  Table,
  when,
  where,
} from "./ui";
import { AiPanel } from "./ai";

type Nav = (route: string) => void;
type PageProps = { assessment: string | null; go: Nav };

const tooltipStyle = {
  contentStyle: {
    background: "var(--color-panel)",
    border: "1px solid var(--color-line)",
    color: "var(--color-fg)",
    fontSize: 12,
    fontFamily: "var(--font-mono)",
  },
  labelStyle: { color: "var(--color-fg)" },
  cursor: { fill: "var(--color-accent)", fillOpacity: 0.08 },
};

// --- Overview ---------------------------------------------------------------------------------

export function OverviewPage({ assessment, go }: PageProps) {
  const q = useQuery({
    queryKey: ["overview", assessment],
    queryFn: () => get<Overview>(withAssessment("/overview", assessment)),
  });
  if (!q.data) return <Loading error={q.error} />;
  const o = q.data;
  if (!o.assessment)
    return (
      <Card title="No active assessment">
        <p className="text-sm">
          Create one with <code className="text-accent">pentrace assessment new</code> or select
          one with <code className="text-accent">pentrace assessment use A-0001</code>.
        </p>
      </Card>
    );
  const a = o.assessment;
  const total = SEVERITIES.reduce((n, s) => n + o.severity[s], 0);
  const sevData = SEVERITIES.map((s) => ({ name: s, value: o.severity[s] }));
  const toolData = Object.entries(o.tools).map(([name, value]) => ({ name, value }));
  const running = o.jobs.running ?? 0;
  return (
    <div className="space-y-4">
      <div className="stagger grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Stat label="Findings" value={total} />
        <Stat label="Critical + High" value={o.severity.critical + o.severity.high} color={SEV_COLOR.high} />
        <Stat label="Awaiting review" value={o.status.new ?? 0} color="var(--color-amber)" />
        <Stat label="Confirmed" value={o.status.confirmed ?? 0} color="var(--color-accent)" />
        <Stat label="Hosts / services" value={`${o.assets} / ${o.services}`} />
        <Stat label="Jobs running" value={running} color={running ? SEV_COLOR.info : undefined} />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Findings by severity" className="lg:col-span-2">
          <div className="h-56">
            <ResponsiveContainer>
              <BarChart data={sevData} margin={{ left: -20 }}>
                <XAxis dataKey="name" stroke="var(--color-dim)" fontSize={12} tickLine={false} />
                <YAxis allowDecimals={false} stroke="var(--color-dim)" fontSize={12} tickLine={false} />
                <Tooltip {...tooltipStyle} />
                <Bar dataKey="value" name="findings" radius={[2, 2, 0, 0]} animationDuration={700}>
                  {sevData.map((d) => (
                    <Cell key={d.name} fill={SEV_COLOR[d.name as keyof typeof SEV_COLOR]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
        <Card title="Findings by tool">
          {toolData.length ? (
            <div className="h-56">
              <ResponsiveContainer>
                <BarChart data={toolData} layout="vertical" margin={{ left: 10 }}>
                  <XAxis type="number" allowDecimals={false} stroke="var(--color-dim)" fontSize={12} />
                  <YAxis type="category" dataKey="name" stroke="var(--color-dim)" fontSize={12} width={70} />
                  <Tooltip {...tooltipStyle} />
                  <Bar dataKey="value" name="findings" fill="var(--color-accent)" radius={[0, 2, 2, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <Empty>No findings yet.</Empty>
          )}
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Latest findings" className="lg:col-span-2">
          <FindingRows rows={o.recent_findings} go={go} />
        </Card>
        <Card title="Authorization">
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
            <dt className="text-dim">Assessment</dt>
            <dd>
              {a.code} · {a.name}
            </dd>
            <dt className="text-dim">Organization</dt>
            <dd>{a.organization}</dd>
            <dt className="text-dim">Authorized by</dt>
            <dd>{a.authorized_by}</dd>
            <dt className="text-dim">Valid until</dt>
            <dd>{when(a.valid_until)}</dd>
            <dt className="text-dim">Scope</dt>
            <dd className="font-mono text-xs break-all">{a.targets.join(", ")}</dd>
            <dt className="text-dim">Intrusive</dt>
            <dd className={a.intrusive_allowed ? "text-sev-high" : "text-accent"}>
              {a.intrusive_allowed ? "allowed" : "no (passive only)"}
            </dd>
            <dt className="text-dim">Isolated lab</dt>
            <dd>{a.is_lab ? "yes" : "no"}</dd>
          </dl>
        </Card>
      </div>

      <Card title="Recent jobs" right={<Link onClick={() => go("/jobs")}>all jobs →</Link>}>
        <JobRows rows={o.recent_jobs} go={go} />
      </Card>
    </div>
  );
}

function Link({ onClick, children }: { onClick: () => void; children: React.ReactNode }) {
  return (
    <button onClick={onClick} className="text-xs text-accent hover:underline">
      {children}
    </button>
  );
}

function FindingRows({ rows, go, selected }: { rows: Finding[]; go: Nav; selected?: string }) {
  if (!rows.length) return <Empty>No findings.</Empty>;
  return (
    <Table head={["ID", "Severity", "Title", "Where", "Tool", "Status", "Seen"]}>
      {rows.map((f) => (
        <tr
          key={f.code}
          onClick={() => go(`/findings/${f.code}`)}
          className={`cursor-pointer hover:bg-accent/[0.06] ${selected === f.code ? "bg-accent/10" : ""}`}
        >
          <td className="font-mono text-xs whitespace-nowrap text-dim">{f.code}</td>
          <td>
            <Sev level={f.severity} />
          </td>
          <td>{f.title}</td>
          <td className="max-w-64 truncate font-mono text-xs" title={where(f)}>
            {where(f)}
          </td>
          <td className="text-dim">{f.tool}</td>
          <td className={f.status === "new" ? "text-amber" : ""}>{f.status}</td>
          <td className="tabular-nums text-dim">{f.seen_count}</td>
        </tr>
      ))}
    </Table>
  );
}

function JobRows({ rows, go }: { rows: Job[]; go: Nav }) {
  if (!rows.length) return <Empty>No jobs yet. Start one with pentrace scan or the TUI.</Empty>;
  return (
    <Table head={["Job", "Tool", "Profile", "Status", "Impact", "Started", "Exit"]}>
      {rows.map((j) => (
        <tr key={j.code} onClick={() => go(`/jobs/${j.code}`)} className="cursor-pointer hover:bg-accent/[0.06]">
          <td className="font-mono text-xs whitespace-nowrap text-dim">{j.code}</td>
          <td>{j.tool}</td>
          <td>{j.profile}</td>
          <td>
            <JobStatus status={j.status} />
          </td>
          <td className={j.impact === "intrusive" ? "text-sev-high" : "text-dim"}>{j.impact}</td>
          <td className="text-xs text-dim">{when(j.started_at ?? j.created_at)}</td>
          <td className="tabular-nums text-dim">{j.exit_code ?? "—"}</td>
        </tr>
      ))}
    </Table>
  );
}

// --- Findings ---------------------------------------------------------------------------------

export function FindingsPage({ assessment, go, id }: PageProps & { id?: string }) {
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [tool, setTool] = useState("");
  const params = new URLSearchParams();
  if (severity) params.set("severity", severity);
  if (status) params.set("status", status);
  if (tool) params.set("tool", tool);
  const path = withAssessment(`/findings?${params}`, assessment);
  const q = useQuery({ queryKey: ["findings", path], queryFn: () => get<Finding[]>(path) });
  const all = useQuery({
    queryKey: ["findings", withAssessment("/findings", assessment)],
    queryFn: () => get<Finding[]>(withAssessment("/findings", assessment)),
  });
  const tools = [...new Set((all.data ?? []).map((f) => f.tool))].sort();
  const select = "rounded border border-line bg-ink px-2 py-1 text-sm";
  return (
    <div className={`grid gap-4 ${id ? "xl:grid-cols-[1fr_minmax(0,560px)]" : ""}`}>
      <Card
        title={`Findings${q.data ? ` (${q.data.length})` : ""}`}
        right={
          <div className="flex gap-2">
            <select className={select} value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">all severities</option>
              {SEVERITIES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            <select className={select} value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">all statuses</option>
              {STATUSES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            <select className={select} value={tool} onChange={(e) => setTool(e.target.value)}>
              <option value="">all tools</option>
              {tools.map((t) => (
                <option key={t}>{t}</option>
              ))}
            </select>
          </div>
        }
      >
        {q.data ? <FindingRows rows={q.data} go={go} selected={id} /> : <Loading error={q.error} />}
      </Card>
      {id && <FindingDetailCard id={id} go={go} />}
    </div>
  );
}

function FindingDetailCard({ id, go }: { id: string; go: Nav }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["finding", id], queryFn: () => get<FindingDetail>(`/findings/${id}`) });
  const [status, setStatus] = useState("");
  const [note, setNote] = useState("");
  useEffect(() => setStatus(q.data?.status ?? ""), [q.data?.status]);
  const save = useMutation({
    mutationFn: () => post<FindingDetail>(`/findings/${id}/status`, { status, note }),
    onSuccess: () => {
      setNote("");
      qc.invalidateQueries();
    },
  });
  if (!q.data) return <Loading error={q.error} />;
  const f = q.data;
  const block = (label: string, text: string) =>
    text && (
      <div>
        <h3 className="mb-1 text-[11px] tracking-widest text-dim uppercase">{label}</h3>
        <p className="prose-text text-sm leading-relaxed whitespace-pre-wrap break-words">{text}</p>
      </div>
    );
  return (
    <Card title={f.code} right={<Link onClick={() => go("/findings")}>close ✕</Link>}>
      <div className="space-y-4">
        <div>
          <div className="mb-2 flex items-center gap-2">
            <Sev level={f.severity} />
            <span className="text-xs text-dim">
              confidence {f.confidence} · {f.tool} · seen {f.seen_count}×
            </span>
          </div>
          <h2 className="text-lg font-semibold">{f.title}</h2>
          <p className="mt-1 font-mono text-xs break-all text-dim">{where(f)}</p>
          <p className="mt-1 text-xs text-dim">
            {[f.cve, f.cwe, f.cvss != null ? `CVSS ${f.cvss}` : ""].filter(Boolean).join(" · ")}
          </p>
        </div>
        {block("Description", f.description)}
        {block("Reproduction", f.reproduction)}
        {block("Remediation", f.remediation)}
        {f.references.length > 0 && (
          <div>
            <h3 className="mb-1 text-[11px] tracking-widest text-dim uppercase">References</h3>
            <ul className="space-y-0.5 text-sm">
              {f.references.map((r) => (
                <li key={r} className="break-all">
                  <a href={r} target="_blank" rel="noreferrer noopener" className="text-sev-info hover:underline">
                    {r}
                  </a>
                </li>
              ))}
            </ul>
          </div>
        )}
        <div>
          <h3 className="mb-1 text-[11px] tracking-widest text-dim uppercase">Evidence</h3>
          {f.evidence.map((e) => (
            <button
              key={e.code}
              onClick={() => go(`/evidence/${e.code}`)}
              className="mr-2 mb-1 rounded border border-line px-2 py-0.5 font-mono text-xs hover:bg-accent/10"
            >
              {e.code} {e.kind} {e.intact ? "✓" : <span className="text-sev-high">modified!</span>}
            </button>
          ))}
        </div>
        <div className="rounded border border-line p-3">
          <h3 className="mb-2 text-[11px] tracking-widest text-dim uppercase">Review (audited)</h3>
          <div className="flex flex-wrap gap-2">
            <select
              className="rounded border border-line bg-ink px-2 py-1 text-sm"
              value={status}
              onChange={(e) => setStatus(e.target.value)}
            >
              {STATUSES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            <input
              className="min-w-0 flex-1 rounded border border-line bg-ink px-2 py-1 text-sm"
              placeholder="Note (why)"
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
            <Button primary disabled={status === f.status || save.isPending} onClick={() => save.mutate()}>
              Save
            </Button>
          </div>
          {save.error && <p className="mt-2 text-sm text-sev-high">{String(save.error.message)}</p>}
        </div>
        <AiPanel key={f.code} path={`/ai/explain/${f.code}`} go={go} />
      </div>
    </Card>
  );
}

// --- Assets -----------------------------------------------------------------------------------

export function AssetsPage({ assessment }: PageProps) {
  const q = useQuery({
    queryKey: ["assets", assessment],
    queryFn: () => get<AssetRow[]>(withAssessment("/assets", assessment)),
  });
  if (!q.data) return <Loading error={q.error} />;
  return (
    <Card title={`Hosts (${q.data.length})`}>
      {!q.data.length ? (
        <Empty>No hosts discovered yet.</Empty>
      ) : (
        <Table head={["Address", "Hostname", "OS guess", "Open services", "Findings", "Last seen"]}>
          {q.data.map((a) => (
            <tr key={a.address} className="align-top">
              <td className="font-mono">{a.address}</td>
              <td>{a.hostname || "—"}</td>
              <td className="text-dim">{a.os_guess || "—"}</td>
              <td>
                {a.services.length ? (
                  <ul className="space-y-0.5 font-mono text-xs">
                    {a.services.map((s) => (
                      <li key={`${s.protocol}${s.port}`}>
                        <span className="text-accent">
                          {s.port}/{s.protocol}
                        </span>{" "}
                        {s.name} <span className="text-dim">{s.software}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <span className="text-dim">—</span>
                )}
              </td>
              <td className="tabular-nums">{a.findings}</td>
              <td className="text-xs text-dim">{when(a.last_seen)}</td>
            </tr>
          ))}
        </Table>
      )}
    </Card>
  );
}

// --- Jobs -------------------------------------------------------------------------------------

export function JobsPage({ assessment, go, id, live }: PageProps & { id?: string; live: Record<string, string[]> }) {
  const q = useQuery({
    queryKey: ["jobs", assessment],
    queryFn: () => get<Job[]>(withAssessment("/jobs", assessment)),
  });
  return (
    <div className="space-y-4">
      {id && <JobDetailCard id={id} go={go} live={live[id] ?? []} />}
      <Card title="Jobs">{q.data ? <JobRows rows={q.data} go={go} /> : <Loading error={q.error} />}</Card>
    </div>
  );
}

function JobDetailCard({ id, go, live }: { id: string; go: Nav; live: string[] }) {
  const q = useQuery({ queryKey: ["job", id], queryFn: () => get<JobDetail>(`/jobs/${id}`) });
  if (!q.data) return <Loading error={q.error} />;
  const j = q.data;
  const lines = [...j.stdout, ...live].slice(-500);
  return (
    <Card title={`${j.code} · ${j.tool} ${j.profile}`} right={<Link onClick={() => go("/jobs")}>close ✕</Link>}>
      <div className="space-y-3">
        <div className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
          <span>
            Status <JobStatus status={j.status} />
          </span>
          <span className="text-dim">Impact {j.impact}</span>
          <span className="text-dim">Version {j.tool_version || "?"}</span>
          <span className="text-dim">Exit {j.exit_code ?? "—"}</span>
          <span className="text-dim">Targets {j.targets.join(", ") || "—"}</span>
        </div>
        {j.error && <p className="text-sm text-sev-high">{j.error}</p>}
        <pre className="overflow-x-auto rounded bg-ink p-3 text-xs text-dim">{j.argv.join(" ")}</pre>
        <pre className="h-80 overflow-auto rounded border border-line bg-ink p-3 text-xs leading-relaxed">
          {lines.length ? lines.join("\n") : "(no output yet)"}
        </pre>
        {j.stderr.length > 0 && (
          <pre className="max-h-32 overflow-auto rounded bg-ink p-3 text-xs text-amber">{j.stderr.join("\n")}</pre>
        )}
        <div className="flex flex-wrap gap-2">
          {j.evidence.map((e) => (
            <button
              key={e.code}
              onClick={() => go(`/evidence/${e.code}`)}
              className="rounded border border-line px-2 py-0.5 font-mono text-xs hover:bg-accent/10"
            >
              {e.code} {e.kind} · {bytes(e.size)}
            </button>
          ))}
        </div>
      </div>
    </Card>
  );
}

// --- Evidence ---------------------------------------------------------------------------------

export function EvidencePage({ assessment, go, id }: PageProps & { id?: string }) {
  const q = useQuery({
    queryKey: ["evidence", assessment],
    queryFn: () => get<EvidenceItem[]>(withAssessment("/evidence", assessment)),
  });
  return (
    <div className="space-y-4">
      {id && <EvidenceViewer id={id} go={go} />}
      <Card title="Evidence (SHA-256 hashed raw output)">
        {!q.data ? (
          <Loading error={q.error} />
        ) : !q.data.length ? (
          <Empty>No evidence yet.</Empty>
        ) : (
          <Table head={["ID", "Kind", "Tool", "Job", "Size", "SHA-256", "Created"]}>
            {q.data.map((e) => (
              <tr key={e.code} onClick={() => go(`/evidence/${e.code}`)} className="cursor-pointer hover:bg-accent/[0.06]">
                <td className="font-mono text-xs whitespace-nowrap text-dim">{e.code}</td>
                <td>{e.kind}</td>
                <td>{e.tool}</td>
                <td className="font-mono text-xs">{e.job ?? "—"}</td>
                <td className="tabular-nums text-dim">{bytes(e.size)}</td>
                <td className="font-mono text-xs text-dim">{e.sha256.slice(0, 16)}…</td>
                <td className="text-xs text-dim">{when(e.created_at)}</td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
    </div>
  );
}

function EvidenceViewer({ id, go }: { id: string; go: Nav }) {
  const q = useQuery({ queryKey: ["evidence-view", id], queryFn: () => get<EvidenceView>(`/evidence/${id}`) });
  const [img, setImg] = useState<string | null>(null);
  const isPng = q.data?.kind === "png" && q.data.intact;
  useEffect(() => {
    if (!isPng) return;
    let url = "";
    blob(`/evidence/${id}/raw`).then((b) => setImg((url = URL.createObjectURL(b))));
    return () => URL.revokeObjectURL(url);
  }, [id, isPng]);
  const download = async () => {
    const url = URL.createObjectURL(await blob(`/evidence/${id}/raw`));
    const a = Object.assign(document.createElement("a"), { href: url, download: q.data?.name ?? id });
    a.click();
    URL.revokeObjectURL(url);
  };
  if (!q.data) return <Loading error={q.error} />;
  const e = q.data;
  return (
    <Card title={`${e.code} · ${e.kind} · ${e.tool}`} right={<Link onClick={() => go("/evidence")}>close ✕</Link>}>
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-1 text-sm">
          {e.intact ? (
            <span className="text-accent">✓ SHA-256 verified</span>
          ) : (
            <span className="font-semibold text-sev-high">✗ Modified or missing - not shown</span>
          )}
          <span className="font-mono text-xs break-all text-dim">{e.sha256}</span>
          <span className="text-dim">{bytes(e.size)}</span>
          {e.job && <Link onClick={() => go(`/jobs/${e.job}`)}>{e.job}</Link>}
          {e.intact && (
            <Button onClick={download}>Download original</Button>
          )}
        </div>
        {img && <img src={img} alt={`Screenshot ${e.code}`} className="max-w-full rounded border border-line" />}
        {e.content != null && (
          <>
            <p className="text-xs text-dim">
              Secrets (Authorization, cookies, tokens, passwords, base64 HTTP messages) are masked in this view. The file
              itself is unchanged.{e.truncated && " Showing the first 1 MB."}
            </p>
            <pre className="max-h-[32rem] overflow-auto rounded border border-line bg-ink p-3 text-xs leading-relaxed">
              {e.content}
            </pre>
          </>
        )}
        {e.intact && e.content == null && !isPng && <Empty>Binary file - use Download original.</Empty>}
      </div>
    </Card>
  );
}

// --- Assessments ------------------------------------------------------------------------------

export function AssessmentsPage({ assessment, pick }: PageProps & { pick: (code: string) => void }) {
  const q = useQuery({ queryKey: ["assessments"], queryFn: () => get<Assessment[]>("/assessments") });
  if (!q.data) return <Loading error={q.error} />;
  return (
    <Card title="Assessments">
      {!q.data.length ? (
        <Empty>No assessments. Create one with pentrace assessment new.</Empty>
      ) : (
        <Table head={["ID", "Name", "Organization", "Scope", "Valid until", "Status", "Findings", ""]}>
          {q.data.map((a) => (
            <tr key={a.code}>
              <td className="font-mono text-xs whitespace-nowrap text-dim">{a.code}</td>
              <td>
                {a.name} {a.active && <span className="ml-1 text-xs text-accent">(active)</span>}
                {a.is_lab && <span className="ml-1 text-xs text-amber">lab</span>}
              </td>
              <td>{a.organization}</td>
              <td className="max-w-72 truncate font-mono text-xs" title={a.targets.join(", ")}>
                {a.targets.join(", ")}
              </td>
              <td className="text-xs text-dim">{when(a.valid_until)}</td>
              <td>{a.status}</td>
              <td className="tabular-nums">{a.findings}</td>
              <td>
                <Button primary={assessment === a.code} onClick={() => pick(a.code)}>
                  {assessment === a.code || (!assessment && a.active) ? "Viewing" : "View"}
                </Button>
              </td>
            </tr>
          ))}
        </Table>
      )}
      <p className="mt-3 text-xs text-dim">
        Viewing changes only this dashboard. Scans run against the active assessment (pentrace assessment use).
      </p>
    </Card>
  );
}

// --- Reports ----------------------------------------------------------------------------------

export function ReportsPage({ assessment, go }: PageProps) {
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setMsg(null);
    try {
      await fn();
    } catch (e) {
      setMsg(String((e as Error).message));
    } finally {
      setBusy(false);
    }
  };
  const html = () => blob(withAssessment("/report.html", assessment));
  const save = (b: Blob, name: string) => {
    const url = URL.createObjectURL(b);
    Object.assign(document.createElement("a"), { href: url, download: name }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const open = () =>
    run(async () => {
      const url = URL.createObjectURL(await html());
      window.open(url, "_blank", "noopener");
    });
  const pdf = () =>
    run(async () => {
      try {
        save(await blob(withAssessment("/report.pdf", assessment)), "pentrace-report.pdf");
      } catch (e) {
        if (e instanceof ApiError && e.status === 501) {
          setMsg(e.message);
          const url = URL.createObjectURL(await html());
          window.open(url, "_blank", "noopener");
        } else throw e;
      }
    });
  return (
    <Card title="Reports">
      <p className="mb-4 max-w-2xl text-sm text-dim">
        The report contains the authorization, scope, every finding with its status, evidence hashes and the exact
        commands that were run. All tool output is escaped. Each export is recorded in the audit log.
      </p>
      <div className="flex flex-wrap gap-2">
        <Button primary disabled={busy} onClick={open}>
          Open HTML report
        </Button>
        <Button disabled={busy} onClick={() => run(async () => save(await html(), "pentrace-report.html"))}>
          Download HTML
        </Button>
        <Button disabled={busy} onClick={pdf}>
          Download PDF
        </Button>
      </div>
      {msg && <p className="mt-3 text-sm text-amber">{msg}</p>}
      <div className="mt-6 max-w-3xl">
        <p className="mb-2 text-sm text-dim">
          Executive summary: written by the AI from the findings (false positives excluded), citing finding and
          evidence IDs. Unreviewed findings are labelled as such.
        </p>
        <AiPanel key={assessment ?? ""} path={withAssessment("/ai/summary", assessment)} go={go} />
      </div>
    </Card>
  );
}
