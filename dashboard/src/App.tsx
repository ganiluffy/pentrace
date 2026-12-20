import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { listen, withAssessment } from "./api";
import { ThemeSwitch } from "./ui";
import {
  AssessmentsPage,
  AssetsPage,
  EvidencePage,
  FindingsPage,
  JobsPage,
  OverviewPage,
  ReportsPage,
} from "./pages";

const NAV = [
  ["overview", "Overview"],
  ["findings", "Findings"],
  ["assets", "Hosts & services"],
  ["jobs", "Jobs"],
  ["evidence", "Evidence"],
  ["reports", "Reports"],
  ["assessments", "Assessments"],
] as const;

function useRoute(): [string, string | undefined, (r: string) => void] {
  const read = () => location.hash.replace(/^#\/?/, "").split("/");
  const [parts, setParts] = useState(read);
  useEffect(() => {
    const on = () => setParts(read());
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, []);
  return [parts[0] || "overview", parts[1], (r) => (location.hash = r)];
}

type LiveState = "connecting" | "live" | "offline";
type Trace = { n: number; at: string; kind: string; text: string };

// One line per server event, as it would read in a terminal.
function describe(kind: string, d: any): string {
  if (kind === "hello") return `stream open · ${d.jobs} job(s) on record`;
  if (kind === "job.output") return `${d.job} │ ${String(d.lines.at(-1) ?? "").slice(0, 140)}`;
  if (kind.startsWith("job.")) return `${d.code} ${d.tool} ${d.profile} → ${d.status}`;
  if (kind === "findings.changed") return `${d.count} finding(s) on record`;
  return kind;
}

let traceN = 0;

function Boot({ done }: { done: () => void }) {
  useEffect(() => {
    const t = setTimeout(done, 1950);
    return () => clearTimeout(t);
  }, [done]);
  return (
    <div
      onClick={done}
      className="boot fixed inset-0 z-50 flex flex-col justify-center gap-1 bg-ink px-8 text-sm text-accent sm:px-24"
    >
      <p className="glow text-lg font-bold tracking-[0.3em]">PENTRACE</p>
      <p className="text-dim">link token accepted · this machine only (127.0.0.1)</p>
      <p>[ ok ] scope engine: every target checked before it runs</p>
      <p>[ ok ] evidence: raw output kept, SHA-256 hashed</p>
      <p className="cursor">opening live trace</p>
    </div>
  );
}

function TraceStrip({ trace, live }: { trace: Trace[]; live: LiveState }) {
  const [last, ...older] = trace;
  return (
    <div
      aria-live="polite"
      className="sticky top-0 z-30 -mx-4 mb-4 flex items-center gap-3 overflow-hidden border-b border-line bg-ink/90 px-4 py-2 text-xs backdrop-blur sm:-mx-6 sm:px-6"
    >
      <span className="glow shrink-0 font-bold tracking-widest text-accent">TRACE</span>
      {last ? (
        <>
          <span className="shrink-0 text-dim tabular-nums">{last.at}</span>
          <span key={last.n} className="typed truncate">
            <span className="text-amber">{last.kind}</span> {last.text}
          </span>
          <span className="ml-auto hidden shrink-0 gap-4 text-dim/60 xl:flex">
            {older.slice(0, 2).map((t) => (
              <span key={t.n} className="max-w-56 truncate">
                {t.kind} {t.text}
              </span>
            ))}
          </span>
        </>
      ) : (
        <span className="cursor text-dim">
          {live === "offline" ? "stream lost - reconnecting" : "waiting for events - start a scan with pentrace scan"}
        </span>
      )}
    </div>
  );
}

export default function App() {
  const [page, id, go] = useRoute();
  const [assessment, setAssessment] = useState<string | null>(null);
  const [live, setLive] = useState<LiveState>("connecting");
  const [output, setOutput] = useState<Record<string, string[]>>({});
  const [trace, setTrace] = useState<Trace[]>([]);
  const [booting, setBooting] = useState(() => !sessionStorage.getItem("pentrace-booted"));
  const endBoot = useCallback(() => {
    sessionStorage.setItem("pentrace-booted", "1");
    setBooting(false);
  }, []);
  const qc = useQueryClient();

  // One live connection: server events refresh exactly the data they affect.
  useEffect(() => {
    const ctrl = new AbortController();
    let retry: ReturnType<typeof setTimeout>;
    const connect = () => {
      setLive("connecting");
      listen(
        withAssessment("/events", assessment),
        ({ kind, data }) => {
          setLive("live");
          const at = new Date().toLocaleTimeString([], { hour12: false });
          setTrace((t) => [{ n: ++traceN, at, kind, text: describe(kind, data) }, ...t].slice(0, 20));
          if (kind === "job.output") {
            setOutput((o) => ({ ...o, [data.job]: [...(o[data.job] ?? []), ...data.lines].slice(-500) }));
          } else if (kind.startsWith("job.")) {
            for (const k of ["jobs", "overview", "job", "evidence"]) qc.invalidateQueries({ queryKey: [k] });
          } else if (kind === "findings.changed") {
            for (const k of ["findings", "overview", "assets", "finding"]) qc.invalidateQueries({ queryKey: [k] });
          }
        },
        ctrl.signal,
      )
        .catch(() => undefined)
        .finally(() => {
          if (!ctrl.signal.aborted) {
            setLive("offline");
            retry = setTimeout(connect, 3000);
          }
        });
    };
    connect();
    return () => {
      ctrl.abort();
      clearTimeout(retry);
    };
  }, [assessment, qc]);

  const props = { assessment, go };
  const body = {
    overview: <OverviewPage {...props} />,
    findings: <FindingsPage {...props} id={id} />,
    assets: <AssetsPage {...props} />,
    jobs: <JobsPage {...props} id={id} live={output} />,
    evidence: <EvidencePage {...props} id={id} />,
    reports: <ReportsPage {...props} />,
    assessments: (
      <AssessmentsPage
        {...props}
        pick={(code) => {
          setAssessment(code);
          qc.invalidateQueries();
          go("/overview");
        }}
      />
    ),
  }[page] ?? <OverviewPage {...props} />;

  const dot = { connecting: "text-amber", live: "text-accent", offline: "text-sev-critical" }[live];
  return (
    <div className="console flex h-full flex-col md:flex-row">
      {booting && <Boot done={endBoot} />}
      <nav
        aria-label="Sections"
        className="flex shrink-0 flex-col border-b border-line bg-panel md:w-60 md:border-r md:border-b-0"
      >
        <div className="flex items-center justify-between px-5 pt-5 pb-4 md:block md:pb-6">
          <div>
            <div className="glow flicker cursor text-xl font-bold tracking-[0.25em] text-accent">PENTRACE</div>
            <div className="mt-0.5 text-[11px] tracking-wider text-dim">pentest + trace</div>
          </div>
          <div className="w-32 md:mt-4 md:w-full">
            <ThemeSwitch />
          </div>
        </div>
        <div className="flex overflow-x-auto md:flex-col">
          {NAV.map(([key, label]) => {
            const on = page === key;
            return (
              <button
                key={key}
                onClick={() => go(`/${key}`)}
                aria-current={on ? "page" : undefined}
                className={`group shrink-0 px-5 py-2 text-left text-sm whitespace-nowrap transition-colors ${
                  on ? "bg-accent/10 text-fg" : "text-dim hover:bg-accent/5 hover:text-fg"
                }`}
              >
                <span className={`mr-2 inline-block w-3 ${on ? "glow text-accent" : "text-transparent group-hover:text-dim"}`}>
                  &gt;
                </span>
                {label}
              </button>
            );
          })}
        </div>
        <div className="mt-auto hidden space-y-1.5 px-5 py-4 text-[11px] text-dim md:block">
          <div className="flex items-center gap-2">
            <span className={`pulse inline-block h-2 w-2 rounded-full bg-current ${dot}`} />
            <span className={dot}>
              {live === "live" ? "live" : live === "connecting" ? "connecting" : "offline - retrying"}
            </span>
          </div>
          <div>{assessment ? `viewing ${assessment}` : "active assessment"}</div>
          <div>127.0.0.1 only</div>
          <div className="text-amber">authorized testing only</div>
        </div>
      </nav>
      <main className="paper min-w-0 flex-1 overflow-auto px-4 pb-6 sm:px-6">
        <TraceStrip trace={trace} live={live} />
        <div key={page + (id ?? "")}>{body}</div>
      </main>
    </div>
  );
}
