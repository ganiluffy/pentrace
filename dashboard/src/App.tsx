import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { listen, withAssessment } from "./api";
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

export default function App() {
  const [page, id, go] = useRoute();
  const [assessment, setAssessment] = useState<string | null>(null);
  const [live, setLive] = useState<LiveState>("connecting");
  const [output, setOutput] = useState<Record<string, string[]>>({});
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

  const dot = { connecting: "bg-sev-low", live: "bg-accent", offline: "bg-sev-high" }[live];
  return (
    <div className="flex h-full">
      <nav className="flex w-56 shrink-0 flex-col border-r border-line bg-panel">
        <div className="px-5 pt-5 pb-6">
          <div className="font-mono text-lg font-bold tracking-[0.2em] text-accent">PENTRACE</div>
          <div className="text-[11px] text-dim">Pentest + Trace</div>
        </div>
        {NAV.map(([key, label]) => (
          <button
            key={key}
            onClick={() => go(`/${key}`)}
            className={`px-5 py-2 text-left text-sm ${
              page === key ? "border-l-2 border-accent bg-white/[0.05] text-fg" : "border-l-2 border-transparent text-dim hover:text-fg"
            }`}
          >
            {label}
          </button>
        ))}
        <div className="mt-auto space-y-1 px-5 py-4 text-[11px] text-dim">
          <div className="flex items-center gap-2">
            <span className={`inline-block h-2 w-2 rounded-full ${dot}`} />
            {live === "live" ? "Live" : live === "connecting" ? "Connecting…" : "Offline - retrying"}
          </div>
          <div>{assessment ? `Viewing ${assessment}` : "Active assessment"}</div>
          <div>127.0.0.1 only · authorized testing only</div>
        </div>
      </nav>
      <main className="min-w-0 flex-1 overflow-auto p-6">{body}</main>
    </div>
  );
}
