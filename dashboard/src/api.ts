// Talks to the PENTRACE dashboard API. The token arrives once in the URL fragment
// (#token=...), is kept in sessionStorage for this tab only, and removed from the address bar.

const KEY = "pentrace.token";

export function takeToken(): string | null {
  const m = location.hash.match(/token=([A-Za-z0-9_-]+)/);
  if (m) {
    sessionStorage.setItem(KEY, m[1]);
    history.replaceState(null, "", location.pathname + "#/overview");
  }
  return sessionStorage.getItem(KEY);
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

function headers(): HeadersInit {
  return { Authorization: `Bearer ${sessionStorage.getItem(KEY) ?? ""}` };
}

async function check(r: Response): Promise<Response> {
  if (!r.ok) {
    let msg = r.statusText;
    try {
      msg = (await r.json()).detail ?? msg;
    } catch {
      /* not JSON */
    }
    throw new ApiError(r.status, msg);
  }
  return r;
}

export function withAssessment(path: string, assessment: string | null): string {
  if (!assessment) return path;
  return path + (path.includes("?") ? "&" : "?") + "assessment=" + encodeURIComponent(assessment);
}

export async function get<T>(path: string): Promise<T> {
  return (await check(await fetch("/api" + path, { headers: headers() }))).json();
}

export async function post<T>(path: string, body: unknown): Promise<T> {
  const r = await fetch("/api" + path, {
    method: "POST",
    headers: { ...headers(), "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return (await check(r)).json();
}

export async function blob(path: string): Promise<Blob> {
  return (await check(await fetch("/api" + path, { headers: headers() }))).blob();
}

export type Event = { kind: string; data: any };

/** Server-Sent Events over fetch (EventSource cannot send the Authorization header). */
export async function listen(
  path: string,
  onEvent: (e: Event) => void,
  signal: AbortSignal,
): Promise<void> {
  const r = await check(await fetch("/api" + path, { headers: headers(), signal }));
  const reader = r.body!.pipeThrough(new TextDecoderStream()).getReader();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    buf += value;
    let cut: number;
    while ((cut = buf.indexOf("\n\n")) >= 0) {
      const block = buf.slice(0, cut);
      buf = buf.slice(cut + 2);
      let kind = "message";
      let data = "";
      for (const line of block.split("\n")) {
        if (line.startsWith("event: ")) kind = line.slice(7);
        else if (line.startsWith("data: ")) data += line.slice(6);
      }
      if (data) onEvent({ kind, data: JSON.parse(data) });
    }
  }
}

// --- API shapes -------------------------------------------------------------------------------

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const STATUSES = [
  "new",
  "open",
  "under_review",
  "confirmed",
  "false_positive",
  "accepted_risk",
  "resolved",
];

export type Assessment = {
  code: string;
  name: string;
  organization: string;
  authorized_by: string;
  status: string;
  valid_from: string;
  valid_until: string;
  targets: string[];
  allowed_ports: string;
  intrusive_allowed: boolean;
  is_lab: boolean;
  rate_limit: number;
  active: boolean;
  findings: number;
};

export type Job = {
  code: string;
  tool: string;
  tool_version: string;
  profile: string;
  status: string;
  impact: string;
  argv: string[];
  targets: string[];
  exit_code: number | null;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
};

export type EvidenceItem = {
  code: string;
  kind: string;
  tool: string;
  size: number;
  sha256: string;
  job: string | null;
  name: string;
  created_at: string;
  intact?: boolean;
};

export type Finding = {
  code: string;
  title: string;
  severity: Severity;
  confidence: string;
  status: string;
  tool: string;
  category: string;
  ip: string;
  port: number | null;
  protocol: string;
  url: string;
  cve: string;
  cwe: string;
  cvss: number | null;
  seen_count: number;
  detected_at: string;
  last_seen: string;
};

export type FindingDetail = Finding & {
  description: string;
  reproduction: string;
  remediation: string;
  references: string[];
  source_id: string;
  evidence: EvidenceItem[];
};

export type Overview = {
  assessment: Assessment | null;
  severity: Record<Severity, number>;
  status: Record<string, number>;
  tools: Record<string, number>;
  jobs: Record<string, number>;
  assets: number;
  services: number;
  recent_findings: Finding[];
  recent_jobs: Job[];
};

export type AssetRow = {
  address: string;
  hostname: string;
  status: string;
  os_guess: string;
  last_seen: string;
  findings: number;
  services: { port: number; protocol: string; state: string; name: string; software: string }[];
};

export type JobDetail = Job & { stdout: string[]; stderr: string[]; evidence: EvidenceItem[] };

export type EvidenceView = EvidenceItem & {
  intact: boolean;
  content: string | null;
  truncated: boolean;
};
