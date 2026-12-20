import type { ReactNode } from "react";
import type { Severity } from "./api";

export const SEV_COLOR: Record<Severity, string> = {
  critical: "var(--color-sev-critical)",
  high: "var(--color-sev-high)",
  medium: "var(--color-sev-medium)",
  low: "var(--color-sev-low)",
  info: "var(--color-sev-info)",
};

export function Sev({ level }: { level: Severity }) {
  const critical = level === "critical";
  return (
    <span
      className="inline-block min-w-16 rounded px-1.5 py-0.5 text-center text-[11px] font-bold tracking-wide"
      style={{
        color: critical ? "white" : SEV_COLOR[level],
        background: critical ? SEV_COLOR.critical : "transparent",
        border: `1px solid ${SEV_COLOR[level]}`,
      }}
    >
      {level.toUpperCase()}
    </span>
  );
}

const JOB_COLOR: Record<string, string> = {
  running: "text-sev-info",
  completed: "text-accent",
  failed: "text-sev-high",
  timeout: "text-sev-high",
  cancelled: "text-sev-low",
  interrupted: "text-sev-low",
  queued: "text-dim",
};

export function JobStatus({ status }: { status: string }) {
  return (
    <span className={`font-mono text-xs ${JOB_COLOR[status] ?? "text-dim"}`}>
      {status === "running" ? "● " : ""}
      {status}
    </span>
  );
}

export function Card({
  title,
  children,
  right,
  className = "",
}: {
  title?: string;
  children: ReactNode;
  right?: ReactNode;
  className?: string;
}) {
  return (
    <section className={`rounded-lg border border-line bg-panel ${className}`}>
      {title && (
        <header className="flex items-center justify-between border-b border-line px-4 py-2.5">
          <h2 className="text-xs font-semibold tracking-widest text-dim uppercase">{title}</h2>
          {right}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function Stat({ label, value, color }: { label: string; value: ReactNode; color?: string }) {
  return (
    <div className="rounded-lg border border-line bg-panel px-4 py-3">
      <div className="text-[11px] tracking-widest text-dim uppercase">{label}</div>
      <div className="mt-1 text-2xl font-semibold tabular-nums" style={{ color }}>
        {value}
      </div>
    </div>
  );
}

export function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-sm">
        <thead>
          <tr className="text-left text-[11px] tracking-widest text-dim uppercase">
            {head.map((h) => (
              <th key={h} className="border-b border-line px-3 py-2 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="[&>tr]:border-b [&>tr]:border-line/60 [&_td]:px-3 [&_td]:py-2">
          {children}
        </tbody>
      </table>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="py-6 text-center text-sm text-dim">{children}</p>;
}

export function Loading({ error }: { error?: unknown }) {
  if (error) return <p className="text-sev-high text-sm">{String((error as Error).message ?? error)}</p>;
  return <p className="text-sm text-dim">Loading…</p>;
}

export function Button({
  children,
  onClick,
  disabled,
  primary,
}: {
  children: ReactNode;
  onClick: () => void;
  disabled?: boolean;
  primary?: boolean;
}) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      className={`rounded border px-3 py-1.5 text-sm disabled:opacity-40 ${
        primary
          ? "border-accent bg-accent/15 text-accent hover:bg-accent/25"
          : "border-line text-fg hover:bg-white/5"
      }`}
    >
      {children}
    </button>
  );
}

export function when(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z").toLocaleString();
}

export function where(f: { ip: string; port: number | null; protocol: string; url: string }) {
  return f.url || (f.port ? `${f.ip}:${f.port}/${f.protocol}` : f.ip);
}

export function bytes(n: number): string {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}
