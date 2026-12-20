// Opt-in AI review. Two steps: fetch the exact redacted text that would be sent and show it,
// then send only that text (the server checks its SHA-256). AI output never changes a status.
import { useState } from "react";
import { get, post } from "./api";
import { Button } from "./ui";

type Preview = { prompt: string; chars: number; sha256: string; refs: string[]; notes: string[]; model: string };
type Claim = { text: string; refs: string[] };
type Answer = {
  result: {
    verdict: string;
    explanation?: Claim[];
    false_positive_hints?: Claim[];
    manual_checks?: string[];
    overview?: Claim[];
    top_risks?: Claim[];
    caveats?: string[];
  };
  problems: string[];
};

const H = ({ children }: { children: string }) => (
  <h3 className="mt-3 mb-1 text-[11px] tracking-widest text-dim uppercase">{children}</h3>
);

export function AiPanel({ path, go }: { path: string; go: (route: string) => void }) {
  const [preview, setPreview] = useState<Preview | null>(null);
  const [answer, setAnswer] = useState<Answer | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const ref = (r: string) => (
    <button
      key={r}
      onClick={() => go(r.startsWith("F-") ? `/findings/${r}` : `/evidence/${r}`)}
      className="ml-1 rounded border border-line px-1 font-mono text-[11px] text-dim hover:bg-accent/10"
    >
      {r}
    </button>
  );
  const claims = (title: string, items?: Claim[]) =>
    items?.length ? (
      <>
        <H>{title}</H>
        <ul className="space-y-1 text-sm">
          {items.map((c, i) => (
            <li key={i}>
              {c.text}
              {c.refs.map(ref)}
            </li>
          ))}
        </ul>
      </>
    ) : null;
  const lines = (title: string, items?: string[]) =>
    items?.length ? (
      <>
        <H>{title}</H>
        <ul className="list-disc space-y-1 pl-5 text-sm">
          {items.map((t, i) => (
            <li key={i}>{t}</li>
          ))}
        </ul>
      </>
    ) : null;

  return (
    <div className="rounded border border-line p-3">
      <h3 className="mb-2 text-[11px] tracking-widest text-dim uppercase">AI review (opt-in)</h3>
      {!preview && !answer && (
        <Button disabled={busy} onClick={() => run(async () => setPreview(await get<Preview>(path)))}>
          Ask AI…
        </Button>
      )}
      {preview && !answer && (
        <div className="space-y-2 text-sm">
          {preview.refs.length ? (
            <p>
              Sends <b>{preview.chars.toLocaleString()}</b> characters of redacted data ({preview.refs.join(", ")}) to
              Anthropic, model <span className="font-mono">{preview.model}</span>.
            </p>
          ) : (
            <p>No intact evidence to analyse: nothing will be sent, the answer is "insufficient evidence".</p>
          )}
          {preview.notes.map((n) => (
            <p key={n} className="text-sev-medium">
              {n}
            </p>
          ))}
          <details>
            <summary className="cursor-pointer text-dim">Show exactly what is sent</summary>
            <pre className="mt-2 max-h-80 overflow-auto rounded bg-ink p-2 font-mono text-xs whitespace-pre-wrap break-all">
              {preview.prompt}
            </pre>
          </details>
          <div className="flex gap-2">
            <Button
              primary
              disabled={busy}
              onClick={() => run(async () => setAnswer(await post<Answer>(path, { sha256: preview.sha256 })))}
            >
              {busy ? "Asking…" : "Send"}
            </Button>
            <Button disabled={busy} onClick={() => setPreview(null)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
      {answer && (
        <div>
          <p className="text-sm">
            Verdict: <b>{answer.result.verdict}</b>
          </p>
          {claims("Explanation", answer.result.explanation)}
          {claims("Possible false positive", answer.result.false_positive_hints)}
          {lines("Manual checks", answer.result.manual_checks)}
          {claims("Summary", answer.result.overview)}
          {claims("Top risks", answer.result.top_risks)}
          {lines("Caveats", answer.result.caveats)}
          {answer.problems.length > 0 && (
            <div className="mt-3 text-sm text-sev-medium">
              <b>Citation problems - treat these statements with care:</b>
              <ul className="list-disc pl-5">
                {answer.problems.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </div>
          )}
          <p className="mt-3 text-xs text-dim">AI output is advice. It never changes a finding's status.</p>
        </div>
      )}
      {error && <p className="mt-2 text-sm text-sev-high">{error}</p>}
    </div>
  );
}
