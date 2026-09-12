"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import { CheckCircle2, Download, Pause, Play, Square } from "lucide-react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { ScanDetail, downloadApiFile, getJSON, sortFindingsByPriority } from "@/lib/api";

function severityCounts(findings: ScanDetail["findings"]) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  findings.forEach((finding) => {
    const key = String(finding.severity || "info").toUpperCase();
    if (key in counts) counts[key as keyof typeof counts] += Math.max(1, Number(finding.instance_count || 1));
  });
  return counts;
}

function summarizePhase(phase?: string | null) {
  const value = String(phase || "").trim().toLowerCase();
  if (!value || value === "created") return "Preparing the scan.";
  if (value.startsWith("port-")) return "Assessing network exposure.";
  if (value.startsWith("crawl-")) return "Crawling the target surface.";
  if (value === "failed") return "The scan stopped before report delivery.";
  return `Currently in ${value.replace(/-/g, " ")} phase.`;
}

function compactPhaseLabel(phase?: string | null) {
  const value = String(phase || "").trim().toLowerCase();
  if (!value || value === "created") return "created";
  if (value.startsWith("port-")) return "port assessment";
  if (value.startsWith("crawl-")) return "crawler";
  if (value.startsWith("validating-")) return "active validation";
  if (value.startsWith("form-")) return "form validation";
  return value.replace(/-/g, " ");
}

function currentModuleDetails(state: ScanDetail | null) {
  const phase = String(state?.phase || "").toLowerCase();
  const summary = state?.summary || {};
  if (phase.startsWith("port-")) {
    const row = summary.port_probe_progress || {};
    return {
      label: "Ports checked",
      completed: Number(row.completed || 0),
      total: Number(row.total || 0),
      detail:
        Number(row.total || 0) > 0
          ? `Checking configured port probe ${Number(row.completed || 0)} of ${Number(row.total || 0)}`
          : "Scanning configured port set",
    };
  }
  if (phase.startsWith("crawl-")) {
    const row = summary.crawl_progress || {};
    return {
      label: "Pages crawled",
      completed: Number(row.completed || 0),
      total: Number(row.total || 0),
      detail: row.current_page ? String(row.current_page) : "Discovering in-scope pages",
    };
  }
  if (phase.startsWith("validating-")) {
    const row = summary.active_validation_progress || {};
    return {
      label: "Parameters tested",
      completed: Number(row.completed || 0),
      total: Number(row.total || 0),
      detail: row.parameter ? `${row.parameter} on ${row.url || "candidate"}` : "Validating discovered parameters",
    };
  }
  if (phase.startsWith("form-")) {
    const row = summary.form_validation_progress || {};
    return {
      label: "Forms tested",
      completed: Number(row.completed || 0),
      total: Number(row.total || 0),
      detail: row.action ? `${String(row.method || "GET").toUpperCase()} ${row.action}` : "Testing discovered forms",
    };
  }
  return {
    label: "Phase",
    completed: null,
    total: null,
    detail: compactPhaseLabel(state?.phase),
  };
}

const MODULE_ORDER = [
  ["normalizing-target", "Target normalization"],
  ["port-", "Port assessment"],
  ["passive-analysis", "Passive analysis"],
  ["crawl-", "Crawler"],
  ["surface-probing", "Surface probing"],
  ["passive-surface-analysis", "Passive surface"],
  ["authorization-posture", "Authorization posture"],
  ["advanced-abuse-review", "Abuse review"],
  ["validating-", "Active validation"],
  ["form-", "Form validation"],
  ["summarizing", "Summarizing"],
  ["reporting", "Reporting"],
] as const;

function phasePosition(phase?: string | null) {
  const value = String(phase || "").toLowerCase();
  const idx = MODULE_ORDER.findIndex(([prefix]) => value.startsWith(prefix));
  return idx === -1 ? 0 : idx;
}

export function LiveOperations({ jobId }: { jobId: string }) {
  const router = useRouter();
  const [state, setState] = useState<ScanDetail | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"" | "pause" | "resume" | "stop">("");
  const [redirectCountdown, setRedirectCountdown] = useState<number | null>(null);
  const [completionNoticeOpen, setCompletionNoticeOpen] = useState(false);

  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    async function load() {
      try {
        const detail = await getJSON<ScanDetail>(`/api/scans/${jobId}`);
        if (!active) return;
        setState(detail);
        setError("");
        const fastPhase =
          typeof detail.phase === "string" &&
          (detail.phase.startsWith("port-") || detail.phase.startsWith("crawl-"));
        timer = window.setTimeout(load, fastPhase ? 250 : 1200);
      } catch (err) {
        if (!active) return;
        setError(err instanceof Error ? err.message : "Failed to load scan");
        timer = window.setTimeout(load, 1600);
      }
    }
    load();
    return () => {
      active = false;
      if (timer) window.clearTimeout(timer);
    };
  }, [jobId]);

  useEffect(() => {
    if (state?.status === "completed") {
      setCompletionNoticeOpen(true);
      if (typeof window !== "undefined") {
        window.scrollTo({ top: 0, behavior: "smooth" });
        window.setTimeout(() => window.scrollTo({ top: 0, behavior: "smooth" }), 180);
      }
    }
  }, [state?.status]);

  useEffect(() => {
    if (!completionNoticeOpen || typeof document === "undefined") return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.body.style.overflow = previousOverflow;
    };
  }, [completionNoticeOpen]);

  useEffect(() => {
    if (redirectCountdown === null) return;
    if (redirectCountdown <= 0) {
      router.push("/");
      return;
    }
    const timer = window.setTimeout(() => setRedirectCountdown((value) => (value === null ? null : value - 1)), 1000);
    return () => window.clearTimeout(timer);
  }, [redirectCountdown, router]);

  const severity = useMemo(() => severityCounts(state?.findings || []), [state?.findings]);
  const reports = Object.entries(state?.reports || {});
  const prioritizedFindings = useMemo(() => sortFindingsByPriority(state?.findings || []), [state?.findings]);
  const moduleDetails = useMemo(() => currentModuleDetails(state), [state]);
  const currentPhasePosition = useMemo(() => phasePosition(state?.phase), [state?.phase]);

  async function downloadReport(kind: string) {
    try {
      await downloadApiFile(`/api/scans/${jobId}/reports/${kind}`, `${jobId}.${kind}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to download report");
    }
  }
  async function control(action: "pause" | "resume" | "stop") {
    if (busy) return;
    setBusy(action);
    try {
      const res = await fetch(`/api/scans/${jobId}/${action}`, { method: "POST" });
      if (!res.ok) throw new Error(await res.text());
      const next = await getJSON<ScanDetail>(`/api/scans/${jobId}`);
      setState(next);
      if (action === "stop") setRedirectCountdown(5);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Action failed");
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="p-5 lg:p-8">
      <header className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between"><div><p className="text-sm uppercase tracking-[0.25em] text-cyanx">Live operations</p><h1 className="mt-2 text-3xl font-bold">{state?.target || jobId}</h1><p className="mt-2 text-sm text-[#AEB8B6]">Real-time execution and live findings streaming.</p></div><div className="flex flex-wrap gap-2"><Button disabled={busy !== "" || state?.status === "completed" || state?.status === "stopped"} onClick={() => control("pause")} className="border-cyanx/30 bg-cyanx/10 text-white hover:bg-cyanx/18 disabled:cursor-not-allowed disabled:opacity-45"><Pause size={18}/>Pause</Button><Button disabled={busy !== "" || state?.status === "completed" || state?.status === "stopped"} onClick={() => control("resume")} className="border-amberx/40 bg-amberx/10 text-white hover:bg-amberx/18 disabled:cursor-not-allowed disabled:opacity-45"><Play size={18}/>Resume</Button><Button disabled={busy !== "" || state?.status === "completed" || state?.status === "stopped"} onClick={() => control("stop")} className="border-rosex/50 bg-rosex/80 text-white hover:bg-rosex disabled:cursor-not-allowed disabled:opacity-55"><Square size={18}/>Stop</Button>{state?.status === "completed" && <Link href={`/reports/${jobId}`}><Button><CheckCircle2 size={18}/>Open Report</Button></Link>}</div></header>

      {error && <Card className="mt-6 border-rosex/50 text-[#FFD8CC]">{error}</Card>}

      <section className="mt-8">
        <Card className="scan-panel">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
            <div><p className="text-xs uppercase tracking-[0.28em] text-[#78817F]">Scan progress</p><h2 className="mt-1 text-lg font-semibold">Scan execution</h2><p className="mt-2 text-sm text-[#AEB8B6]">{state?.status === "completed" ? "Assessment completed successfully." : state?.status === "failed" ? state?.error || "The scan stopped because the target could not be assessed." : state?.status === "stopped" ? "Assessment stopped by operator." : summarizePhase(state?.phase)}</p></div><div className="grid gap-3 text-sm text-[#DCE4E2] sm:grid-cols-3">
              <InlineMetric title="Status" value={state?.status || "queued"} />
              <InlineMetric title="Pages" value={String(state?.summary?.pages_discovered ?? 0)} />
              <InlineMetric title="Forms" value={String(state?.summary?.forms_tested ?? state?.summary?.forms_discovered ?? 0)} />
            </div>
          </div>

          <div className="mt-6 h-2 overflow-hidden rounded-full bg-black/45">
            <div
              className={`h-full rounded-full transition-[width,background-color] duration-300 ease-out ${
                state?.status === "paused"
                  ? "bg-gradient-to-r from-amberx to-[#FFD166]"
                  : state?.status === "stopped"
                    ? "bg-gradient-to-r from-[#FF8A66] to-[#FFB59D]"
                    : state?.status === "failed"
                      ? "bg-gradient-to-r from-[#FF6B6B] to-[#FF8A66]"
                      : "bg-gradient-to-r from-cyanx via-[#70F2FF] to-amberx"
              }`}
              style={{ width: `${state?.status === "failed" ? 100 : state?.progress ?? 0}%` }}
            />
          </div>
          <div className="mt-3 flex items-center justify-between text-xs uppercase tracking-[0.16em] text-[#AEB8B6]">
            <span>{compactPhaseLabel(state?.phase)}</span>
            <span>{state?.progress ?? 0}%</span>
          </div>
          <div className="mt-3 text-sm text-[#C8D2D1]">{moduleDetails.detail}</div>
        </Card>
      </section>

      <section className="mt-6">
        <Card className="scan-panel">
          <div className="mb-4 flex flex-col gap-1 sm:flex-row sm:items-end sm:justify-between"><div><p className="text-xs uppercase tracking-[0.28em] text-[#78817F]">Findings streamed</p><h2 className="text-lg font-semibold">Severity summary</h2><span className="text-sm text-[#AEB8B6]">Total: {(state?.findings || []).length}</span></div></div>
          <div className="grid gap-3 md:grid-cols-5">
            {["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((level) => (
              <div key={level} className="rounded-md border border-line bg-black/30 p-3">
                <div className="text-2xl font-bold">{severity[level as keyof typeof severity]}</div>
                <div className="text-xs text-[#AEB8B6]">{level}</div>
              </div>
            ))}
          </div>
        </Card>
      </section>

      <section className="mt-6">
        <Card className="scan-panel">
          <h2 className="text-lg font-semibold">Findings</h2>
          <div className="mt-4 grid gap-3">
            {prioritizedFindings.map((finding, index) => (
              <div key={`${finding.alert_ref || finding.title}-${index}`} className="rounded-md border border-line bg-black/30 p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded border border-line bg-black/40 px-2 py-1 text-[10px] uppercase tracking-[0.18em] text-cyanx">{finding.severity}</span>
                  <span className="rounded border border-line bg-black/40 px-2 py-1 text-[10px] uppercase tracking-[0.18em] text-amberx">
                    {Number(finding.risk_score || 0).toFixed(1)}/10
                  </span>
                  {finding.alert_ref && <span className="text-xs text-[#78817F]">{finding.alert_ref}</span>}
                  {finding.fingerprint && <span className="text-xs text-[#78817F]">FP {finding.fingerprint}</span>}
                </div>
                <h3 className="mt-3 text-base font-semibold">{finding.title}</h3>
                <p className="mt-2 text-sm text-[#D5DEDD]">{finding.description}</p>
                <div className="mt-3 flex flex-wrap gap-3 text-xs text-[#AEB8B6]">
                  <span>{finding.url}</span>
                  {finding.cwe_id && <span>CWE {finding.cwe_id}</span>}
                  {!!finding.cve_ids?.length && <span>{finding.cve_ids.join(", ")}</span>}
                  {finding.classification?.predicted_severity && (
                    <span>
                      ML {finding.classification.predicted_severity}/{finding.classification.predicted_confidence || "n/a"}
                    </span>
                  )}
                </div>
              </div>
            ))}
            {!state?.findings?.length && <div className="text-sm text-[#AEB8B6]">No findings recorded yet.</div>}
          </div>
        </Card>
      </section>

      {redirectCountdown !== null && createPortal(
        <div className="fixed inset-0 z-[80] grid place-items-center bg-black/55 px-5">
          <div className="w-full max-w-md rounded-lg border border-rosex/40 bg-[#0A1213] p-6 text-center shadow-2xl">
            <div className="mx-auto grid h-14 w-14 place-items-center rounded-full border border-rosex/50 bg-rosex/10 text-[#FFB59D]">
              <Square size={24} />
            </div>
            <h2 className="mt-4 text-2xl font-bold text-white">Scan terminated</h2>
            <p className="mt-2 text-sm leading-6 text-[#C8D2D1]">The scan session has been stopped completely. Redirecting to the Dashboard in {redirectCountdown} second{redirectCountdown === 1 ? "" : "s"}.</p>
            <div className="mt-5 h-1.5 overflow-hidden rounded-full bg-black/45">
              <div className="h-full rounded-full bg-gradient-to-r from-[#FF8A66] to-amberx transition-[width] duration-1000 ease-linear" style={{ width: `${((5 - redirectCountdown) / 5) * 100}%` }} />
            </div>
          </div>
        </div>,
        document.body,
      )}

      {completionNoticeOpen && state?.status === "completed" && createPortal(
        <div className="fixed inset-0 z-[80] grid place-items-center bg-black/55 px-5">
          <div className="w-full max-w-lg rounded-lg border border-cyanx/28 bg-[#0A1213] p-6 shadow-2xl">
            <div className="flex items-start gap-4">
              <div className="grid h-14 w-14 shrink-0 place-items-center rounded-full border border-cyanx/40 bg-cyanx/10 text-cyanx">
                <CheckCircle2 size={24} />
              </div>
              <div className="min-w-0">
                <h2 className="text-2xl font-bold text-white">Scan completed</h2>
                <p className="mt-2 text-sm leading-6 text-[#C8D2D1]">Your scan artifacts are ready. Please download the reports and supporting files after review, as Astra-Scan does not retain scan data or generated reports for long-term storage.</p>
              </div>
            </div>
            <div className="mt-6 flex flex-wrap justify-end gap-2">
              <Button onClick={() => setCompletionNoticeOpen(false)} className="border-line bg-black/30 text-white hover:bg-black/45">Dismiss</Button>
              <Link href={`/reports/${jobId}`}><Button><CheckCircle2 size={18}/>Open report</Button></Link>
            </div>
          </div>
        </div>,
        document.body,
      )}
    </div>
  );
}

function InlineMetric({ title, value }: { title: string; value: string }) {
  return (
    <div className="rounded-md border border-line bg-black/25 px-3 py-3">
      <div className="text-[10px] uppercase tracking-[0.16em] text-[#AEB8B6]">{title}</div>
      <div className="mt-2 text-base font-semibold capitalize text-white">{value}</div>
    </div>
  );
}


