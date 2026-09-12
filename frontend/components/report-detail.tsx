"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { ArrowLeft, Download, FileText } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { downloadApiFile, getJSON, reportTitleFromTarget, ScanDetail, sortFindingsByPriority } from "@/lib/api";

export function ReportDetailClient({ jobId }: { jobId: string }) {
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const detail = await getJSON<ScanDetail>(`/api/scans/${jobId}`);
        if (!active) return;
        setScan(detail);
        setError("");
      } catch (err) {
        if (!active) return;
        setError(err instanceof Error ? err.message : "Failed to load report");
      }
    }
    load();
    return () => {
      active = false;
    };
  }, [jobId]);

  const highestRisk = useMemo(
    () => Number((scan?.findings || []).reduce((max, finding) => Math.max(max, Number(finding.risk_score || 0)), 0)).toFixed(1),
    [scan?.findings],
  );
  const prioritizedFindings = useMemo(() => sortFindingsByPriority(scan?.findings || []), [scan?.findings]);
  const downloadKinds = useMemo(
    () => Object.keys(scan?.reports || {}).filter((kind) => kind !== "manifest"),
    [scan?.reports],
  );

  return (
    <div className="pb-20 px-5 lg:pb-24 lg:px-8">
      <div className="flex justify-end w-full">
        <Link href="/reports" className="inline-flex items-center gap-2 text-xs text-cyanx hover:underline">
          <ArrowLeft size={14} />
          Back to reports
        </Link>
      </div>
      <div className="mt-3 flex flex-col gap-4 xl:flex-row xl:items-start xl:justify-end text-right">
        <div className="flex flex-wrap items-start justify-end gap-2 xl:order-last">
          {downloadKinds.map((kind) => (
            <Button
              key={kind}
              onClick={() => downloadApiFile(`/api/scans/${jobId}/reports/${kind}`, `${jobId}.${kind}`)}
              className="border-cyanx/30 bg-cyanx/10 text-white hover:bg-cyanx/18"
            >
                <Download size={16} />
                {kind.toUpperCase()}
            </Button>
          ))}
        </div>
      </div>

      {error && <Card className="mt-4 border-rosex/50 text-[#FFD8CC]">{error}</Card>}

      <section className="mt-6">
        <Card className="scan-panel">
          <h2 className="text-lg font-semibold">Executive summary</h2>
          <div className="mt-4 grid gap-3 md:grid-cols-2">
            <SummaryItem label="Highest risk" value={`${highestRisk}/10`} />
            <SummaryItem label="Pages reviewed" value={String(scan?.summary?.pages_discovered ?? 0)} />
            <SummaryItem label="Forms tested" value={String(scan?.summary?.forms_tested ?? 0)} />
            <SummaryItem label="JavaScript routes" value={String(scan?.summary?.javascript_routes_discovered ?? 0)} />
          </div>
        </Card>
      </section>

      <section className="mt-6">
        <Card className="scan-panel">
          <div className="flex items-end justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold">Prioritized findings</h2>
              <p className="mt-1 text-sm text-[#AEB8B6]">Findings are ordered by severity, risk score, and strongest retained evidence.</p>
            </div>
            <span className="text-sm text-[#AEB8B6]">{prioritizedFindings.length} finding{prioritizedFindings.length === 1 ? "" : "s"}</span>
          </div>
          <div className="mt-4 grid gap-3">
            {prioritizedFindings.map((finding, index) => (
              <div key={`${finding.alert_ref || finding.title}-${index}`} className="rounded-md border border-line bg-black/30 p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded border border-line bg-black/40 px-2 py-1 text-[10px] uppercase tracking-[0.18em] text-cyanx">{finding.severity}</span>
                  <span className="rounded border border-amberx/30 bg-amberx/10 px-2 py-1 text-[10px] font-semibold tracking-[0.16em] text-amberx">{Number(finding.risk_score || 0).toFixed(1)}/10</span>
                  {finding.cwe_id && <span className="text-xs text-[#78817F]">CWE {finding.cwe_id}</span>}
                  {finding.fingerprint && <span className="text-xs text-[#78817F]">FP {finding.fingerprint}</span>}
                </div>
                <h3 className="mt-3 text-base font-semibold">{finding.title}</h3>
                <p className="mt-2 text-sm text-[#D5DEDD]">{finding.description}</p>
                <div className="mt-2 flex flex-wrap gap-3 text-xs text-[#AEB8B6]">
                  <span>{finding.url}</span>
                  {finding.owasp_category && <span>{finding.owasp_category}</span>}
                  {!!finding.cve_ids?.length && <span>{finding.cve_ids.join(", ")}</span>}
                  {finding.classification?.predicted_severity && (
                    <span>
                      ML {finding.classification.predicted_severity}/{finding.classification.predicted_confidence || "n/a"}
                    </span>
                  )}
                </div>
              </div>
            ))}
            {!scan?.findings?.length && <div className="text-sm text-[#AEB8B6]">No technical findings recorded.</div>}
          </div>
        </Card>
      </section>
    </div>
  );
}

function SummaryItem({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border border-line bg-black/30 p-3">
      <div className="text-xs uppercase tracking-[0.16em] text-[#AEB8B6]">{label}</div>
      <div className="mt-2 text-2xl font-bold">{value}</div>
    </div>
  );
}




