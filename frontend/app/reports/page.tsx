"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { Download, FileText } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { downloadApiFile, getJSON, reportTitleFromTarget, ScanMeta } from "@/lib/api";
import { DeleteScanButton } from "@/components/scan-actions";

export default function ReportsIndex() {
  const [scans, setScans] = useState<ScanMeta[]>([]);
  const [reportInsights, setReportInsights] = useState<Record<string, any[]>>({});
  const [error, setError] = useState("");

  function load() {
    getJSON<ScanMeta[]>("/api/scans")
      .then((data) => {
        setScans(Array.isArray(data) ? data : []);
        setError("");
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load reports"));
  }

  useEffect(load, []);

  async function downloadReport(scanId: string, kind: string) {
    try {
      await downloadApiFile(`/api/scans/${scanId}/reports/${kind}`, `${scanId}.${kind}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to download report");
    }
  }

  useEffect(() => {
    let active = true;
    async function loadInsights() {
      const targets = Array.from(new Set(scans.map((scan) => scan.target).filter(Boolean))).slice(0, 8);
      const entries = await Promise.all(
        targets.map(async (target) => {
          try {
            const res = await fetch(`/api/reports/history?target=${encodeURIComponent(target)}`, { cache: "no-store" });
            if (!res.ok) return [target, []] as const;
            return [target, (await res.json()) as any[]] as const;
          } catch {
            return [target, []] as const;
          }
        }),
      );
      if (active) setReportInsights(Object.fromEntries(entries));
    }
    if (scans.length) loadInsights();
    return () => {
      active = false;
    };
  }, [scans]);

  const uniqueScans = useMemo(
    () =>
      Array.from(new Map(scans.filter((scan) => scan?.id).map((scan) => [scan.id, scan])).values()).sort(
        (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
      ),
    [scans],
  );

  return (
    <div className="pb-20 px-5 lg:pb-24 lg:px-8">
      <div className="flex flex-col items-center justify-center text-center">
        <div className="flex flex-col items-center justify-center text-center">
          <p className="text-xs uppercase tracking-[0.25em] text-cyanx">Report archive</p>
          <h1 className="mt-1 flex items-center justify-center gap-2 text-2xl font-bold">
            <FileText size={20} />
            Reports
          </h1>
        </div>
      </div>
      <Card className="mt-4 border-amberx/35 bg-amberx/10 text-[#E9E3D3]">
        <div className="space-y-1">
          <p className="text-sm font-semibold text-white">Important report retention notice</p>
          <p className="text-sm leading-6 text-[#D3D8D7]">
            Please download your assessment reports and supporting artifacts promptly after review. Astra-Scan does not
            retain scan data or generated reports for long-term storage.
          </p>
        </div>
      </Card>
      {error && <Card className="mt-4 border-rosex/50 text-[#FFD8CC]">{error}</Card>}
      <div className="mt-4 grid gap-3">
        {uniqueScans.map((scan) => (
          <Card key={scan.id} className="scan-panel">
            <div className="flex flex-col gap-4 xl:flex-row xl:items-center xl:justify-between">
              <div>
                <div className="font-semibold">{reportTitleFromTarget(scan.target)}</div>
                <div className="mt-1 text-sm text-[#AEB8B6]">
                  {scan.status} · {new Date(scan.created_at).toLocaleString()}
                </div>
                <div className="mt-3 flex flex-wrap gap-2 text-xs text-[#AEB8B6]">
                  {renderInsights(reportInsights[scan.target], scan.id)}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Link className="text-sm text-cyanx hover:underline" href={`/reports/${scan.id}`}>
                  Open report
                </Link>
                {["pdf", "html", "txt", "sarif"].map((kind) => (
                  <Button
                    key={kind}
                    onClick={() => downloadReport(scan.id, kind)}
                    className="h-9 border-cyanx/25 bg-white/[0.04] px-3 text-xs text-white hover:bg-cyanx/16"
                  >
                    <Download size={14} />
                    {kind.toUpperCase()}
                  </Button>
                ))}
                <DeleteScanButton
                  jobId={scan.id}
                  onDeleted={load}
                  onDeleteStart={() => setScans((current) => current.filter((item) => item.id !== scan.id))}
                />
              </div>
            </div>
          </Card>
        ))}
        {!uniqueScans.length && <Card>No reports available yet.</Card>}
      </div>
    </div>
  );
}

function renderInsights(rows: any[] | undefined, scanId: string) {
  if (!rows?.length) return <span>No historical comparison yet.</span>;
  const current = rows.find((row) => row.id === scanId) || rows[0];
  const delta = current?.delta || {};
  const categories = (current?.top_categories || [])
    .slice(0, 2)
    .map((row: Record<string, any>) => `${row.category}=${row.count}`)
    .join(", ");

  return (
    <>
      <span>Highest risk {Number(current?.highest_risk_score || 0).toFixed(1)}/10</span>
      <span>Delta {delta.findings_delta ?? 0} findings</span>
      <span>Posture {Number(current?.overall_posture_score || 0).toFixed(1)}/10</span>
      <span>Recurring {(current?.recurring_fingerprints || []).length}</span>
      {categories ? <span>{categories}</span> : null}
    </>
  );
}



