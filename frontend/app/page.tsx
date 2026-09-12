"use client";

import Link from "next/link";
import { type ReactNode, useEffect, useState } from "react";
import { Activity, ArrowUpRight, Plus, Tag } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { DashboardData } from "@/lib/api";

const APP_VERSION = "5.0.0";

export default function Dashboard() {
  const [data, setData] = useState<DashboardData>({ total_scans: 0, latest_scan: null, scans: [], health: {}, queue: {} });
  const [error, setError] = useState("");
  const scans = Array.from(new Map(data.scans.filter((scan) => scan?.id).map((scan) => [scan.id, scan])).values())
    .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
    .slice(0, 3);

  async function load() {
    try {
      const dashboardRes = await fetch("/api/dashboard", { cache: "no-store" });
      if (!dashboardRes.ok) throw new Error(await dashboardRes.text());
      setData(await dashboardRes.json());
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard");
    }
  }

  useEffect(() => {
    load();
  }, []);

  return (
    <div className="pb-20 px-5 lg:pb-24 lg:px-8">
      <header className="relative flex flex-col md:flex-row md:items-center md:justify-center gap-3">
        <div className="flex flex-col items-center justify-center text-center">
          <p className="text-xs uppercase tracking-[0.25em] text-cyanx">Recon operations</p>
          <h1 className="mt-1 text-3xl font-bold tracking-tight">Dashboard</h1>
        </div>
        <div className="md:absolute md:right-0">
          <Link href="/scan/new"><Button className="h-9 px-4 text-sm"><Plus size={16}/>New Scan</Button></Link>
        </div>
      </header>
      {error && <Card className="mt-4 border-rosex/50 text-[#FFD8CC]">{error}</Card>}
      <section className="mt-6 grid gap-4 md:grid-cols-3">
        <Metric title="Total scans" value={data.total_scans} icon={<Activity />} tone="cyan" />
        <Metric title="Latest scan" value={data.latest_scan?.status || "none"} icon={<ArrowUpRight />} tone="neutral" />
        <Metric title="Version" value={`v${APP_VERSION}`} icon={<Tag />} tone="amber" />
      </section>
      <section className="workspace-panel mt-6 rounded-2xl p-4 lg:p-5">
        <h2 className="text-lg font-semibold">Recent Scans</h2>
        <p className="mt-1 text-sm text-[#AEB8B6]">Showing only the latest 3 scans.</p>
        <div className="workspace-soft mt-4 overflow-hidden rounded-xl">
          <table className="themed-table w-full text-left text-sm">
            <thead className="text-[#AEB8B6]"><tr><th className="p-3">Target</th><th>Status</th><th>Phase</th><th>Created</th><th></th></tr></thead>
            <tbody>
              {scans.map((scan) => (
                <tr key={scan.id} className="border-t border-line/50">
                  <td className="p-3 font-medium">{scan.target}</td>
                  <td>{scan.status}</td>
                  <td>{scan.phase}</td>
                  <td>{new Date(scan.created_at).toLocaleString()}</td>
                  <td className="py-2 pr-3">
                    <Link className="text-cyanx hover:underline" href={`/operations/${scan.id}`}>Open</Link>
                  </td>
                </tr>
              ))}
              {!scans.length && <tr><td className="p-6 text-[#AEB8B6]" colSpan={5}>No scans yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function Metric({ title, value, icon, tone }: { title: string; value: string | number; icon: ReactNode; tone: "cyan" | "neutral" | "amber" }) {
  const toneClass = {
    cyan: "bg-[linear-gradient(135deg,rgba(0,217,255,.12),rgba(8,14,17,.92)_56%)] before:bg-cyanx/35",
    neutral: "bg-[linear-gradient(135deg,rgba(255,255,255,.04),rgba(8,14,17,.92)_56%)] before:bg-cyanx/20",
    amber: "bg-[linear-gradient(135deg,rgba(255,138,0,.12),rgba(8,14,17,.92)_56%)] before:bg-amberx/35",
  }[tone];

  return (
    <Card className={`relative overflow-hidden rounded-2xl before:absolute before:inset-y-0 before:left-0 before:w-px ${toneClass}`}>
      <div className="flex items-center justify-between text-[#AEB8B6]">
        {title}
        <span className={tone === "amber" ? "text-amberx" : "text-cyanx"}>{icon}</span>
      </div>
      <div className="mt-4 text-3xl font-bold capitalize">{value}</div>
    </Card>
  );
}



