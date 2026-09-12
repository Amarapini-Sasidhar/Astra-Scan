"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Activity } from "lucide-react";
import { Card } from "@/components/ui/card";
import { ScanMeta } from "@/lib/api";

export default function OperationsIndex() {
  const [scans, setScans] = useState<ScanMeta[]>([]);

  useEffect(() => {
    fetch("/api/scans", { cache: "no-store" }).then((res) => res.json()).then((rows) => setScans(Array.isArray(rows) ? rows : []));
  }, []);

  return (
    <div className="pb-20 px-5 lg:pb-24 lg:px-8">
      <div className="flex flex-col items-center justify-center text-center">
        <p className="text-xs uppercase tracking-[0.25em] text-cyanx">Live operations</p>
        <h1 className="mt-1 flex items-center gap-2 text-2xl font-bold justify-center">
          <Activity size={20} />
          Operations
        </h1>
      </div>
      <div className="mt-4 grid gap-3">
        {scans.map((scan) => (
          <Link key={scan.id} href={`/operations/${scan.id}`}>
            <Card className="scan-panel flex items-center justify-between">
              <div>
                <div className="font-semibold">{scan.target}</div>
                <div className="text-sm text-[#AEB8B6]">{scan.phase}</div>
              </div>
              <span className="rounded-md border border-line bg-black/35 px-3 py-1 text-sm capitalize">{scan.status}</span>
            </Card>
          </Link>
        ))}
        {!scans.length && <Card>No scans yet.</Card>}
      </div>
    </div>
  );
}



