"use client";

import { useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { Bell, FileUp, Loader2, Mail, Radar, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

export default function NewScan() {
  const [target, setTarget] = useState("");
  const [payloadFiles, setPayloadFiles] = useState<File[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const router = useRouter();

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    await startScan();
  }

  async function startScan() {
    setBusy(true);
    setError("");
    try {
      const custom_payload_files = await readPayloadFiles(payloadFiles);
      const res = await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          custom_payload_files,
        }),
      });
      if (!res.ok) {
        setError(await res.text());
        setBusy(false);
        return;
      }
      const scan = await res.json();
      router.push(`/operations/${scan.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to import payload files.");
      setBusy(false);
    }
  }

  function onPayloadSelection(event: React.ChangeEvent<HTMLInputElement>) {
    const selected = Array.from(event.target.files || []);
    if (!selected.length) return;
    setPayloadFiles((current) => {
      const merged = [...current];
      for (const file of selected) {
        const duplicate = merged.some(
          (existing) =>
            existing.name === file.name &&
            existing.size === file.size &&
            existing.lastModified === file.lastModified,
        );
        if (!duplicate) merged.push(file);
      }
      return merged;
    });
    event.target.value = "";
  }

  function removePayloadFile(index: number) {
    setPayloadFiles((current) => current.filter((_, currentIndex) => currentIndex !== index));
    if (fileInputRef.current && payloadFiles.length <= 1) {
      fileInputRef.current.value = "";
    }
  }

  return (
    <div className="flex items-center justify-center pb-20 px-5 lg:pb-24 lg:px-8">
      <div className="w-full max-w-3xl">
        <Card className="p-6">
          <div className="flex items-center gap-2 text-cyanx justify-center">
            <span className="text-xs uppercase tracking-[0.25em] md:mr-1">Full automated assessment</span>
            <Radar size={18} />
          </div>
          <h1 className="mt-3 text-3xl font-bold text-center">Launch ASTRA SCAN</h1>
          <form onSubmit={submit} className="mt-6 grid gap-4">
            <div className="grid gap-4 md:grid-cols-[1fr_auto]">
              <input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="https://example.com"
                className="h-14 rounded-md border border-line bg-black/35 px-4 text-lg outline-none ring-cyanx transition placeholder:text-[#77817F] focus:border-cyanx/70 focus:ring-2"
              />
              <Button disabled={busy} className="h-14 px-8">
                {busy ? <Loader2 className="animate-spin" /> : <Radar />}
                SCAN
              </Button>
            </div>
            <label className="flex min-h-14 cursor-pointer items-center justify-between gap-4 rounded-md border border-cyanx/40 bg-cyanx/10 px-4 py-3 transition hover:border-cyanx/70 hover:bg-cyanx/15">
              <span className="flex items-center gap-3">
                <FileUp size={20} className="text-cyanx" />
                <span>
                  <span className="block font-semibold">Import payloads</span>
                  <span className="block text-xs text-[#AEB8B6]">TXT, JSON, CSV, TSV payload bundles</span>
                </span>
              </span>
              <span className="max-w-[12rem] truncate text-sm text-[#AEB8B6]">
                {payloadFiles.length ? `${payloadFiles.length} file${payloadFiles.length === 1 ? "" : "s"} selected` : "Optional"}
              </span>
              <input
                ref={fileInputRef}
                type="file"
                multiple
                accept=".txt,.lst,.payload,.json,.csv,.tsv"
                className="sr-only"
                onChange={onPayloadSelection}
              />
            </label>
            {!!payloadFiles.length && (
              <div className="grid gap-2">
                {payloadFiles.map((file, index) => (
                  <div
                    key={`${file.name}-${file.size}-${file.lastModified}`}
                    className="flex items-center justify-between gap-3 rounded-md border border-line bg-black/30 px-4 py-3"
                  >
                    <div className="min-w-0">
                      <div className="truncate text-sm font-semibold text-white">{file.name}</div>
                      <div className="text-xs text-[#AEB8B6]">{formatBytes(file.size)}</div>
                    </div>
                    <button
                      type="button"
                      onClick={() => removePayloadFile(index)}
                      className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-rosex/35 bg-rosex/10 text-[#FFD8CC] transition hover:border-rosex/55 hover:bg-rosex/15"
                      aria-label={`Remove ${file.name}`}
                    >
                      <X size={16} />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </form>
          {error && <p className="mt-4 rounded-md border border-rosex/50 bg-rosex/10 p-3 text-sm text-[#FFD8CC]">{error}</p>}
          <p className="mt-5 text-sm text-[#AEB8B6]">
            ASTRA SCAN automatically crawls same-domain routes and runs the separate project&apos;s native scanning
            engine.
          </p>
        </Card>
      </div>
    </div>
  );
}

async function readPayloadFiles(files: File[]) {
  const rows: Array<{ filename: string; content: string }> = [];
  for (const file of files) {
    if (file.size > 250000) {
      throw new Error(`Payload file is too large: ${file.name}`);
    }
    rows.push({ filename: file.name, content: await file.text() });
  }
  return rows;
}

function formatBytes(size: number) {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}
