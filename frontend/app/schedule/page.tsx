"use client";

import { ChangeEvent, FormEvent, useEffect, useRef, useState } from "react";
import { CalendarClock, FileUp, X } from "lucide-react";
import { ScheduleDateTimePicker } from "@/components/schedule-picker";
import { DeleteScheduleButton } from "@/components/schedule-actions";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { ScheduleItem } from "@/lib/api";

export default function SchedulePage() {
  const [target, setTarget] = useState("");
  const [scheduledAt, setScheduledAt] = useState<Date | null>(null);
  const [payloadFiles, setPayloadFiles] = useState<File[]>([]);
  const [items, setItems] = useState<ScheduleItem[]>([]);
  const [error, setError] = useState("");
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  function load() {
    fetch("/api/schedules", { cache: "no-store" })
      .then((res) => res.json())
      .then((data) => setItems(Array.isArray(data) ? data : []));
  }

  useEffect(() => {
    setScheduledAt(createDefaultScheduleDate());
    load();
  }, []);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");

    if (!scheduledAt) {
      setError("Select a schedule date and time first.");
      return;
    }

    try {
      const scheduled = new Date(scheduledAt);
      if (Number.isNaN(scheduled.getTime())) {
        throw new Error("Invalid schedule date or time.");
      }

      const custom_payload_files = await readPayloadFiles(payloadFiles);
      const res = await fetch("/api/schedules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          scheduled_at: scheduled.toISOString(),
          custom_payload_files,
        }),
      });

      if (!res.ok) {
        throw new Error(await res.text());
      }

      setTarget("");
      setScheduledAt(createDefaultScheduleDate());
      setPayloadFiles([]);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create schedule.");
    }
  }

  function onPayloadSelection(event: ChangeEvent<HTMLInputElement>) {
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
        if (!duplicate) {
          merged.push(file);
        }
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
    <div className="pb-20 px-5 lg:pb-24 lg:px-8">
      <div className="flex flex-col items-center justify-center text-center">
        <p className="text-xs uppercase tracking-[0.25em] text-cyanx md:mr-3">Scheduled operations</p>
        <h1 className="mt-1 flex items-center gap-2 text-2xl font-bold justify-center">
          <CalendarClock size={20} />
          Schedule Scans
        </h1>
      </div>

      <Card className="mt-4">
        <form onSubmit={submit} className="grid gap-4">
          <div className="grid gap-4 xl:grid-cols-[1fr_520px_auto]">
            <input
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="https://example.com"
              className="h-12 rounded-md border border-line bg-black/35 px-4 outline-none ring-cyanx placeholder:text-[#77817F] focus:border-cyanx/70 focus:ring-2"
            />
            {scheduledAt ? (
              <ScheduleDateTimePicker value={scheduledAt} onChange={setScheduledAt} />
            ) : (
              <div className="grid gap-3 lg:grid-cols-2">
                <div className="h-12 rounded-md border border-line bg-black/20" />
                <div className="h-12 rounded-md border border-line bg-black/20" />
              </div>
            )}
            <Button className="h-12" disabled={!scheduledAt}>
              Schedule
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
              {payloadFiles.length
                ? `${payloadFiles.length} file${payloadFiles.length === 1 ? "" : "s"} selected`
                : "Optional"}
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

        {error && (
          <p className="mt-3 rounded-md border border-rosex/50 bg-rosex/10 p-3 text-sm text-[#FFD8CC]">
            {error}
          </p>
        )}
      </Card>

      <div className="mt-4 grid gap-3">
        {items.map((item) => (
          <Card key={item.id} className="scan-panel flex items-center justify-between">
            <div>
              <div className="font-semibold">{item.target}</div>
              <div className="text-sm text-[#AEB8B6]">
                {new Date(item.scheduled_at || item.run_at || "").toLocaleString()} · {item.status}
              </div>
            </div>
            <DeleteScheduleButton
              scheduleId={item.id}
              onDeleted={load}
              onDeleteStart={() =>
                setItems((current) => current.filter((entry) => entry.id !== item.id))
              }
            />
          </Card>
        ))}
        {!items.length && <Card>No scheduled scans.</Card>}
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

function createDefaultScheduleDate() {
  const next = new Date();
  next.setMinutes(next.getMinutes() + 30);
  next.setSeconds(0, 0);
  return next;
}
