"use client";

import { Trash2 } from "lucide-react";
import { useState } from "react";

export function DeleteScanButton({
  jobId,
  onDeleted,
  onDeleteStart,
}: {
  jobId: string;
  onDeleted?: () => void;
  onDeleteStart?: () => void;
}) {
  const [busy, setBusy] = useState(false);

  async function remove() {
    if (busy) return;
    setBusy(true);
    onDeleteStart?.();
    try {
      const res = await fetch(`/api/scans/${jobId}`, { method: "DELETE" });
      if (!res.ok) throw new Error(await res.text());
      onDeleted?.();
    } catch (error) {
      alert(error instanceof Error ? error.message : "Delete failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <button
      onClick={remove}
      disabled={busy}
      className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-rosex/40 text-[#FF8A66] transition hover:bg-rosex/10 disabled:cursor-wait disabled:opacity-50"
      title="Delete scan"
      type="button"
    >
      <Trash2 size={16} />
    </button>
  );
}
