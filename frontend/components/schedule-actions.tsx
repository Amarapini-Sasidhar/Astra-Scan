"use client";

import { useState } from "react";
import { Trash2 } from "lucide-react";

export function DeleteScheduleButton({
  scheduleId,
  onDeleted,
  onDeleteStart,
}: {
  scheduleId: string;
  onDeleted: () => void;
  onDeleteStart?: () => void;
}) {
  const [busy, setBusy] = useState(false);

  async function remove() {
    if (busy) return;
    setBusy(true);
    onDeleteStart?.();
    try {
      const res = await fetch(`/api/schedules/${scheduleId}`, { method: "DELETE" });
      if (!res.ok) throw new Error(await res.text());
      onDeleted();
    } catch (error) {
      alert(error instanceof Error ? error.message : "Delete failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <button
      type="button"
      onClick={remove}
      disabled={busy}
      className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-rosex/40 text-[#FF8A66] hover:bg-rosex/10 disabled:opacity-50"
      title="Delete schedule"
    >
      <Trash2 size={16} />
    </button>
  );
}
