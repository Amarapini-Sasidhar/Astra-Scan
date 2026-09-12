"use client";

import { useMemo, useRef, useState } from "react";
import { CalendarDays, ChevronLeft, ChevronRight, Clock3 } from "lucide-react";

const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const days = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];

function pad(n: number) {
  return String(n).padStart(2, "0");
}

function formatDmy(date: Date) {
  return `${pad(date.getDate())}/${pad(date.getMonth() + 1)}/${date.getFullYear()}`;
}

function startOfDay(date: Date) {
  return new Date(date.getFullYear(), date.getMonth(), date.getDate());
}

export function ScheduleDateTimePicker({ value, onChange }: { value: Date; onChange: (value: Date) => void }) {
  const [calendarOpen, setCalendarOpen] = useState(false);
  const [clockOpen, setClockOpen] = useState(false);
  const [monthOpen, setMonthOpen] = useState(false);
  const [yearOpen, setYearOpen] = useState(false);
  const [view, setView] = useState(() => new Date(value.getFullYear(), value.getMonth(), 1));

  function setDatePart(day: number) {
    onChange(new Date(view.getFullYear(), view.getMonth(), day, value.getHours(), value.getMinutes()));
    setCalendarOpen(false);
  }

  function setMonth(month: number) {
    setView((current) => new Date(current.getFullYear(), month, 1));
    setMonthOpen(false);
  }

  function setYear(year: number) {
    setView((current) => new Date(year, current.getMonth(), 1));
    setYearOpen(false);
  }

  function moveMonth(delta: number) {
    setMonthOpen(false);
    setYearOpen(false);
    setView((current) => new Date(current.getFullYear(), current.getMonth() + delta, 1));
  }

  const cells = useMemo(() => {
    const first = new Date(view.getFullYear(), view.getMonth(), 1);
    const offset = (first.getDay() + 6) % 7;
    const total = new Date(view.getFullYear(), view.getMonth() + 1, 0).getDate();
    return Array.from({ length: offset + total }, (_, index) => (index < offset ? null : index - offset + 1));
  }, [view]);

  const years = useMemo(() => {
    const current = new Date().getFullYear();
    return Array.from({ length: 16 }, (_, i) => current - 1 + i);
  }, []);

  return (
    <div className="grid gap-3 lg:grid-cols-2">
      <div className="relative">
        <button type="button" onClick={() => setCalendarOpen((open) => !open)} className="flex h-12 w-full items-center justify-between rounded-md border border-line bg-black/35 px-4 text-left outline-none hover:border-cyanx/60">
          <span>{formatDmy(value)}</span>
          <CalendarDays size={18} className="text-cyanx" />
        </button>
        {calendarOpen && (
          <div className="mt-2 w-[320px] max-w-[calc(100vw-2rem)] border border-line bg-[#0B1010] p-4 shadow-[0_24px_80px_rgba(0,0,0,.45),0_0_36px_rgba(0,217,255,.08)]">
            <div className="flex items-start gap-2">
              <button type="button" className="relative z-10 grid h-9 w-9 shrink-0 place-items-center rounded border border-line bg-black/35 text-[#DCE4E2] hover:border-cyanx/50 hover:bg-cyanx/10" onClick={(event) => { event.preventDefault(); event.stopPropagation(); moveMonth(-1); }} aria-label="Previous month"><ChevronLeft size={16} /></button>
              <PickerMenu label={months[view.getMonth()]} open={monthOpen} onOpen={() => { setMonthOpen((open) => !open); setYearOpen(false); }} items={months.map((month, index) => ({ label: month, value: index }))} selected={view.getMonth()} onSelect={(item) => setMonth(item.value)} />
              <PickerMenu label={String(view.getFullYear())} open={yearOpen} onOpen={() => { setYearOpen((open) => !open); setMonthOpen(false); }} items={years.map((year) => ({ label: String(year), value: year }))} selected={view.getFullYear()} onSelect={(item) => setYear(item.value)} />
              <button type="button" className="relative z-10 grid h-9 w-9 shrink-0 place-items-center rounded border border-line bg-black/35 text-[#DCE4E2] hover:border-amberx/60 hover:bg-amberx/10" onClick={(event) => { event.preventDefault(); event.stopPropagation(); moveMonth(1); }} aria-label="Next month"><ChevronRight size={16} /></button>
            </div>
            <div className="mt-4 grid grid-cols-7 gap-1 text-center text-xs text-[#AEB8B6]">
              {days.map((day) => <div key={day}>{day}</div>)}
              {cells.map((day, index) => (
                <button key={`${view.getMonth()}-${index}`} type="button" disabled={!day} onClick={() => day && setDatePart(day)} className={`h-9 rounded text-sm disabled:opacity-0 ${day && startOfDay(value).getTime() === new Date(view.getFullYear(), view.getMonth(), day).getTime() ? "bg-cyanx text-[#041012]" : "hover:bg-cyanx/10"}`}>
                  {day}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
      <div className="relative">
        <button type="button" onClick={() => setClockOpen((open) => !open)} className="flex h-12 w-full items-center justify-between rounded-md border border-line bg-black/35 px-4 text-left outline-none hover:border-amberx/70">
          <span>{pad(value.getHours())}:{pad(value.getMinutes())}</span>
          <Clock3 size={18} className="text-amberx" />
        </button>
        {clockOpen && <AnalogClock value={value} onChange={onChange} onClose={() => setClockOpen(false)} />}
      </div>
    </div>
  );
}

function PickerMenu({ label, open, onOpen, items, selected, onSelect }: { label: string; open: boolean; onOpen: () => void; items: { label: string; value: number }[]; selected: number; onSelect: (item: { label: string; value: number }) => void }) {
  return (
    <div className="relative min-w-0 flex-1">
      <button type="button" onClick={onOpen} className="flex h-9 w-full items-center justify-between rounded border border-line bg-black/35 px-3 text-sm text-white hover:border-cyanx/50 hover:bg-cyanx/10">
        <span>{label}</span>
        <ChevronRight size={14} className={`text-cyanx transition ${open ? "rotate-90" : ""}`} />
      </button>
      {open && (
        <div className="absolute left-0 right-0 z-40 mt-1 max-h-56 overflow-auto rounded border border-line bg-[#0B1010] p-1 shadow-[0_18px_60px_rgba(0,0,0,.45)]">
          {items.map((item) => (
            <button type="button" key={item.value} onClick={() => onSelect(item)} className={`block h-8 w-full rounded px-3 text-left text-sm ${selected === item.value ? "bg-cyanx text-[#041012]" : "text-[#DCE4E2] hover:bg-cyanx/10"}`}>
              {item.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function AnalogClock({ value, onChange, onClose }: { value: Date; onChange: (value: Date) => void; onClose: () => void }) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [mode, setMode] = useState<"hour" | "minute">("hour");
  const hourAngle = (value.getHours() % 12) * 30;
  const minuteAngle = value.getMinutes() * 6;
  const hourNumbers = Array.from({ length: 12 }, (_, i) => i + 1);
  const minuteNumbers = Array.from({ length: 12 }, (_, i) => i * 5);

  function applyPoint(clientX: number, clientY: number) {
    const box = ref.current?.getBoundingClientRect();
    if (!box) return;
    const x = clientX - (box.left + box.width / 2);
    const y = clientY - (box.top + box.height / 2);
    const degrees = (Math.atan2(y, x) * 180 / Math.PI + 450) % 360;
    if (mode === "hour") {
      const selected = Math.round(degrees / 30) % 12;
      const nextHour = selected === 0 ? 12 : selected;
      const currentPm = value.getHours() >= 12;
      onChange(new Date(value.getFullYear(), value.getMonth(), value.getDate(), (nextHour % 12) + (currentPm ? 12 : 0), value.getMinutes()));
    } else {
      const selected = Math.round(degrees / 6) % 60;
      onChange(new Date(value.getFullYear(), value.getMonth(), value.getDate(), value.getHours(), selected));
    }
  }

  function setHour(hour: number) {
    const currentPm = value.getHours() >= 12;
    onChange(new Date(value.getFullYear(), value.getMonth(), value.getDate(), (hour % 12) + (currentPm ? 12 : 0), value.getMinutes()));
  }

  function setMinute(minute: number) {
    onChange(new Date(value.getFullYear(), value.getMonth(), value.getDate(), value.getHours(), minute));
  }

  return (
    <div className="mt-2 w-[330px] max-w-[calc(100vw-2rem)] border border-line bg-[#0B1010] p-4 shadow-[0_24px_80px_rgba(0,0,0,.45),0_0_36px_rgba(255,138,0,.08)]">
      <div className="mb-3 flex items-center justify-between">
        <div className="flex rounded-md border border-line p-1">
          <button type="button" onClick={() => setMode("hour")} className={`rounded px-3 py-1 text-sm ${mode === "hour" ? "bg-cyanx text-[#041012]" : "text-[#AEB8B6]"}`}>Hour</button>
          <button type="button" onClick={() => setMode("minute")} className={`rounded px-3 py-1 text-sm ${mode === "minute" ? "bg-amberx text-[#041012]" : "text-[#AEB8B6]"}`}>Minute</button>
        </div>
        <div className="flex items-center gap-1 text-lg font-bold">
          <button type="button" onClick={() => setMode("hour")} className="rounded px-2 hover:bg-cyanx/10">{pad(value.getHours())}</button>
          <span>:</span>
          <button type="button" onClick={() => setMode("minute")} className="rounded px-2 hover:bg-amberx/10">{pad(value.getMinutes())}</button>
        </div>
      </div>
      <div ref={ref} className="relative mx-auto h-64 w-64 touch-none rounded-full border border-line bg-black/35 shadow-[inset_0_0_38px_rgba(0,217,255,.08),inset_0_0_42px_rgba(255,138,0,.06)]" onPointerDown={(event) => { (event.currentTarget as HTMLDivElement).setPointerCapture(event.pointerId); applyPoint(event.clientX, event.clientY); }} onPointerMove={(event) => { if (event.buttons) applyPoint(event.clientX, event.clientY); }}>
        {(mode === "hour" ? hourNumbers : minuteNumbers).map((number) => {
          const angleDegrees = mode === "hour" ? number * 30 - 90 : number * 6 - 90;
          const angle = angleDegrees * Math.PI / 180;
          const label = mode === "hour" ? number : pad(number % 60);
          const selected = mode === "hour" ? (value.getHours() % 12 || 12) === number : value.getMinutes() === number;
          return (
            <button
              type="button"
              key={label}
              onPointerDown={(event) => event.stopPropagation()}
              onClick={(event) => { event.stopPropagation(); mode === "hour" ? setHour(Number(number)) : setMinute(Number(number)); }}
              className={`absolute grid h-9 w-9 -translate-x-1/2 -translate-y-1/2 place-items-center rounded-full text-sm ${selected ? "bg-cyanx text-[#041012]" : "text-[#DCE4E2] hover:bg-cyanx/10"}`}
              style={{ left: 128 + Math.cos(angle) * 98, top: 128 + Math.sin(angle) * 98 }}
            >
              {label}
            </button>
          );
        })}
        <div className="absolute left-1/2 top-1/2 h-3 w-3 -translate-x-1/2 -translate-y-1/2 rounded-full bg-amberx" />
        <div className="absolute left-1/2 top-1/2 h-[78px] w-1 origin-bottom -translate-x-1/2 -translate-y-full rounded bg-cyanx" style={{ transform: `translate(-50%, -100%) rotate(${hourAngle}deg)` }} />
        <div className="absolute left-1/2 top-1/2 h-[102px] w-0.5 origin-bottom -translate-x-1/2 -translate-y-full rounded bg-amberx" style={{ transform: `translate(-50%, -100%) rotate(${minuteAngle}deg)` }} />
      </div>
      <div className="mt-4 flex items-center justify-between">
        <button type="button" className="rounded border border-line px-3 py-2 text-sm hover:bg-amberx/10" onClick={() => onChange(new Date(value.getFullYear(), value.getMonth(), value.getDate(), value.getHours() >= 12 ? value.getHours() - 12 : value.getHours() + 12, value.getMinutes()))}>
          {value.getHours() >= 12 ? "PM" : "AM"}
        </button>
        <button type="button" className="rounded bg-cyanx px-4 py-2 text-sm font-semibold text-[#041012]" onClick={onClose}>Done</button>
      </div>
    </div>
  );
}
