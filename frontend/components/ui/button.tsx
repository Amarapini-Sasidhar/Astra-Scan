import * as React from "react";
import { cn } from "@/lib/utils";

export function Button({ className, ...props }: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      className={cn(
        "inline-flex h-11 items-center justify-center gap-2 rounded-md border border-cyanx/50 bg-cyanx px-5 text-sm font-semibold text-[#041012] shadow-[0_0_28px_rgba(0,217,255,.22)] transition hover:border-amberx/70 hover:bg-amberx hover:shadow-[0_0_30px_rgba(255,138,0,.22)] disabled:cursor-not-allowed disabled:opacity-50",
        className
      )}
      {...props}
    />
  );
}
