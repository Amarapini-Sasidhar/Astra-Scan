import * as React from "react";
import { cn } from "@/lib/utils";

export function Card({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("border border-line bg-panel/88 p-5 shadow-[0_18px_70px_rgba(0,0,0,.38),inset_0_1px_0_rgba(0,217,255,.05)] backdrop-blur-md", className)} {...props} />;
}
