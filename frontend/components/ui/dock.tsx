"use client";

import React, { useState } from "react";
import { motion, AnimatePresence } from "framer-motion";

interface DockProps {
  children: React.ReactNode;
}

export function Dock({ children }: DockProps) {
  return (
    <div 
      className="flex items-center gap-3.5 border backdrop-blur-2xl px-5 py-3 rounded-[28px] relative"
      style={{
        background: "linear-gradient(135deg, rgba(8, 20, 24, 0.72) 0%, rgba(5, 8, 10, 0.85) 100%)",
        borderColor: "rgba(255, 255, 255, 0.08)",
        boxShadow: "0 24px 60px rgba(0, 0, 0, 0.65), inset 0 1px 1px rgba(255, 255, 255, 0.15), inset 0 -1px 2px rgba(0, 0, 0, 0.4)",
      }}
    >
      {/* Glossy sheen reflection diagonal element (clipped via border-radius) */}
      <div className="absolute inset-0 bg-gradient-to-tr from-transparent via-white/[0.02] to-white/[0.06] pointer-events-none rounded-[28px]" />
      {children}
    </div>
  );
}

interface DockCardProps {
  id: string;
  children: React.ReactNode;
  active?: boolean;
  label?: string;
  onClick?: () => void;
}

export function DockCard({ id, children, active = false, label, onClick }: DockCardProps) {
  const [hovered, setHovered] = useState(false);

  return (
    <div className="relative flex flex-col items-center">
      {/* Tooltip */}
      <AnimatePresence>
        {hovered && label && (
          <motion.div
            initial={{ opacity: 0, y: 10, scale: 0.95 }}
            animate={{ opacity: 1, y: -52, scale: 1 }}
            exit={{ opacity: 0, y: 10, scale: 0.95 }}
            transition={{ duration: 0.15, ease: "easeOut" }}
            className="absolute z-50 px-2.5 py-1 rounded-md bg-zinc-900 border border-white/10 text-white text-[10px] font-semibold uppercase tracking-[0.08em] whitespace-nowrap shadow-lg pointer-events-none"
          >
            {label}
          </motion.div>
        )}
      </AnimatePresence>

      {/* Card Wrapper with Scale & Spring animation */}
      <motion.div
        onHoverStart={() => setHovered(true)}
        onHoverEnd={() => setHovered(false)}
        whileHover={{ scale: 1.18, y: -8 }}
        whileTap={{ scale: 0.95 }}
        transition={{ type: "spring", stiffness: 400, damping: 22 }}
        onClick={onClick}
        className="relative group cursor-pointer"
      >
        {children}
      </motion.div>

      {/* Active Indicator dot */}
      {active && (
        <motion.div
          layoutId="active-dock-dot"
          className="absolute -bottom-1.5 w-1.5 h-1.5 rounded-full bg-cyanx"
          transition={{ type: "spring", stiffness: 300, damping: 20 }}
          style={{
            boxShadow: "0 0 8px #00d9ff, 0 0 16px #00d9ff",
          }}
        />
      )}
    </div>
  );
}

interface DockCardInnerProps {
  src: string;
  id: string;
  children: React.ReactNode;
}

export function DockCardInner({ src, id, children }: DockCardInnerProps) {
  return (
    <div 
      className="w-14 h-14 rounded-full overflow-hidden relative flex items-center justify-center border shadow-lg group transition-all"
      style={{
        borderColor: "rgba(255, 255, 255, 0.12)",
        boxShadow: "0 4px 10px rgba(0,0,0,0.3), inset 0 1px 0 rgba(255,255,255,0.2)",
      }}
    >
      {/* Mesh Gradient Background */}
      <img
        src={src}
        alt=""
        className="absolute inset-0 w-full h-full object-cover select-none pointer-events-none group-hover:scale-115 transition-transform duration-300"
      />
      {/* Light sheen effect on hover */}
      <div className="absolute inset-0 bg-gradient-to-b from-white/20 via-transparent to-black/20 opacity-0 group-hover:opacity-100 transition-opacity duration-300 pointer-events-none" />
      {/* Icon Wrapper */}
      <div className="relative z-10 flex items-center justify-center transform group-hover:rotate-6 transition-transform duration-300">
        {children}
      </div>
    </div>
  );
}

export function DockDivider() {
  return <div className="h-9 w-[1px] bg-white/10 mx-1.5 self-center" />;
}
