"use client";

import React, { useEffect, useState } from "react";
import { Eye, ShieldAlert, Crosshair } from "lucide-react";

interface ScanDroneProps {
  activeField: string | null;
  mode: "login" | "signup" | "forgot";
}

export function ScanDrone({ activeField, mode }: ScanDroneProps) {
  const [position, setPosition] = useState({ left: "0%", top: "45%" });
  const [isScanning, setIsScanning] = useState(false);

  // Coordinate mapping for drone flight paths based on active input fields
  useEffect(() => {
    // Desktop coordinates (lg screen size)
    const getCoordinates = () => {
      if (!activeField) {
        // Idle state: Hovering near the mascot on the left
        return { left: "12%", top: "42%" };
      }

      setIsScanning(true);
      const timer = setTimeout(() => setIsScanning(false), 600);

      if (mode === "login") {
        switch (activeField) {
          case "email":
            return { left: "54%", top: "34%" };
          case "password":
            return { left: "54%", top: "49%" };
          case "submit":
            return { left: "54%", top: "66%" };
          case "signup":
            return { left: "54%", top: "79%" };
          default:
            return { left: "12%", top: "42%" };
        }
      } else if (mode === "signup") {
        switch (activeField) {
          case "email":
            return { left: "54%", top: "31%" };
          case "password":
            return { left: "54%", top: "44%" };
          case "confirmPassword":
            return { left: "54%", top: "56%" };
          case "terms":
            return { left: "54%", top: "67%" };
          case "privacy":
            return { left: "54%", top: "72%" };
          case "submit":
            return { left: "54%", top: "82%" };
          case "login":
            return { left: "54%", top: "90%" };
          default:
            return { left: "12%", top: "42%" };
        }
      } else {
        // forgot password mode
        switch (activeField) {
          case "email":
            return { left: "54%", top: "38%" };
          case "submit":
            return { left: "54%", top: "52%" };
          case "login":
            return { left: "54%", top: "68%" };
          default:
            return { left: "12%", top: "42%" };
        }
      }
    };

    setPosition(getCoordinates());
  }, [activeField, mode]);

  return (
    <div
      className="absolute z-40 hidden lg:flex flex-col items-center justify-center pointer-events-none"
      style={{
        left: position.left,
        top: position.top,
        transition: "left 500ms cubic-bezier(0.25, 0.8, 0.25, 1), top 500ms cubic-bezier(0.25, 0.8, 0.25, 1)",
      }}
    >
      {/* Target Seeker Drone Visual Body */}
      <div className="relative flex items-center justify-center w-10 h-10">
        {/* Outer Pulsing Glow */}
        <div className={`absolute w-full h-full rounded-full border border-cyanx/40 bg-cyanx/5 flex items-center justify-center ${isScanning ? "animate-ping" : "animate-pulse"}`}>
          <Crosshair size={18} className="text-cyanx" />
        </div>

        {/* Tactical scanning beam projected down */}
        {activeField && (
          <div className="absolute top-8 w-16 h-[2px] bg-cyanx shadow-[0_0_8px_rgba(0,217,255,0.8)] animate-pulse" />
        )}
      </div>

      {/* Floating HUD status above drone */}
      <div className="mt-1 font-mono text-[7px] text-cyanx bg-black/80 border border-cyanx/30 px-1.5 py-0.5 rounded uppercase tracking-widest whitespace-nowrap shadow-[0_0_8px_rgba(0,217,255,0.2)]">
        {activeField ? `SCANNING_${activeField}` : "SEEKER_IDLE"}
      </div>
    </div>
  );
}
