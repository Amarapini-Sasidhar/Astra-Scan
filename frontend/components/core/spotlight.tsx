"use client";

import React, { useEffect, useRef } from "react";
import { motion, useMotionValue, useSpring, SpringOptions } from "framer-motion";
import { cn } from "@/lib/utils";

interface SpotlightProps {
  className?: string;
  size?: number;
  springOptions?: SpringOptions;
}

export function Spotlight({
  className,
  size = 64,
  springOptions = { bounce: 0.3, duration: 0.1 },
}: SpotlightProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  
  // Start offscreen to prevent any flash of content at the top-left on load
  const mouseX = useMotionValue(-size * 2);
  const mouseY = useMotionValue(-size * 2);

  const springX = useSpring(mouseX, springOptions);
  const springY = useSpring(mouseY, springOptions);

  useEffect(() => {
    if (!containerRef.current) return;
    const parent = containerRef.current.parentElement;
    if (!parent) return;

    // Track mouse position inside the parent container
    const handleMouseMove = (e: MouseEvent) => {
      const rect = parent.getBoundingClientRect();
      mouseX.set(e.clientX - rect.left - size / 2);
      mouseY.set(e.clientY - rect.top - size / 2);
    };

    // Hide the spotlight when mouse leaves the parent container
    const handleMouseLeave = () => {
      mouseX.set(-size * 2);
      mouseY.set(-size * 2);
    };

    parent.addEventListener("mousemove", handleMouseMove);
    parent.addEventListener("mouseleave", handleMouseLeave);
    
    return () => {
      parent.removeEventListener("mousemove", handleMouseMove);
      parent.removeEventListener("mouseleave", handleMouseLeave);
    };
  }, [mouseX, mouseY, size]);

  return (
    <motion.div
      ref={containerRef}
      className={cn(
        "pointer-events-none absolute rounded-full mix-blend-screen opacity-0 transition-opacity duration-300 group-hover:opacity-100 z-0",
        className
      )}
      style={{
        width: size,
        height: size,
        x: springX,
        y: springY,
      }}
    />
  );
}
