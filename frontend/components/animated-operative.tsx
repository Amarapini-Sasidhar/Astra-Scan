"use client";

import React, { useEffect, useState, useRef } from "react";

interface AnimatedOperativeProps {
  mode: "standing" | "sitting";
  activeField?: string | null;
}

export function AnimatedOperative({ mode, activeField = null }: AnimatedOperativeProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [pulse, setPulse] = useState(0);
  const [blink, setBlink] = useState(false);
  const [mousePos, setMousePos] = useState({ x: 0, y: 0 });

  // 1. Idle breathing loop
  useEffect(() => {
    let animFrame: number;
    const startTime = Date.now();

    const animate = () => {
      const elapsed = (Date.now() - startTime) / 1000;
      setPulse(elapsed);
      animFrame = requestAnimationFrame(animate);
    };

    animate();
    return () => cancelAnimationFrame(animFrame);
  }, []);

  // 2. Random blink loop
  useEffect(() => {
    const triggerBlink = () => {
      setBlink(true);
      setTimeout(() => setBlink(false), 150);
      
      // Schedule next blink in 3 to 6 seconds
      const nextBlink = 3000 + Math.random() * 3000;
      blinkTimeout = setTimeout(triggerBlink, nextBlink);
    };

    let blinkTimeout = setTimeout(triggerBlink, 4000);
    return () => clearTimeout(blinkTimeout);
  }, []);

  // 3. Mouse position tracking for eye gaze when idle
  useEffect(() => {
    const handleMouseMove = (e: MouseEvent) => {
      if (activeField) return; // Ignore mouse when a field is focused
      if (!containerRef.current) return;
      
      const rect = containerRef.current.getBoundingClientRect();
      const headX = rect.left + rect.width / 2;
      const headY = rect.top + rect.height * 0.3; // Approx head Y
      
      const dx = e.clientX - headX;
      const dy = e.clientY - headY;
      const dist = Math.max(1, Math.sqrt(dx * dx + dy * dy));
      
      // Limit pupil displacement to max 7px
      const maxOffset = 7;
      setMousePos({
        x: (dx / dist) * maxOffset,
        y: (dy / dist) * maxOffset
      });
    };

    window.addEventListener("mousemove", handleMouseMove);
    return () => window.removeEventListener("mousemove", handleMouseMove);
  }, [activeField]);

  // Breathing offsets
  const breatheY = Math.sin(pulse * 2.5) * 3;
  const breatheAngle = Math.sin(pulse * 2.0) * 1;

  // Joint Angle Mapping based on activeField
  let shoulderAngle = 65; // Relaxed / Idle (pointing down-right)
  let elbowAngle = 20;
  let wristAngle = 10;
  let headAngle = breatheAngle;
  let pupilX = mousePos.x;
  let pupilY = mousePos.y;
  let laserActive = false;
  let laserAngle = 0; // Degrees to rotate the laser line relative to wrist

  if (activeField) {
    laserActive = true;
    switch (activeField) {
      case "email":
        shoulderAngle = -28;
        elbowAngle = -12;
        wristAngle = -8;
        headAngle = -5;
        pupilX = 7;
        pupilY = -3;
        laserAngle = -10;
        break;
      case "password":
        shoulderAngle = -5;
        elbowAngle = -6;
        wristAngle = -2;
        headAngle = 0;
        pupilX = 7;
        pupilY = 0;
        laserAngle = -2;
        break;
      case "confirmPassword":
        shoulderAngle = 12;
        elbowAngle = -8;
        wristAngle = 4;
        headAngle = 3;
        pupilX = 7;
        pupilY = 2;
        laserAngle = 5;
        break;
      case "terms":
      case "privacy":
        shoulderAngle = 30;
        elbowAngle = -15;
        wristAngle = 8;
        headAngle = 6;
        pupilX = 7;
        pupilY = 4;
        laserAngle = 12;
        break;
      case "submit":
        shoulderAngle = 45;
        elbowAngle = -22;
        wristAngle = 12;
        headAngle = 5;
        pupilX = 7;
        pupilY = 3;
        laserAngle = 18;
        break;
      default:
        // signup/login links at the bottom
        shoulderAngle = 58;
        elbowAngle = -20;
        wristAngle = 10;
        headAngle = 7;
        pupilX = 7;
        pupilY = 5;
        laserAngle = 22;
        break;
    }
  }

  // Handle sitting mode leg sways
  const legSway = mode === "sitting" ? Math.sin(pulse * 1.5) * 4 : 0;

  return (
    <div
      ref={containerRef}
      className="relative flex flex-col items-center justify-center w-full max-w-[320px] lg:max-w-[360px] xl:max-w-[400px] select-none pointer-events-none"
    >
      <svg
        viewBox="0 0 320 400"
        className="w-full h-auto drop-shadow-[0_0_20px_rgba(0,217,255,0.2)]"
        xmlns="http://www.w3.org/2000/svg"
      >
        <defs>
          {/* Cyber Metallic Gradients */}
          <linearGradient id="roboMetal" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#1E292B" />
            <stop offset="50%" stopColor="#10181A" />
            <stop offset="100%" stopColor="#0B1012" />
          </linearGradient>
          <linearGradient id="roboAccent" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#00d9ff" />
            <stop offset="100%" stopColor="#008bb3" />
          </linearGradient>
          <linearGradient id="coreGlow" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#ffb000" />
            <stop offset="50%" stopColor="#ff8a00" />
            <stop offset="100%" stopColor="#b35d00" />
          </linearGradient>
          <radialGradient id="eyeGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#ffffff" />
            <stop offset="40%" stopColor="#00f0ff" />
            <stop offset="100%" stopColor="#003554" />
          </radialGradient>
          <linearGradient id="laserBeam" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#ffffff" stopOpacity="1" />
            <stop offset="15%" stopColor="#00f0ff" stopOpacity="0.8" />
            <stop offset="70%" stopColor="#00d9ff" stopOpacity="0.3" />
            <stop offset="100%" stopColor="#00d9ff" stopOpacity="0" />
          </linearGradient>

          {/* Glowing Filters */}
          <filter id="neonGlow" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* 1. HOLOGRAPHIC DOCK PLATFORM */}
        <g transform="translate(160, 360)">
          {/* Base Rings */}
          <ellipse cx="0" cy="15" rx="70" ry="15" fill="none" stroke="#00d9ff" strokeWidth="1" strokeDasharray="5,5" opacity="0.4" />
          <ellipse cx="0" cy="15" rx="55" ry="12" fill="none" stroke="#00d9ff" strokeWidth="2" opacity="0.6" filter="url(#neonGlow)" />
          <ellipse cx="0" cy="15" rx="40" ry="9" fill="rgba(0, 217, 255, 0.15)" stroke="#ff8a00" strokeWidth="1" opacity="0.7" />
          
          {/* Vertical Light Columns */}
          <path d="M -40,15 L -45,-30 L 45,-30 L 40,15 Z" fill="url(#laserBeam)" opacity="0.08" transform="rotate(180)" />
        </g>

        {/* 2. SITTING BOX (Only in Sitting Mode) */}
        {mode === "sitting" && (
          <g transform="translate(160, 305)">
            {/* Cyber crate body */}
            <rect x="-45" y="0" width="90" height="60" rx="6" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="2" />
            {/* Crate Front Plate */}
            <rect x="-35" y="10" width="70" height="40" rx="3" fill="#080c0d" stroke="rgba(138, 162, 160, 0.18)" strokeWidth="1" />
            {/* Astra Scan Brand Symbol on crate */}
            <path d="M -10,35 L 0,15 L 10,35 Z" fill="none" stroke="#ff8a00" strokeWidth="2" filter="url(#neonGlow)" />
            <line x1="-5" y1="28" x2="5" y2="28" stroke="#ff8a00" strokeWidth="1.5" />
            {/* Corner decals */}
            <circle cx="-40" cy="5" r="2" fill="#00d9ff" />
            <circle cx="40" cy="5" r="2" fill="#00d9ff" />
          </g>
        )}

        {/* 3. ROBOT BODY GROUP (breathing offset applied here) */}
        <g transform={`translate(160, ${220 + breatheY}) rotate(${breatheAngle}, 0, 40)`}>
          
          {/* LEGS */}
          <g transform="translate(0, 70)">
            {/* Left Leg */}
            <g transform="translate(-25, 0)">
              {/* Thigh joint */}
              <circle cx="0" cy="0" r="10" fill="url(#roboMetal)" stroke="rgba(0,217,255,0.4)" strokeWidth="1" />
              {/* Thigh limb */}
              {mode === "standing" ? (
                <>
                  <rect x="-5" y="0" width="10" height="40" rx="5" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
                  {/* Knee */}
                  <circle cx="0" cy="40" r="8" fill="url(#roboMetal)" />
                  {/* Shin */}
                  <rect x="-4" y="40" width="8" height="35" rx="4" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
                  {/* Foot */}
                  <path d="M -12,75 L 8,75 L 4,68 L -8,68 Z" fill="#0b1012" stroke="#ff8a00" strokeWidth="1.5" />
                </>
              ) : (
                /* Sitting Legs (bent and dangling) */
                <g transform={`rotate(${15 + legSway})`}>
                  <rect x="-5" y="0" width="10" height="35" rx="5" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
                  <circle cx="0" cy="35" r="7" fill="url(#roboMetal)" />
                  <g transform="translate(0, 35) rotate(70)">
                    <rect x="-4" y="0" width="8" height="35" rx="4" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
                    <path d="M -10,35 L 6,35 L 2,28 L -6,28 Z" fill="#0b1012" stroke="#ff8a00" strokeWidth="1.5" />
                  </g>
                </g>
              )}
            </g>

            {/* Right Leg */}
            <g transform="translate(25, 0)">
              {/* Thigh joint */}
              <circle cx="0" cy="0" r="10" fill="url(#roboMetal)" stroke="rgba(0,217,255,0.4)" strokeWidth="1" />
              {/* Thigh limb */}
              {mode === "standing" ? (
                <>
                  <rect x="-5" y="0" width="10" height="40" rx="5" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
                  {/* Knee */}
                  <circle cx="0" cy="40" r="8" fill="url(#roboMetal)" />
                  {/* Shin */}
                  <rect x="-4" y="40" width="8" height="35" rx="4" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
                  {/* Foot */}
                  <path d="M -8,75 L 12,75 L 8,68 L -4,68 Z" fill="#0b1012" stroke="#ff8a00" strokeWidth="1.5" />
                </>
              ) : (
                /* Sitting Legs */
                <g transform={`rotate(${10 - legSway})`}>
                  <rect x="-5" y="0" width="10" height="35" rx="5" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
                  <circle cx="0" cy="35" r="7" fill="url(#roboMetal)" />
                  <g transform="translate(0, 35) rotate(75)">
                    <rect x="-4" y="0" width="8" height="35" rx="4" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
                    <path d="M -8,35 L 8,35 L 4,28 L -4,28 Z" fill="#0b1012" stroke="#ff8a00" strokeWidth="1.5" />
                  </g>
                </g>
              )}
            </g>
          </g>

          {/* TORSO / BODY */}
          <g transform="translate(0, 0)">
            {/* Core Body Shell */}
            <rect x="-40" y="-35" width="80" height="110" rx="22" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="2.5" />
            
            {/* Panel Lines */}
            <path d="M -30,-20 L -30,5 M -30,20 L -30,55" fill="none" stroke="rgba(0,217,255,0.3)" strokeWidth="1.5" />
            <path d="M 30,-20 L 30,5 M 30,20 L 30,55" fill="none" stroke="rgba(0,217,255,0.3)" strokeWidth="1.5" />
            
            {/* Torso Shoulder Collars */}
            <rect x="-50" y="-20" width="15" height="20" rx="4" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1" />
            <rect x="35" y="-20" width="15" height="20" rx="4" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1" />

            {/* Glowing Chest Reactor Core */}
            <g transform="translate(0, 15)">
              <circle cx="0" cy="0" r="28" fill="#05080a" stroke="rgba(0,217,255,0.2)" strokeWidth="2" />
              <circle cx="0" cy="0" r="22" fill="url(#coreGlow)" filter="url(#neonGlow)" />
              {/* Spinning turbine grid inside core */}
              <g style={{ transformOrigin: "0px 0px", animation: "spin-clockwise 3s linear infinite" }}>
                <circle cx="0" cy="0" r="18" fill="none" stroke="#000" strokeWidth="2.5" strokeDasharray="8,6" />
                <line x1="-15" y1="0" x2="15" y2="0" stroke="#000" strokeWidth="2" />
                <line x1="0" y1="-15" x2="0" y2="15" stroke="#000" strokeWidth="2" />
              </g>
              {/* Core Lens Ring */}
              <circle cx="0" cy="0" r="12" fill="none" stroke="#ffffff" strokeWidth="1" opacity="0.7" />
            </g>
          </g>

          {/* LEFT ARM (Typing / Holographic screen) */}
          <g transform="translate(-45, -10)">
            {/* Shoulder */}
            <circle cx="0" cy="0" r="8" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1" />
            {/* Arm segment (relaxed, holding pad) */}
            <g transform="rotate(-30)">
              <rect x="-12" y="0" width="10" height="40" rx="4" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
              <circle cx="-7" cy="40" r="6" fill="url(#roboMetal)" />
              <g transform="translate(-7, 40) rotate(-60)">
                <rect x="-4" y="0" width="8" height="35" rx="3" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
                {/* Left hand claw */}
                <circle cx="0" cy="35" r="5" fill="#ff8a00" />
                
                {/* Floating HUD data pad */}
                <g transform="translate(-10, 48)">
                  <rect x="-15" y="-12" width="30" height="24" rx="3" fill="rgba(0, 217, 255, 0.15)" stroke="#00d9ff" strokeWidth="1" filter="url(#neonGlow)" />
                  {/* Mini data line patterns */}
                  <line x1="-10" y1="-5" x2="10" y2="-5" stroke="#00d9ff" strokeWidth="1" />
                  <line x1="-10" y1="0" x2="5" y2="0" stroke="#00d9ff" strokeWidth="1" />
                  <circle cx="10" cy="5" r="2" fill="#ff8a00" />
                </g>
              </g>
            </g>
          </g>

          {/* RIGHT ARM (RIGGED POINTING ARM) */}
          <g transform="translate(45, -10)">
            {/* Shoulder joint */}
            <circle cx="0" cy="0" r="8" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
            
            {/* Upper Arm Group */}
            <g transform={`rotate(${shoulderAngle})`} style={{ transition: "transform 400ms cubic-bezier(0.25, 0.8, 0.25, 1)" }}>
              <rect x="-5" y="0" width="10" height="45" rx="4" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
              
              {/* Elbow Joint */}
              <circle cx="0" cy="45" r="6" fill="url(#roboMetal)" stroke="rgba(0,217,255,0.4)" strokeWidth="1" />
              
              {/* Forearm Group */}
              <g transform="translate(0, 45) rotate(-20)" style={{ transform: `translate(0px, 45px) rotate(${elbowAngle}deg)`, transition: "transform 400ms cubic-bezier(0.25, 0.8, 0.25, 1)" }}>
                <rect x="-4" y="0" width="8" height="40" rx="3" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1.5" />
                
                {/* Wrist Joint */}
                <circle cx="0" cy="40" r="5" fill="url(#roboMetal)" />
                
                {/* Hand / Claw Group */}
                <g transform="translate(0, 40)" style={{ transform: `translate(0px, 40px) rotate(${wristAngle}deg)`, transition: "transform 400ms cubic-bezier(0.25, 0.8, 0.25, 1)" }}>
                  {/* Main hand block */}
                  <path d="M -5,0 L 5,0 L 4,8 L -4,8 Z" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1" />
                  
                  {/* Pointing index finger */}
                  <path d="M 2,8 L 2,24 L 0,24 L 0,8 Z" fill="#ff8a00" stroke="#ff8a00" strokeWidth="0.5" />
                  {/* Knuckles/Claws curled */}
                  <path d="M -3,8 C -3,14 -1,14 -1,8" fill="none" stroke="#00d9ff" strokeWidth="1.5" />
                  <path d="M -1,8 C -1,12 1,12 1,8" fill="none" stroke="#00d9ff" strokeWidth="1.5" />
                  
                  {/* Wrist emitter core */}
                  <circle cx="0" cy="2" r="2.5" fill="#00f0ff" filter="url(#neonGlow)" />

                  {/* ACTIVE HOLOGRAPHIC TARGET BEAM (Projects right from fingertip) */}
                  {laserActive && (
                    <g transform={`translate(1, 24) rotate(${laserAngle})`}>
                      {/* Laser pointer glow line extending far right */}
                      <line x1="0" y1="0" x2="450" y2="0" stroke="url(#laserBeam)" strokeWidth="3" filter="url(#neonGlow)" />
                      {/* Emitter flare */}
                      <circle cx="0" cy="0" r="5" fill="#ffffff" filter="url(#neonGlow)" className="animate-pulse" />
                      {/* Floating laser particle trail */}
                      <circle cx="100" cy={Math.sin(pulse * 8) * 3} r="1.5" fill="#ffffff" opacity="0.8" />
                      <circle cx="200" cy={Math.sin(pulse * 6) * -2} r="2" fill="#00f0ff" opacity="0.6" />
                      <circle cx="300" cy={Math.sin(pulse * 9) * 4} r="1" fill="#ffffff" opacity="0.7" />
                    </g>
                  )}
                </g>
              </g>
            </g>
          </g>

          {/* NECK */}
          <rect x="-8" y="-45" width="16" height="15" rx="3" fill="#10181A" stroke="rgba(0,217,255,0.4)" strokeWidth="1" />
          <line x1="-5" y1="-41" x2="5" y2="-41" stroke="#00d9ff" strokeWidth="1.5" />

          {/* HEAD GROUP (Breathing tilt / Form tracking rotations) */}
          <g transform={`translate(0, -42) rotate(${headAngle})`} style={{ transition: "transform 400ms cubic-bezier(0.25, 0.8, 0.25, 1)" }}>
            
            {/* Ears / Side Bolts */}
            <rect x="-65" y="-35" width="10" height="25" rx="3" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1" />
            <rect x="55" y="-35" width="10" height="25" rx="3" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="1" />
            <circle cx="-60" cy="-22" r="3" fill="#ff8a00" filter="url(#neonGlow)" />
            <circle cx="60" cy="-22" r="3" fill="#ff8a00" filter="url(#neonGlow)" />

            {/* Main Head Box */}
            <rect x="-56" y="-60" width="112" height="85" rx="20" fill="url(#roboMetal)" stroke="#00d9ff" strokeWidth="2.5" />
            
            {/* Screen Face Plate */}
            <rect x="-44" y="-50" width="88" height="65" rx="14" fill="#06090a" stroke="rgba(255,138,0,0.25)" strokeWidth="1.5" />
            
            {/* Antenna */}
            <line x1="0" y1="-60" x2="0" y2="-85" stroke="#00d9ff" strokeWidth="2.5" />
            <line x1="-6" y1="-72" x2="6" y2="-72" stroke="#00d9ff" strokeWidth="1.5" />
            {/* Glowing Antenna Bulb */}
            <circle
              cx="0"
              cy="-85"
              r="7"
              fill="url(#coreGlow)"
              filter="url(#neonGlow)"
              style={{
                opacity: 0.7 + Math.sin(pulse * 4.5) * 0.3
              }}
            />

            {/* CUTE SCREEN EYES (Large Oval LED style) */}
            <g transform="translate(0, -18)">
              {/* Left Eye Screen */}
              <ellipse cx="-22" cy="0" rx="16" ry="18" fill="#0f191c" stroke="rgba(0,217,255,0.1)" strokeWidth="1" />
              {/* Right Eye Screen */}
              <ellipse cx="22" cy="0" rx="16" ry="18" fill="#0f191c" stroke="rgba(0,217,255,0.1)" strokeWidth="1" />

              {/* Glowing Iris & Pupil */}
              {!blink ? (
                <>
                  {/* Left Pupil */}
                  <g transform={`translate(${pupilX - 22}, ${pupilY})`} style={{ transition: "transform 250ms ease-out" }}>
                    <ellipse cx="0" cy="0" rx="10" ry="12" fill="url(#eyeGlow)" filter="url(#neonGlow)" />
                    <circle cx="-2" cy="-3" r="2.5" fill="#ffffff" />
                  </g>
                  {/* Right Pupil */}
                  <g transform={`translate(${pupilX + 22}, ${pupilY})`} style={{ transition: "transform 250ms ease-out" }}>
                    <ellipse cx="0" cy="0" rx="10" ry="12" fill="url(#eyeGlow)" filter="url(#neonGlow)" />
                    <circle cx="-2" cy="-3" r="2.5" fill="#ffffff" />
                  </g>
                </>
              ) : (
                /* Blink State */
                <>
                  <line x1="-34" y1="0" x2="-10" y2="0" stroke="#00f0ff" strokeWidth="3" strokeLinecap="round" filter="url(#neonGlow)" />
                  <line x1="10" y1="0" x2="34" y2="0" stroke="#00f0ff" strokeWidth="3" strokeLinecap="round" filter="url(#neonGlow)" />
                </>
              )}
            </g>

            {/* Glowing Mouth display */}
            <g transform="translate(0, 5)">
              {activeField ? (
                /* Concentrated mouth */
                <path
                  d={`M -12,${Math.sin(pulse * 15) * 1} L -6,${Math.sin(pulse * 15 + 1) * -1} L 0,${Math.sin(pulse * 15 + 2) * 1} L 6,${Math.sin(pulse * 15 + 3) * -1} L 12,${Math.sin(pulse * 15 + 4) * 1}`}
                  fill="none"
                  stroke="#00d9ff"
                  strokeWidth="2"
                  strokeLinecap="round"
                />
              ) : (
                /* Smiling mouth */
                <path
                  d="M -8,-2 Q 0,4 8,-2"
                  fill="none"
                  stroke="#ff8a00"
                  strokeWidth="2"
                  strokeLinecap="round"
                  filter="url(#neonGlow)"
                />
              )}
            </g>
            
          </g>
        </g>
      </svg>

      {/* Floating Telemetry Stats beside Robot */}
      <div className="absolute right-0 top-10 font-mono text-[9px] text-[#AEB8B6] bg-black/50 border border-line/20 rounded px-2.5 py-1.5 leading-relaxed z-30 shadow-[0_4px_12px_rgba(0,0,0,0.4)] backdrop-blur-sm">
        <div>SYS_ID: <span className="text-cyanx">ASTRA_SEC_R1</span></div>
        <div>ENERGY: <span className="text-cyanx">{Math.min(100, Math.floor(98 + Math.sin(pulse) * 2))}%</span></div>
      </div>

      <div className="absolute left-0 bottom-12 font-mono text-[9px] text-[#AEB8B6] bg-black/50 border border-line/20 rounded px-2.5 py-1.5 leading-relaxed z-30 shadow-[0_4px_12px_rgba(0,0,0,0.4)] backdrop-blur-sm">
        <div>CORE_TEMP: <span className="text-amberx">{parseFloat((38.2 + Math.sin(pulse * 0.5) * 0.5).toFixed(1))}°C</span></div>
        <div>TARGET: <span className="text-cyanx">{activeField ? activeField.toUpperCase() : "SEEKING..."}</span></div>
      </div>
    </div>
  );
}
