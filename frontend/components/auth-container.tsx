"use client";

import React, { useState, useEffect, useRef } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Shield, Eye, EyeOff, Loader2, ArrowRight, ArrowLeft, BookOpen, Check, ScrollText } from "lucide-react";
import { motion, AnimatePresence } from "framer-motion";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Spotlight } from "./core/spotlight";

interface AuthContainerProps {
  initialMode: "login" | "signup" | "forgot" | "reset";
}

// 1. FLOATING NEON PARTICLES BACKGROUND COMPONENT
function FloatingParticles() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let animationFrameId: number;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const particles: Array<{
      x: number;
      y: number;
      size: number;
      speed: number;
      opacity: number;
      color: string;
    }> = [];

    // Create particles (cyan and amber)
    const count = 75;
    for (let i = 0; i < count; i++) {
      particles.push({
        x: Math.random() * width,
        y: Math.random() * height + height, // start offscreen bottom
        size: Math.random() * 3.5 + 0.8,
        speed: Math.random() * 0.8 + 0.2,
        opacity: Math.random() * 0.7 + 0.25,
        color: Math.random() > 0.5 ? "rgba(0, 217, 255, " : "rgba(255, 138, 0, ",
      });
    }

    const resize = () => {
      if (!canvas) return;
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };
    window.addEventListener("resize", resize);

    const render = () => {
      ctx.clearRect(0, 0, width, height);

      particles.forEach((p) => {
        p.y -= p.speed;
        if (p.y < -10) {
          p.y = height + 10;
          p.x = Math.random() * width;
        }

        ctx.beginPath();
        ctx.arc(p.x, p.y, p.size, 0, Math.PI * 2);
        ctx.fillStyle = p.color + p.opacity + ")";
        ctx.shadowBlur = 10;
        ctx.shadowColor = p.color.includes("255, 138") ? "#ff8a00" : "#00d9ff";
        ctx.fill();
      });

      ctx.shadowBlur = 0; // reset
      animationFrameId = requestAnimationFrame(render);
    };

    render();

    return () => {
      window.removeEventListener("resize", resize);
      cancelAnimationFrame(animationFrameId);
    };
  }, []);

  return <canvas ref={canvasRef} className="absolute inset-0 pointer-events-none z-0 opacity-65" />;
}

export function AuthContainer({ initialMode }: AuthContainerProps) {
  const router = useRouter();
  const [mode, setMode] = useState<"login" | "signup" | "forgot" | "reset" | "otp_reset">(initialMode);
  const [focusedField, setFocusedField] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState(false);
  const [flipCount, setFlipCount] = useState(0);

  // Form Fields state
  const [email, setEmail] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  // Agreements state
  const [termsAccepted, setTermsAccepted] = useState(false);
  const [privacyAccepted, setPrivacyAccepted] = useState(false);
  const [showTermsModal, setShowTermsModal] = useState(false);
  const [showPrivacyModal, setShowPrivacyModal] = useState(false);
  const [termsScrollCompleted, setTermsScrollCompleted] = useState(false);
  const [privacyScrollCompleted, setPrivacyScrollCompleted] = useState(false);

  const termsContainerRef = useRef<HTMLDivElement>(null);
  const privacyContainerRef = useRef<HTMLDivElement>(null);

  const [legalDocs, setLegalDocs] = useState<{terms_title: string, terms: string, privacy_title: string, privacy: string} | null>(null);

  useEffect(() => {
    fetch("/api/legal")
      .then(r => r.json())
      .then(setLegalDocs)
      .catch(() => {});
  }, []);

  // Auto-close window upon reset success
  useEffect(() => {
    // If we mount the password reset view, aggressively wipe any existing sessions
    // to guarantee the browser cannot be used to navigate the app.
    if (mode === "reset" && typeof window !== "undefined") {
      sessionStorage.removeItem("authenticated");
      sessionStorage.removeItem("authenticated_email");
      fetch("/api/auth/logout", { method: "POST" }).catch(() => {});
    }

    if (mode === "reset" && success) {
      const timer = setTimeout(() => {
        try { window.close(); } catch(e) {}
        window.location.replace("about:blank");
      }, 3000);
      return () => clearTimeout(timer);
    }
  }, [mode, success]);

  // Update browser URL state when changing mode
  const transitionTo = (newMode: "login" | "signup" | "forgot" | "reset") => {
    setFlipCount((prev) => prev + 1);
    setMode(newMode);
    setError("");
    setSuccess(false);
    
    // Sync browser URL without reloading
    const pathMap = {
      login: "/auth/login",
      signup: "/auth/signup",
      forgot: "/auth/forgot-password",
      reset: "/auth/reset-password",
    };
    window.history.pushState(null, "", pathMap[newMode]);
  };

  // Handle forms submit
  const handleResend = async () => {
    setLoading(true);
    setError("");
    try {
      const res = await fetch("/api/auth/resend", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      });
      if (!res.ok) throw new Error(await res.text());
      setLoading(false);
      alert("Verification email resent successfully! Please check your inbox.");
    } catch (err: any) {
      setLoading(false);
      try {
        const detail = JSON.parse(err.message).detail;
        setError(detail);
      } catch {
        setError(err.message || "Failed to resend email");
      }
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");

    if (mode === "login") {
      if (!email || !password) {
        setError("Credentials required: Please enter both email and password.");
        return;
      }
      setLoading(true);
      try {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, password }),
        });
        if (!res.ok) throw new Error(await res.text());
        const data = await res.json();
        if (typeof window !== "undefined") {
          sessionStorage.setItem("authenticated", "true");
          sessionStorage.setItem("authenticated_email", data.user.email);
        }
        setLoading(false);
        router.push("/");
      } catch (err: any) {
        setLoading(false);
        try {
          const detail = JSON.parse(err.message).detail;
          setError(detail);
        } catch {
          setError(err.message || "Login failed");
        }
      }
    } else if (mode === "signup") {
      if (!email || !password || !confirmPassword) {
        setError("Input violation: All credentials fields are required.");
        return;
      }
      if (password !== confirmPassword) {
        setError("Passphrase mismatch: Confirm password must match password.");
        return;
      }
      if (!termsAccepted || !privacyAccepted) {
        setError("Legal block: You must review and agree to terms and privacy policies.");
        return;
      }
      setLoading(true);
      try {
        const res = await fetch("/api/auth/signup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, password }),
        });
        if (!res.ok) throw new Error(await res.text());
        const data = await res.json();
        setLoading(false);
        if (data.verified && data.access_token) {
          if (typeof window !== "undefined") {
            sessionStorage.setItem("authenticated", "true");
            if (data.user && data.user.email) {
              sessionStorage.setItem("authenticated_email", data.user.email);
            }
          }
          router.push("/");
        } else {
          setSuccess(true);
        }
      } catch (err: any) {
        setLoading(false);
        try {
          const detail = JSON.parse(err.message).detail;
          setError(detail);
        } catch {
          setError(err.message || "Signup failed");
        }
      }
    } else if (mode === "forgot") {
      if (!email) {
        setError("Please enter your registered email address.");
        return;
      }
      setLoading(true);
      try {
        const res = await fetch("/api/auth/forgot-password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email }),
        });
        if (!res.ok) throw new Error(await res.text());
        setLoading(false);
        setMode("otp_reset");
        setError("");
        setSuccess(false);
      } catch (err: any) {
        setLoading(false);
        try {
          const detail = JSON.parse(err.message).detail;
          setError(detail);
        } catch {
          setError(err.message || "Password reset request failed");
        }
      }
    } else if (mode === "otp_reset") {
      if (!otpCode || !password || !confirmPassword) {
        setError("All fields are required.");
        return;
      }
      if (password !== confirmPassword) {
        setError("Passphrase mismatch: Confirm password must match password.");
        return;
      }
      if (otpCode.length !== 8) {
        setError("Please enter the 8-digit secure verification code.");
        return;
      }
      setLoading(true);
      try {
        const res = await fetch("/api/auth/reset-password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, token: otpCode, password }),
        });
        if (!res.ok) throw new Error(await res.text());
        setLoading(false);
        setSuccess(true);
      } catch (err: any) {
        setLoading(false);
        try {
          const detail = JSON.parse(err.message).detail;
          setError(detail);
        } catch {
          setError(err.message || "Password update failed");
        }
      }
    } else if (mode === "reset") {
      if (!password || !confirmPassword) {
        setError("Both new passphrase and confirmation are required.");
        return;
      }
      if (password !== confirmPassword) {
        setError("Passphrase mismatch: Confirm password must match password.");
        return;
      }
      setLoading(true);
      try {
        const params = new URLSearchParams(window.location.search);
        const token = params.get("token") || "";
        if (!token) {
          throw new Error("Reset token is missing from the URL link.");
        }
        const res = await fetch("/api/auth/reset-password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token, password }),
        });
        if (!res.ok) throw new Error(await res.text());
        setLoading(false);
        setSuccess(true);
      } catch (err: any) {
        setLoading(false);
        try {
          const detail = JSON.parse(err.message).detail;
          setError(detail);
        } catch {
          setError(err.message || "Password reset failed");
        }
      }
    }
  };

  // Monitor Scroll for Modals
  const handleScroll = (type: "terms" | "privacy") => {
    const container = type === "terms" ? termsContainerRef.current : privacyContainerRef.current;
    if (container) {
      const isAtBottom = container.scrollHeight - container.scrollTop <= container.clientHeight + 4;
      if (isAtBottom) {
        if (type === "terms") setTermsScrollCompleted(true);
        else setPrivacyScrollCompleted(true);
      }
    }
  };

  // Open modals reset
  useEffect(() => {
    if (showTermsModal) {
      setTermsScrollCompleted(false);
      setTimeout(() => {
        const container = termsContainerRef.current;
        if (container && container.scrollHeight <= container.clientHeight) {
          setTermsScrollCompleted(true);
        }
      }, 100);
    }
  }, [showTermsModal]);

  useEffect(() => {
    if (showPrivacyModal) {
      setPrivacyScrollCompleted(false);
      setTimeout(() => {
        const container = privacyContainerRef.current;
        if (container && container.scrollHeight <= container.clientHeight) {
          setPrivacyScrollCompleted(true);
        }
      }, 100);
    }
  }, [showPrivacyModal]);

  return (
    <div className="relative h-screen w-screen flex items-center justify-center p-4 overflow-hidden bg-bg select-none font-sans">
      {/* Canvas Particle Background */}
      <FloatingParticles />

      {/* Main centered card layout */}
      <div className="relative z-10 flex items-center justify-center w-full max-w-md px-4 my-auto">
        
        {/* Dynamic morphing card */}
        <div className="w-full relative z-10 perspective-1000">
          
          <motion.div
            key={flipCount}
            initial={{ rotateY: -90, opacity: 0, scale: 0.95 }}
            animate={{ rotateY: 0, opacity: 1, scale: 1 }}
            transition={{ duration: 0.5, ease: "easeOut" }}
            className="w-full"
            style={{ transformStyle: "preserve-3d" }}
          >
            {/* Morphing height card wrapper */}
            <motion.div layout className="cyber-card overflow-hidden group">
              <Spotlight
                className={(mode === "forgot" || mode === "reset") ? "bg-amberx/30 blur-lg" : "bg-cyanx/30 blur-lg"}
                size={135}
                springOptions={{
                  bounce: 0.3,
                  duration: 0.1,
                }}
              />
              
              {/* CYBER SHIELD CURVE HEADER ACCENT (inspired by video) */}
              <div className="absolute top-0 inset-x-0 h-10 pointer-events-none overflow-hidden z-20">
                <svg viewBox="0 0 400 40" className="w-full h-full fill-none">
                  {/* Glowing gradient curved border */}
                  <path d="M 0,0 Q 200,28 400,0 L 400,2 L 200,30 L 0,2 Z" fill="url(#headerGlow)" />
                  <defs>
                    <linearGradient id="headerGlow" x1="0" y1="0" x2="1" y2="0">
                      <stop offset="0%" stopColor="#00d9ff" stopOpacity="0.2" />
                      <stop offset="50%" stopColor="#ff8a00" stopOpacity="0.8" />
                      <stop offset="100%" stopColor="#00d9ff" stopOpacity="0.2" />
                    </linearGradient>
                  </defs>
                </svg>
              </div>

              <div className="cyber-card-content p-6 md:p-8 relative">
                
                {/* LOGO */}
                <div className="flex flex-col items-center justify-center mb-5 mt-2">
                  <img
                    src="/brand/astra-scan.png"
                    alt="ASTRA SCAN"
                    className="brand-mark mb-2 max-w-[10rem] filter drop-shadow-[0_0_15px_rgba(0,217,255,0.3)]"
                  />
                  <p className="text-[10px] uppercase tracking-[0.25em] text-cyanx font-semibold flex items-center gap-1.5 mt-0.5">
                    <Shield size={10} className="animate-pulse" />
                    Secure Scanning Node
                  </p>
                </div>

                {/* ERROR PANEL */}
                {error && (
                  <motion.div
                    initial={{ opacity: 0, y: -10 }}
                    animate={{ opacity: 1, y: 0 }}
                    className="mb-4 p-3 rounded-lg border border-rosex/30 bg-rosex/10 text-xs text-[#FFC4B3] flex gap-2"
                  >
                    <span className="font-bold">ALERT:</span>
                    <span>{error}</span>
                  </motion.div>
                )}

                {/* DYNAMIC FORM VIEWS WITH HORIZONTAL SLIDE TRANSITIONS */}
                <AnimatePresence mode="wait">
                  {mode === "login" && (
                    <motion.div
                      key="login-form"
                      initial={{ x: 50, opacity: 0 }}
                      animate={{ x: 0, opacity: 1 }}
                      exit={{ x: -50, opacity: 0 }}
                      transition={{ duration: 0.25 }}
                    >
                      <h2 className="text-base font-bold text-center text-white mb-5 tracking-wide uppercase font-mono border-b border-line/30 pb-2.5">
                        Operative Login
                      </h2>

                      <form onSubmit={handleSubmit} className="space-y-4">
                        <div
                          onMouseEnter={() => setFocusedField("email")}
                          onFocus={() => setFocusedField("email")}
                          onMouseLeave={() => setFocusedField(null)}
                          onBlur={() => setFocusedField(null)}
                        >
                          <label htmlFor="login-email" className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1">
                            OPERATIVE EMAIL
                          </label>
                          <input
                            id="login-email"
                            type="email"
                            value={email}
                            onChange={(e) => setEmail(e.target.value)}
                            placeholder="agent@astra.local"
                            className="w-full h-10 px-3.5 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                            disabled={loading}
                          />
                        </div>

                        <div
                          onMouseEnter={() => setFocusedField("password")}
                          onFocus={() => setFocusedField("password")}
                          onMouseLeave={() => setFocusedField(null)}
                          onBlur={() => setFocusedField(null)}
                        >
                          <div className="flex justify-between items-center mb-1">
                            <label htmlFor="login-password" className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6]">
                              ACCESS PASSWORD
                            </label>
                            <button
                              type="button"
                              onClick={() => transitionTo("forgot")}
                              className="text-[9px] font-semibold uppercase tracking-[0.08em] text-[#AEB8B6] hover:text-cyanx transition-colors"
                            >
                              Forgot Password?
                            </button>
                          </div>
                          <div className="relative">
                            <input
                              id="login-password"
                              type={showPassword ? "text" : "password"}
                              value={password}
                              onChange={(e) => setPassword(e.target.value)}
                              placeholder="••••••••••••"
                              className="w-full h-10 pl-3.5 pr-10 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                              disabled={loading}
                            />
                            <button
                              type="button"
                              onClick={() => setShowPassword(!showPassword)}
                              className="absolute right-3 top-1/2 -translate-y-1/2 text-[#AEB8B6] hover:text-white transition-colors"
                              disabled={loading}
                            >
                              {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                            </button>
                          </div>
                        </div>

                        <Button
                          type="submit"
                          className="w-full h-11 mt-6 relative overflow-hidden flex items-center justify-center font-bold tracking-[0.15em] uppercase text-xs"
                          disabled={loading}
                          onMouseEnter={() => setFocusedField("submit")}
                          onMouseLeave={() => setFocusedField(null)}
                        >
                          {loading ? (
                            <>
                              <Loader2 size={16} className="animate-spin text-bg" />
                              Authenticating...
                            </>
                          ) : (
                            <>
                              Initiate Session
                              <ArrowRight size={14} className="ml-1" />
                            </>
                          )}
                        </Button>
                      </form>

                      <div
                        className="mt-6 pt-5 border-t border-line/45 text-center"
                        onMouseEnter={() => setFocusedField("submit")}
                        onMouseLeave={() => setFocusedField(null)}
                      >
                        <p className="text-xs text-[#AEB8B6]">
                          New Operative?{" "}
                          <button
                            onClick={() => transitionTo("signup")}
                            className="text-cyanx font-semibold hover:underline transition"
                          >
                            Create Account
                          </button>
                        </p>
                      </div>
                    </motion.div>
                  )}

                  {mode === "signup" && (
                    <motion.div
                      key="signup-form"
                      initial={{ x: 50, opacity: 0 }}
                      animate={{ x: 0, opacity: 1 }}
                      exit={{ x: -50, opacity: 0 }}
                      transition={{ duration: 0.25 }}
                    >
                      {!success ? (
                        <>
                          <h2 className="text-base font-bold text-center text-white mb-4 tracking-wide uppercase font-mono border-b border-line/30 pb-2.5">
                            Register Account
                          </h2>

                          <form onSubmit={handleSubmit} className="space-y-3">
                            <div
                              onMouseEnter={() => setFocusedField("email")}
                              onFocus={() => setFocusedField("email")}
                              onMouseLeave={() => setFocusedField(null)}
                              onBlur={() => setFocusedField(null)}
                            >
                              <label htmlFor="signup-email" className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1">
                                OPERATIVE EMAIL
                              </label>
                              <input
                                id="signup-email"
                                type="email"
                                value={email}
                                onChange={(e) => setEmail(e.target.value)}
                                placeholder="agent@astra.local"
                                className="w-full h-10 px-3.5 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                                disabled={loading}
                              />
                            </div>

                            <div
                              onMouseEnter={() => setFocusedField("password")}
                              onFocus={() => setFocusedField("password")}
                              onMouseLeave={() => setFocusedField(null)}
                              onBlur={() => setFocusedField(null)}
                            >
                              <label htmlFor="signup-password" className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1">
                                ACCESS PASSPHRASE
                              </label>
                              <div className="relative">
                                <input
                                  id="signup-password"
                                  type={showPassword ? "text" : "password"}
                                  value={password}
                                  onChange={(e) => setPassword(e.target.value)}
                                  placeholder="••••••••••••"
                                  className="w-full h-10 pl-3.5 pr-10 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                                  disabled={loading}
                                />
                                <button
                                  type="button"
                                  onClick={() => setShowPassword(!showPassword)}
                                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[#AEB8B6] hover:text-white transition-colors"
                                  disabled={loading}
                                >
                                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                                </button>
                              </div>
                            </div>

                            <div
                              onMouseEnter={() => setFocusedField("confirmPassword")}
                              onFocus={() => setFocusedField("confirmPassword")}
                              onMouseLeave={() => setFocusedField(null)}
                              onBlur={() => setFocusedField(null)}
                            >
                              <label htmlFor="signup-confirm" className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1">
                                CONFIRM PASSPHRASE
                              </label>
                              <div className="relative">
                                <input
                                  id="signup-confirm"
                                  type={showConfirmPassword ? "text" : "password"}
                                  value={confirmPassword}
                                  onChange={(e) => setConfirmPassword(e.target.value)}
                                  placeholder="••••••••••••"
                                  className="w-full h-10 pl-3.5 pr-10 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                                  disabled={loading}
                                />
                                <button
                                  type="button"
                                  onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[#AEB8B6] hover:text-white transition-colors"
                                  disabled={loading}
                                >
                                  {showConfirmPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                                </button>
                              </div>
                            </div>

                            {/* LEGAL CHECKBOXES */}
                            <div className="space-y-2.5 pt-2">
                              <div
                                className="flex items-start gap-2.5"
                                onMouseEnter={() => setFocusedField("terms")}
                                onMouseLeave={() => setFocusedField(null)}
                              >
                                <div className="flex items-center h-5">
                                  <input
                                    id="signup-terms-cb"
                                    type="checkbox"
                                    checked={termsAccepted}
                                    onClick={(e) => {
                                      e.preventDefault();
                                      setShowTermsModal(true);
                                    }}
                                    onChange={() => {}}
                                    className="w-4 h-4 bg-black/40 border border-line rounded text-cyanx focus:ring-cyanx/20 cursor-pointer"
                                    disabled={loading}
                                  />
                                </div>
                                <label htmlFor="signup-terms-cb" className="text-[11px] text-[#AEB8B6] leading-tight select-none">
                                  I accept the{" "}
                                  <button
                                    type="button"
                                    onClick={() => setShowTermsModal(true)}
                                    className="text-cyanx font-semibold hover:underline"
                                  >
                                    Terms & Conditions
                                  </button>
                                </label>
                              </div>

                              <div
                                className="flex items-start gap-2.5"
                                onMouseEnter={() => setFocusedField("privacy")}
                                onMouseLeave={() => setFocusedField(null)}
                              >
                                <div className="flex items-center h-5">
                                  <input
                                    id="signup-privacy-cb"
                                    type="checkbox"
                                    checked={privacyAccepted}
                                    onClick={(e) => {
                                      e.preventDefault();
                                      setShowPrivacyModal(true);
                                    }}
                                    onChange={() => {}}
                                    className="w-4 h-4 bg-black/40 border border-line rounded text-cyanx focus:ring-cyanx/20 cursor-pointer"
                                    disabled={loading}
                                  />
                                </div>
                                <label htmlFor="signup-privacy-cb" className="text-[11px] text-[#AEB8B6] leading-tight select-none">
                                  I accept the{" "}
                                  <button
                                    type="button"
                                    onClick={() => setShowPrivacyModal(true)}
                                    className="text-cyanx font-semibold hover:underline"
                                  >
                                    Privacy Policy
                                  </button>
                                </label>
                              </div>
                            </div>

                            <Button
                              type="submit"
                              className="w-full h-11 mt-4 relative overflow-hidden flex items-center justify-center font-bold tracking-[0.15em] uppercase text-xs disabled:bg-line/20 disabled:border-line/45"
                              disabled={loading || !termsAccepted || !privacyAccepted}
                              onMouseEnter={() => setFocusedField("submit")}
                              onMouseLeave={() => setFocusedField(null)}
                            >
                              {loading ? (
                                <>
                                  <Loader2 size={16} className="animate-spin text-bg" />
                                  Registering...
                                </>
                              ) : (
                                <>
                                  Create Account
                                  <ArrowRight size={14} className="ml-1" />
                                </>
                              )}
                            </Button>
                          </form>
                        </>
                      ) : (
                        /* SUCCESS VIEW */
                        <div
                          className="text-center space-y-4 py-2"
                          onMouseEnter={() => setFocusedField("submit")}
                          onMouseLeave={() => setFocusedField(null)}
                        >
                          <div className="mx-auto w-12 h-12 rounded-full border border-cyanx/30 bg-cyanx/10 flex items-center justify-center text-cyanx mb-3 shadow-[0_0_20px_rgba(0,217,255,0.15)]">
                            <Check size={24} />
                          </div>
                          <h2 className="text-lg font-bold text-white tracking-wide font-mono uppercase">
                            Operative Created
                          </h2>
                          <div className="text-xs text-[#AEB8B6] leading-relaxed max-w-sm mx-auto bg-black/30 border border-line/20 p-3.5 rounded-xl">
                            Your credentials have been securely provisioned. Please check your inbox at <span className="text-cyanx font-semibold break-all">{email}</span> to verify your account before logging in.
                          </div>
                          <button onClick={() => transitionTo("login")} className="w-full mb-3">
                            <Button className="w-full h-11 uppercase font-bold tracking-widest text-xs">
                              Proceed to Login
                            </Button>
                          </button>
                          <button onClick={handleResend} disabled={loading} className="w-full text-xs text-[#AEB8B6] hover:text-cyanx transition-colors">
                            {loading ? "Sending..." : "Didn't receive it? Resend Email"}
                          </button>
                        </div>
                      )}

                      <div
                        className="mt-6 pt-5 border-t border-line/45 text-center"
                        onMouseEnter={() => setFocusedField("submit")}
                        onMouseLeave={() => setFocusedField(null)}
                      >
                        <p className="text-xs text-[#AEB8B6]">
                          Already registered?{" "}
                          <button
                            onClick={() => transitionTo("login")}
                            className="text-cyanx font-semibold hover:underline transition"
                          >
                            Log In
                          </button>
                        </p>
                      </div>
                    </motion.div>
                  )}

                  {mode === "forgot" && (
                    <motion.div
                      key="forgot-form"
                      initial={{ x: 50, opacity: 0 }}
                      animate={{ x: 0, opacity: 1 }}
                      exit={{ x: -50, opacity: 0 }}
                      transition={{ duration: 0.25 }}
                    >
                      {!success ? (
                        <>
                          <h2 className="text-base font-bold text-center text-white mb-2 tracking-wide uppercase font-mono border-b border-line/30 pb-2.5">
                            Forgot Password
                          </h2>
                          <p className="text-xs text-[#AEB8B6] text-center mb-5 leading-relaxed">
                            Enter your registered operative email to receive password reset instructions.
                          </p>

                          <form onSubmit={handleSubmit} className="space-y-4">
                            <div
                              onMouseEnter={() => setFocusedField("email")}
                              onFocus={() => setFocusedField("email")}
                              onMouseLeave={() => setFocusedField(null)}
                              onBlur={() => setFocusedField(null)}
                            >
                              <label htmlFor="forgot-email" className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1.5">
                                OPERATIVE EMAIL
                              </label>
                              <input
                                id="forgot-email"
                                type="email"
                                value={email}
                                onChange={(e) => setEmail(e.target.value)}
                                placeholder="agent@astra.local"
                                className="w-full h-10 px-3.5 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                                disabled={loading}
                              />
                            </div>

                            <Button
                              type="submit"
                              className="w-full h-11 mt-4 relative overflow-hidden flex items-center justify-center font-bold tracking-[0.15em] uppercase text-xs"
                              disabled={loading}
                              onMouseEnter={() => setFocusedField("submit")}
                              onMouseLeave={() => setFocusedField(null)}
                            >
                              {loading ? (
                                <>
                                  <Loader2 size={16} className="animate-spin text-bg" />
                                  Broadcasting Reset...
                                </>
                              ) : (
                                "Reset Password"
                              )}
                            </Button>
                          </form>
                        </>
                      ) : (
                        /* FORGOT SUCCESS VIEW */
                        <div className="text-center space-y-4 py-2">
                          <div className="mx-auto w-12 h-12 rounded-full border border-cyanx/30 bg-cyanx/10 flex items-center justify-center text-cyanx mb-3 shadow-[0_0_20px_rgba(0,217,255,0.15)]">
                            <Check size={24} />
                          </div>
                          <h2 className="text-lg font-bold text-white tracking-wide font-mono uppercase">
                            Reset Signal Sent
                          </h2>
                          <div className="text-xs text-[#AEB8B6] leading-relaxed max-w-sm mx-auto bg-black/30 border border-line/20 p-3.5 rounded-xl">
                            Check your inbox at <span className="text-cyanx font-semibold break-all">{email}</span> for an 8-digit secure verification code.
                          </div>
                          <p className="text-[10px] text-[#AEB8B6] italic">
                            Reset signals expire in 15 minutes.
                          </p>
                        </div>
                      )}

                      <div className="mt-6 pt-5 border-t border-line/45 text-center">
                        <button
                          onClick={() => transitionTo("login")}
                          className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.12em] text-[#D1D8D7] hover:text-cyanx transition-colors font-mono"
                        >
                          <ArrowLeft size={14} />
                          Back to Log In
                        </button>
                      </div>
                    </motion.div>
                  )}

                  {mode === "otp_reset" && (
                    <motion.div
                      key="otp-reset"
                      initial={{ opacity: 0, x: 20 }}
                      animate={{ opacity: 1, x: 0 }}
                      exit={{ opacity: 0, x: -20 }}
                      transition={{ duration: 0.3 }}
                      className="mt-6"
                    >
                      <div className="text-center mb-6">
                        <h2 className="text-base font-black text-white tracking-[0.2em] uppercase font-mono drop-shadow-[0_0_8px_rgba(255,255,255,0.4)]">
                          Verify & Reset
                        </h2>
                      </div>

                      {!success ? (
                        <>
                          <div className="mb-4 text-xs text-center text-[#AEB8B6] bg-black/20 p-3 rounded border border-line/30">
                            A secure verification code was sent to <span className="text-cyanx">{email}</span>.
                          </div>
                          <form onSubmit={handleSubmit} className="space-y-4">
                            <div
                              onMouseEnter={() => setFocusedField("otp")}
                              onFocus={() => setFocusedField("otp")}
                              onMouseLeave={() => setFocusedField(null)}
                              onBlur={() => setFocusedField(null)}
                            >
                              <label htmlFor="otp-code" className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1">
                                SECURE VERIFICATION CODE
                              </label>
                              <input
                                id="otp-code"
                                type="text"
                                maxLength={8}
                                value={otpCode}
                                onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, ''))}
                                placeholder="--------"
                                className="w-full h-10 px-3.5 bg-black/40 border border-line rounded-lg text-center tracking-[0.5em] text-lg font-mono text-cyanx placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                                disabled={loading}
                              />
                            </div>

                            <div
                              onMouseEnter={() => setFocusedField("password")}
                              onFocus={() => setFocusedField("password")}
                              onMouseLeave={() => setFocusedField(null)}
                              onBlur={() => setFocusedField(null)}
                            >
                              <label htmlFor="otp-password" className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1">
                                NEW ACCESS PASSPHRASE
                              </label>
                              <div className="relative">
                                <input
                                  id="otp-password"
                                  type={showPassword ? "text" : "password"}
                                  value={password}
                                  onChange={(e) => setPassword(e.target.value)}
                                  placeholder="••••••••••••"
                                  className="w-full h-10 pl-3.5 pr-10 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                                  disabled={loading}
                                />
                                <button
                                  type="button"
                                  onClick={() => setShowPassword(!showPassword)}
                                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[#AEB8B6] hover:text-white transition-colors"
                                  disabled={loading}
                                >
                                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                                </button>
                              </div>
                            </div>

                            <div
                              onMouseEnter={() => setFocusedField("confirmPassword")}
                              onFocus={() => setFocusedField("confirmPassword")}
                              onMouseLeave={() => setFocusedField(null)}
                              onBlur={() => setFocusedField(null)}
                            >
                              <label htmlFor="otp-confirm" className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1">
                                CONFIRM NEW PASSPHRASE
                              </label>
                              <div className="relative">
                                <input
                                  id="otp-confirm"
                                  type={showConfirmPassword ? "text" : "password"}
                                  value={confirmPassword}
                                  onChange={(e) => setConfirmPassword(e.target.value)}
                                  placeholder="••••••••••••"
                                  className="w-full h-10 pl-3.5 pr-10 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                                  disabled={loading}
                                />
                                <button
                                  type="button"
                                  onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[#AEB8B6] hover:text-white transition-colors"
                                  disabled={loading}
                                >
                                  {showConfirmPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                                </button>
                              </div>
                            </div>

                            <Button
                              type="submit"
                              className="w-full h-11 mt-4 relative overflow-hidden flex items-center justify-center font-bold tracking-[0.15em] uppercase text-xs"
                              disabled={loading}
                              onMouseEnter={() => setFocusedField("submit")}
                              onMouseLeave={() => setFocusedField(null)}
                            >
                              {loading ? (
                                <>
                                  <Loader2 size={16} className="animate-spin text-bg" />
                                  Verifying & Updating...
                                </>
                              ) : (
                                "Update Password"
                              )}
                            </Button>
                          </form>
                        </>
                      ) : (
                        <div className="text-center space-y-4 py-2">
                          <div className="mx-auto w-12 h-12 rounded-full border border-cyanx/30 bg-cyanx/10 flex items-center justify-center text-cyanx mb-3 shadow-[0_0_20px_rgba(0,217,255,0.15)]">
                            <Check size={24} />
                          </div>
                          <h2 className="text-lg font-bold text-white tracking-wide font-mono uppercase">
                            Password Updated
                          </h2>
                          <div className="text-xs text-[#AEB8B6] leading-relaxed max-w-sm mx-auto bg-black/30 border border-line/20 p-3.5 rounded-xl">
                            Your passphrase has been securely updated. <br/><br/>
                            <span className="text-cyanx font-semibold">You may now log in with your new credentials.</span>
                          </div>
                          <button onClick={() => transitionTo("login")} className="w-full mt-4">
                            <Button className="w-full h-11 uppercase font-bold tracking-widest text-xs bg-cyanx text-black hover:bg-white transition-colors">
                              Proceed to Login
                            </Button>
                          </button>
                        </div>
                      )}

                      {!success && (
                        <div className="mt-6 pt-5 border-t border-line/45 text-center">
                          <button
                            onClick={() => transitionTo("login")}
                            className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.12em] text-[#D1D8D7] hover:text-cyanx transition-colors font-mono"
                          >
                            <ArrowLeft size={14} />
                            Cancel
                          </button>
                        </div>
                      )}
                    </motion.div>
                  )}

                  {mode === "reset" && (
                    <motion.div
                      key="reset-form"
                      initial={{ x: 50, opacity: 0 }}
                      animate={{ x: 0, opacity: 1 }}
                      exit={{ x: -50, opacity: 0 }}
                      transition={{ duration: 0.25 }}
                    >
                      {!success ? (
                        <>
                          <h2 className="text-base font-bold text-center text-white mb-2 tracking-wide uppercase font-mono border-b border-line/30 pb-2.5">
                            Set New Password
                          </h2>
                          <p className="text-xs text-[#AEB8B6] text-center mb-5 leading-relaxed">
                            Enter your new access passphrase below.
                          </p>

                          <form onSubmit={handleSubmit} className="space-y-4">
                            <div
                              onMouseEnter={() => setFocusedField("password")}
                              onFocus={() => setFocusedField("password")}
                              onMouseLeave={() => setFocusedField(null)}
                              onBlur={() => setFocusedField(null)}
                            >
                              <label htmlFor="reset-password" className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1">
                                NEW ACCESS PASSPHRASE
                              </label>
                              <div className="relative">
                                <input
                                  id="reset-password"
                                  type={showPassword ? "text" : "password"}
                                  value={password}
                                  onChange={(e) => setPassword(e.target.value)}
                                  placeholder="••••••••••••"
                                  className="w-full h-10 pl-3.5 pr-10 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                                  disabled={loading}
                                />
                                <button
                                  type="button"
                                  onClick={() => setShowPassword(!showPassword)}
                                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[#AEB8B6] hover:text-white transition-colors"
                                  disabled={loading}
                                >
                                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                                </button>
                              </div>
                            </div>

                            <div
                              onMouseEnter={() => setFocusedField("confirmPassword")}
                              onFocus={() => setFocusedField("confirmPassword")}
                              onMouseLeave={() => setFocusedField(null)}
                              onBlur={() => setFocusedField(null)}
                            >
                              <label htmlFor="reset-confirm" className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1">
                                CONFIRM NEW PASSPHRASE
                              </label>
                              <div className="relative">
                                <input
                                  id="reset-confirm"
                                  type={showConfirmPassword ? "text" : "password"}
                                  value={confirmPassword}
                                  onChange={(e) => setConfirmPassword(e.target.value)}
                                  placeholder="••••••••••••"
                                  className="w-full h-10 pl-3.5 pr-10 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                                  disabled={loading}
                                />
                                <button
                                  type="button"
                                  onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[#AEB8B6] hover:text-white transition-colors"
                                  disabled={loading}
                                >
                                  {showConfirmPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                                </button>
                              </div>
                            </div>

                            <Button
                              type="submit"
                              className="w-full h-11 mt-4 relative overflow-hidden flex items-center justify-center font-bold tracking-[0.15em] uppercase text-xs"
                              disabled={loading}
                              onMouseEnter={() => setFocusedField("submit")}
                              onMouseLeave={() => setFocusedField(null)}
                            >
                              {loading ? (
                                <>
                                  <Loader2 size={16} className="animate-spin text-bg" />
                                  Updating Passphrase...
                                </>
                              ) : (
                                "Update Password"
                              )}
                            </Button>
                          </form>
                        </>
                      ) : (
                        <div className="text-center space-y-4 py-2">
                          <div className="mx-auto w-12 h-12 rounded-full border border-cyanx/30 bg-cyanx/10 flex items-center justify-center text-cyanx mb-3 shadow-[0_0_20px_rgba(0,217,255,0.15)]">
                            <Check size={24} />
                          </div>
                          <h2 className="text-lg font-bold text-white tracking-wide font-mono uppercase">
                            Password Updated
                          </h2>
                          <div className="text-xs text-[#AEB8B6] leading-relaxed max-w-sm mx-auto bg-black/30 border border-line/20 p-3.5 rounded-xl">
                            Your passphrase has been securely updated. <br/><br/>
                            <span className="text-cyanx font-semibold">Please return to the Astra-Scan Desktop Application to authenticate with your new credentials.</span>
                            <br/><br/>
                            <span className="text-rosex/80 text-[10px]">This tab will automatically self-destruct in 3 seconds to protect your session.</span>
                          </div>
                          <button onClick={() => { try { window.close(); } catch(e){} window.location.replace("about:blank"); }} className="w-full mt-4">
                            <Button className="w-full h-11 uppercase font-bold tracking-widest text-xs bg-cyanx text-black hover:bg-white transition-colors">
                              Close Window Now
                            </Button>
                          </button>
                        </div>
                      )}

                      {/* No Back to Log In button on reset page to prevent browser navigation */}
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>

              {/* CYBER SHIELD CURVE FOOTER ACCENT (inspired by video) */}
              <div className="absolute bottom-0 inset-x-0 h-10 pointer-events-none overflow-hidden z-20">
                <svg viewBox="0 0 400 40" className="w-full h-full fill-none">
                  {/* Glowing gradient curved border */}
                  <path d="M 0,40 Q 200,12 400,40 L 400,38 L 200,10 L 0,38 Z" fill="url(#footerGlow)" />
                  <defs>
                    <linearGradient id="footerGlow" x1="0" y1="0" x2="1" y2="0">
                      <stop offset="0%" stopColor="#00d9ff" stopOpacity="0.2" />
                      <stop offset="50%" stopColor="#ff8a00" stopOpacity="0.8" />
                      <stop offset="100%" stopColor="#00d9ff" stopOpacity="0.2" />
                    </linearGradient>
                  </defs>
                </svg>
              </div>

            </motion.div>
          </motion.div>
        </div>

      </div>

      {/* TERMS MODAL */}
      {showTermsModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <Card className="w-full max-w-2xl rounded-2xl border border-line bg-[#090d0d] p-6 shadow-[0_30px_100px_rgba(0,0,0,0.8)] flex flex-col max-h-[85vh]">
            <div className="flex items-center justify-between border-b border-line pb-4 mb-4">
              <div className="flex items-center gap-2 text-cyanx">
                <ScrollText size={18} />
                <h3 className="text-sm font-bold uppercase tracking-[0.16em]">Terms & Conditions</h3>
              </div>
              <button
                onClick={() => setShowTermsModal(false)}
                className="text-[#AEB8B6] hover:text-white transition-colors text-xs font-semibold uppercase tracking-wider"
              >
                Close
              </button>
            </div>

            <div
              ref={termsContainerRef}
              onScroll={() => handleScroll("terms")}
              className="flex-1 overflow-y-auto space-y-5 text-[#AEB8B6] text-xs leading-relaxed pr-2 my-2 bg-black/30 p-4 border border-line/10 rounded-lg"
            >
              {legalDocs ? (
                <>
                  <h4 className="text-sm font-semibold text-white">{legalDocs.terms_title}</h4>
                  <pre className="whitespace-pre-wrap text-xs leading-6 text-[#D4DBDA] font-sans">{legalDocs.terms}</pre>
                </>
              ) : (
                <div className="text-center py-10">Loading terms...</div>
              )}
            </div>

            <div className="mt-4 pt-4 border-t border-line flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              {!termsScrollCompleted ? (
                <div className="text-[11px] text-amberx flex items-center gap-1.5 animate-pulse">
                  <BookOpen size={13} />
                  <span>Please scroll to the bottom of the document to unlock agreement.</span>
                </div>
              ) : (
                <div className="text-[11px] text-cyanx flex items-center gap-1.5 font-semibold">
                  <Check size={13} />
                  <span>Document fully reviewed. Approval unlocked.</span>
                </div>
              )}
              <div className="flex gap-2 justify-end">
                <button
                  type="button"
                  onClick={() => setShowTermsModal(false)}
                  className="px-4 py-2 border border-line rounded-lg text-xs font-semibold uppercase tracking-wider text-[#AEB8B6] hover:bg-white/5 hover:text-white transition"
                >
                  Cancel
                </button>
                <Button
                  onClick={() => {
                    setTermsAccepted(true);
                    setShowTermsModal(false);
                  }}
                  className="h-9 px-4 text-xs font-bold uppercase tracking-wider disabled:bg-line/20 disabled:border-line/45"
                  disabled={!termsScrollCompleted}
                >
                  I Have Read & Agree
                </Button>
              </div>
            </div>
          </Card>
        </div>
      )}

      {/* PRIVACY MODAL */}
      {showPrivacyModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <Card className="w-full max-w-2xl rounded-2xl border border-line bg-[#090d0d] p-6 shadow-[0_30px_100px_rgba(0,0,0,0.8)] flex flex-col max-h-[85vh]">
            <div className="flex items-center justify-between border-b border-line pb-4 mb-4">
              <div className="flex items-center gap-2 text-cyanx">
                <ScrollText size={18} />
                <h3 className="text-sm font-bold uppercase tracking-[0.16em]">Privacy Policy</h3>
              </div>
              <button
                onClick={() => setShowPrivacyModal(false)}
                className="text-[#AEB8B6] hover:text-white transition-colors text-xs font-semibold uppercase tracking-wider"
              >
                Close
              </button>
            </div>

            <div
              ref={privacyContainerRef}
              onScroll={() => handleScroll("privacy")}
              className="flex-1 overflow-y-auto space-y-5 text-[#AEB8B6] text-xs leading-relaxed pr-2 my-2 bg-black/30 p-4 border border-line/10 rounded-lg"
            >
              {legalDocs ? (
                <>
                  <h4 className="text-sm font-semibold text-white">{legalDocs.privacy_title}</h4>
                  <pre className="whitespace-pre-wrap text-xs leading-6 text-[#D4DBDA] font-sans">{legalDocs.privacy}</pre>
                </>
              ) : (
                <div className="text-center py-10">Loading privacy policy...</div>
              )}
            </div>

            <div className="mt-4 pt-4 border-t border-line flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              {!privacyScrollCompleted ? (
                <div className="text-[11px] text-amberx flex items-center gap-1.5 animate-pulse">
                  <BookOpen size={13} />
                  <span>Please scroll to the bottom of the document to unlock agreement.</span>
                </div>
              ) : (
                <div className="text-[11px] text-cyanx flex items-center gap-1.5 font-semibold">
                  <Check size={13} />
                  <span>Document fully reviewed. Approval unlocked.</span>
                </div>
              )}
              <div className="flex gap-2 justify-end">
                <button
                  type="button"
                  onClick={() => setShowPrivacyModal(false)}
                  className="px-4 py-2 border border-line rounded-lg text-xs font-semibold uppercase tracking-wider text-[#AEB8B6] hover:bg-white/5 hover:text-white transition"
                >
                  Cancel
                </button>
                <Button
                  onClick={() => {
                    setPrivacyAccepted(true);
                    setShowPrivacyModal(false);
                  }}
                  className="h-9 px-4 text-xs font-bold uppercase tracking-wider disabled:bg-line/20 disabled:border-line/45"
                  disabled={!privacyScrollCompleted}
                >
                  I Have Read & Agree
                </Button>
              </div>
            </div>
          </Card>
        </div>
      )}

    </div>
  );
}
