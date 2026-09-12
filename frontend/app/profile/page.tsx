"use client";

import { useState, useEffect } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { LogOut, User, KeyRound, Loader2, ChevronRight, ArrowLeft, ShieldCheck, FileText } from "lucide-react";

export default function ProfilePage() {
  const [email, setEmail] = useState("");
  const [view, setView] = useState<"menu" | "change-password">("menu");
  
  // Password change state
  const [currentPassword, setCurrentPassword] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const router = useRouter();

  useEffect(() => {
    if (typeof window !== "undefined") {
      const authEmail = sessionStorage.getItem("authenticated_email");
      if (authEmail) setEmail(authEmail);
    }
  }, []);

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setSuccess("");

    if (!currentPassword || !password || !confirmPassword) {
      setError("Please fill out all passphrase fields.");
      return;
    }
    if (password !== confirmPassword) {
      setError("New passphrases do not match.");
      return;
    }

    setLoading(true);
    try {
      const res = await fetch("/api/auth/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ current_password: currentPassword, password }),
      });

      if (!res.ok) {
        let msg = await res.text();
        try { msg = JSON.parse(msg).detail || msg; } catch {}
        throw new Error(msg);
      }

      setSuccess("Passphrase updated successfully.");
      setCurrentPassword("");
      setPassword("");
      setConfirmPassword("");
    } catch (err: any) {
      setError(err.message || "Failed to update passphrase.");
    } finally {
      setLoading(false);
    }
  };

  const handleLogout = async () => {
    try {
      if (typeof window !== "undefined") {
        sessionStorage.removeItem("authenticated");
        sessionStorage.removeItem("authenticated_email");
      }
      await fetch("/api/auth/logout", { method: "POST" });
    } finally {
      router.push("/auth/login");
    }
  };

  if (view === "change-password") {
    return (
      <div className="flex flex-col items-center justify-center pb-20 px-5 lg:pb-24 lg:px-8 mt-10">
        <div className="w-full max-w-md">
          <button 
            onClick={() => setView("menu")}
            className="flex items-center text-sm text-[#AEB8B6] hover:text-white transition-colors mb-4"
          >
            <ArrowLeft size={16} className="mr-1" />
            Back to Profile
          </button>
          
          <Card className="p-6">
            <form onSubmit={handleChangePassword} className="space-y-4">
              <h3 className="text-lg font-semibold border-b border-line pb-2 mb-4 flex items-center gap-2">
                <KeyRound size={20} className="text-cyanx" />
                Change Passphrase
              </h3>

              {error && <div className="text-rosex text-sm text-center bg-rosex/10 p-2 rounded border border-rosex/30">{error}</div>}
              {success && <div className="text-green-500 text-sm text-center bg-green-500/10 p-2 rounded border border-green-500/30">{success}</div>}

              <div>
                <label className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1">
                  Current Passphrase
                </label>
                <input
                  type="password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="w-full h-10 px-3.5 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                  disabled={loading}
                />
              </div>
              <div className="pt-2">
                <label className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1">
                  New Passphrase
                </label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full h-10 px-3.5 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                  disabled={loading}
                />
              </div>
              <div>
                <label className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-[#AEB8B6] mb-1">
                  Confirm New Passphrase
                </label>
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="w-full h-10 px-3.5 bg-black/40 border border-line rounded-lg text-sm text-white placeholder-[#5E6866] focus:outline-none focus:border-cyanx focus:ring-1 focus:ring-cyanx/20 transition-all"
                  disabled={loading}
                />
              </div>

              <Button type="submit" disabled={loading} className="w-full mt-4 bg-cyanx hover:bg-cyanx/80 text-black">
                {loading ? <Loader2 className="animate-spin" /> : "Update Passphrase"}
              </Button>
            </form>
          </Card>
        </div>
      </div>
    );
  }

  // Menu View (Default)
  return (
    <div className="flex flex-col items-center justify-center pb-20 px-5 lg:pb-24 lg:px-8 mt-10">
      <div className="w-full max-w-md">
        <div className="flex flex-col items-center justify-center text-center mb-6">
          <p className="text-xs uppercase tracking-[0.25em] text-cyanx">User settings</p>
          <h1 className="mt-1 flex items-center gap-2 text-2xl font-bold justify-center">
            <User size={20} />
            Profile
          </h1>
        </div>

        <Card className="p-0 overflow-hidden border-line">
          <div className="p-6 text-center border-b border-line bg-black/20">
            <div className="inline-flex h-16 w-16 items-center justify-center rounded-full bg-cyanx/10 border border-cyanx/30 mb-4">
              <User size={32} className="text-cyanx" />
            </div>
            <div className="text-sm text-[#AEB8B6] uppercase tracking-[0.1em] font-semibold">Account Identity</div>
            <div className="text-xl font-medium mt-1">{email || "Unknown User"}</div>
          </div>

          <div className="flex flex-col">
            <div className="px-5 py-3 text-[10px] font-bold uppercase tracking-[0.2em] text-[#AEB8B6] bg-black/40 border-b border-line">
              Login & Security
            </div>
            <button 
              onClick={() => setView("change-password")}
              className="flex items-center justify-between w-full p-5 text-left border-b border-line hover:bg-white/5 transition-colors group"
            >
              <div className="flex items-center gap-3">
                <KeyRound size={20} className="text-cyanx group-hover:scale-110 transition-transform" />
                <span className="font-medium text-[15px]">Change Passphrase</span>
              </div>
              <ChevronRight size={18} className="text-[#AEB8B6]" />
            </button>

            <div className="px-5 py-3 text-[10px] font-bold uppercase tracking-[0.2em] text-[#AEB8B6] bg-black/40 border-b border-line">
              Legal & Compliance
            </div>
            <button 
              onClick={() => router.push('/legal?type=privacy')}
              className="flex items-center justify-between w-full p-5 text-left border-b border-line hover:bg-white/5 transition-colors group"
            >
              <div className="flex items-center gap-3">
                <ShieldCheck size={20} className="text-amberx group-hover:scale-110 transition-transform" />
                <span className="font-medium text-[15px]">Privacy Policy</span>
              </div>
              <ChevronRight size={18} className="text-[#AEB8B6]" />
            </button>
            <button 
              onClick={() => router.push('/legal?type=terms')}
              className="flex items-center justify-between w-full p-5 text-left border-b border-line hover:bg-white/5 transition-colors group"
            >
              <div className="flex items-center gap-3">
                <FileText size={20} className="text-[#D1D8D7] group-hover:scale-110 transition-transform" />
                <span className="font-medium text-[15px]">Terms of Service</span>
              </div>
              <ChevronRight size={18} className="text-[#AEB8B6]" />
            </button>

            <div className="p-5">
              <Button
                type="button"
                onClick={handleLogout}
                className="w-full bg-rosex/10 border border-rosex/30 text-rosex hover:bg-rosex hover:border-rosex hover:text-white transition-colors"
              >
                <LogOut size={16} className="mr-2" />
                Log Out
              </Button>
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
