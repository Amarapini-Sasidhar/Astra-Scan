"use client";

import { useEffect, useState, Suspense } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { FileText, ShieldCheck, X } from "lucide-react";

type LegalPayload = {
  version: string;
  effective_date: string;
  terms_title: string;
  privacy_title: string;
  terms: string;
  privacy: string;
};

function LegalContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const type = searchParams.get("type"); // "privacy" or "terms", or null for both
  const [docs, setDocs] = useState<LegalPayload | null>(null);
  const [error, setError] = useState("");

  function closeLegal() {
    if (window.history.length > 1) router.back();
    else router.push("/");
  }

  useEffect(() => {
    fetch("/api/legal", { cache: "no-store", credentials: "include" })
      .then(async (res) => {
        if (!res.ok) throw new Error(await res.text());
        return res.json();
      })
      .then(setDocs)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load legal documents"));
  }, []);

  const showPrivacy = type === "privacy" || !type;
  const showTerms = type === "terms" || !type;
  const singleMode = !!type;

  return (
    <div className="p-5 lg:p-8">
      <div className="mx-auto max-w-6xl rounded-[20px] border border-line bg-[#090d0d]/92 p-6 shadow-[0_30px_120px_rgba(0,0,0,.35)] backdrop-blur-xl md:p-10">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3 text-cyanx"><FileText size={22} /><span className="text-sm uppercase tracking-[0.24em]">Astra-Scan legal controls</span></div>
          <div className="flex items-center">
            <button
              type="button"
              onClick={closeLegal}
              aria-label="Close legal page"
              className="grid h-10 w-10 place-items-center rounded-full border border-line bg-black/20 text-[#D1D8D7] transition hover:border-cyanx/40 hover:text-white"
            >
              <X size={18} />
            </button>
          </div>
        </div>
        <h1 className="mt-4 text-4xl font-bold tracking-tight">
          {type === "privacy" ? "Privacy Policy" : type === "terms" ? "Terms of Service" : "Privacy Policy and Terms"}
        </h1>
        <p className="mt-3 text-[#B1BBBA]">These documents are the platform acceptance baseline for authorised defensive security use. Review them with counsel before production launch.</p>
        {error && <div className="mt-6 rounded-md border border-rosex/50 bg-rosex/10 p-3 text-sm text-[#FFD8CC]">{error}</div>}
        {!docs && !error && <div className="mt-6 text-sm text-[#AEB8B6]">Loading legal documents...</div>}
        {docs && (
          <>
            <div className="mt-6 flex flex-wrap items-center gap-3 text-xs uppercase tracking-[0.18em] text-[#9AA5A3]">
              <span className="rounded-full border border-line px-3 py-1">Version {docs.version}</span>
              <span className="rounded-full border border-line px-3 py-1">Effective {docs.effective_date}</span>
              <span className="rounded-full border border-line px-3 py-1 text-cyanx">Mandatory acceptance required</span>
            </div>
            <section className={`mt-8 grid gap-6 ${singleMode ? "grid-cols-1 max-w-3xl" : "xl:grid-cols-2"}`}>
              {showTerms && (
                <article className="rounded-2xl border border-line bg-black/20 p-6">
                  <div className="flex items-center gap-2 text-cyanx"><ShieldCheck size={18} /><span className="text-sm uppercase tracking-[0.18em]">Terms</span></div>
                  <h2 className="mt-3 text-2xl font-semibold">{docs.terms_title}</h2>
                  <pre className="mt-5 whitespace-pre-wrap text-sm leading-7 text-[#D4DBDA] font-sans">{docs.terms}</pre>
                </article>
              )}
              {showPrivacy && (
                <article className="rounded-2xl border border-line bg-black/20 p-6">
                  <div className="flex items-center gap-2 text-amberx"><ShieldCheck size={18} /><span className="text-sm uppercase tracking-[0.18em]">Privacy</span></div>
                  <h2 className="mt-3 text-2xl font-semibold">{docs.privacy_title}</h2>
                  <pre className="mt-5 whitespace-pre-wrap text-sm leading-7 text-[#D4DBDA] font-sans">{docs.privacy}</pre>
                </article>
              )}
            </section>
          </>
        )}
      </div>
    </div>
  );
}

export default function LegalPage() {
  return (
    <Suspense fallback={<div className="p-10 text-[#AEB8B6]">Loading legal page...</div>}>
      <LegalContent />
    </Suspense>
  );
}
