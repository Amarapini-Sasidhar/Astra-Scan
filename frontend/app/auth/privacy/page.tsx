"use client";

import React from "react";
import Link from "next/link";
import { ArrowLeft, ShieldCheck, FileText } from "lucide-react";
import { ScannerBackground } from "@/components/scanner-background";

export default function PrivacyPage() {
  return (
    <div className="relative min-h-screen flex items-center justify-center p-5 lg:p-8 overflow-y-auto">
      <ScannerBackground />
      
      <div className="relative z-10 w-full max-w-4xl rounded-[20px] border border-line bg-[#090d0d]/92 p-6 shadow-[0_30px_120px_rgba(0,0,0,.35)] backdrop-blur-xl md:p-10 my-10">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-6">
          <div className="flex items-center gap-3 text-amberx">
            <FileText size={22} />
            <span className="text-sm uppercase tracking-[0.24em] font-semibold">Astra-Scan privacy</span>
          </div>
          <Link
            href="/auth/signup"
            className="flex items-center gap-2 px-4 py-2 text-xs font-semibold uppercase tracking-[0.12em] text-[#D1D8D7] rounded-full border border-line bg-black/20 hover:border-amberx/40 hover:text-white transition"
          >
            <ArrowLeft size={14} />
            Back to Sign Up
          </Link>
        </div>

        <h1 className="text-3xl md:text-4xl font-bold tracking-tight text-white glow-text-amber mb-2">
          Privacy Policy and Data Handling Notice
        </h1>
        
        <div className="flex flex-wrap items-center gap-3 text-xs uppercase tracking-[0.18em] text-[#9AA5A3] mb-8 border-b border-line pb-6">
          <span className="rounded-full border border-line px-3 py-1">Version 2026-05-27</span>
          <span className="rounded-full border border-line px-3 py-1">Effective May 27, 2026</span>
          <span className="rounded-full border border-line px-3 py-1 text-amberx">Telemetry controls active</span>
        </div>

        <div className="space-y-6 text-[#D4DBDA] text-sm leading-7 max-h-[60vh] overflow-y-auto pr-4 border border-line/20 rounded-xl p-6 bg-black/30">
          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-amberx" /> 1. Purpose
            </h2>
            <p>
              This policy explains how Astra-Scan handles account data, platform telemetry, scan metadata, user-submitted targets, and related records necessary to operate a defensive security assessment platform.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-amberx" /> 2. Information We Collect
            </h2>
            <p>
              We may collect and store the following categories of information:
            </p>
            <ul className="list-disc pl-5 space-y-1">
              <li>account information such as email address and password hash,</li>
              <li>legal-acceptance records such as policy version, timestamp, IP address, and user agent,</li>
              <li>session records used to maintain authenticated access,</li>
              <li>scan inputs such as targets, optional authentication material, request settings, and user-supplied configuration,</li>
              <li>scan outputs such as findings, evidence, reports, logs, artifacts, and execution metadata,</li>
              <li>operational telemetry such as timestamps, health events, queue state, and runtime errors.</li>
            </ul>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-amberx" /> 3. Why We Process Data
            </h2>
            <p>
              We process data to provide authenticated access, enforce legal acceptance, run scans, generate reports, maintain platform integrity, investigate misuse, improve reliability, and comply with applicable legal obligations.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-amberx" /> 4. Sensitive Data Caution
            </h2>
            <p>
              Because Astra-Scan can process authentication tokens, cookies, URLs, endpoints, headers, responses, and security findings, you should not submit data unless you are authorized to do so and comfortable with its processing for defensive security operations.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-amberx" /> 5. Lawful-Use Records
            </h2>
            <p>
              We retain records of policy acceptance, session activity, and account access as part of a reasonable defensive-security and misuse-prevention posture. These records help demonstrate that platform access is conditioned on authorized-use terms.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-amberx" /> 6. Security Measures
            </h2>
            <p>
              Astra-Scan is designed to use password hashing, session controls, route protection, structured logging, and access restrictions appropriate for a web platform. No system is perfectly secure, and you remain responsible for protecting credentials and exported data.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-amberx" /> 7. Sharing and Disclosure
            </h2>
            <p>
              We do not sell your personal information. We may disclose data when reasonably necessary to provide the service, protect the platform, investigate abuse, enforce our terms, or comply with law, court order, or valid legal process.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-amberx" /> 8. Data Retention
            </h2>
            <p>
              We retain account and acceptance data for as long as reasonably necessary to operate the platform, maintain security records, and support legitimate audit or misuse investigations. Scan artifacts and reports may be retained according to platform settings, operational needs, or user actions.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-amberx" /> 9. Cookies and Sessions
            </h2>
            <p>
              Astra-Scan uses an authenticated session cookie to keep signed-in users logged in. This cookie is necessary for the service to function and is used for account access control rather than advertising.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-amberx" /> 10. User Responsibilities
            </h2>
            <p>
              You are responsible for ensuring that any personal data, customer data, production data, regulated data, or confidential data submitted through Astra-Scan is handled lawfully and with appropriate authorization.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-amberx" /> 11. International and Regulatory Considerations
            </h2>
            <p>
              If you use Astra-Scan in a regulated or cross-border environment, you are responsible for assessing whether additional contractual, regulatory, or jurisdiction-specific controls are required for your deployment.
            </p>
          </section>

          <section className="space-y-3 pb-4">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-amberx" /> 12. Policy Changes
            </h2>
            <p>
              We may update this policy from time to time. If material changes are made, the platform may require renewed acceptance before continued access.
            </p>
          </section>
        </div>
      </div>
    </div>
  );
}
