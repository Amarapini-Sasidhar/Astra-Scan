"use client";

import React from "react";
import Link from "next/link";
import { ArrowLeft, ShieldCheck, FileText } from "lucide-react";
import { ScannerBackground } from "@/components/scanner-background";

export default function TermsPage() {
  return (
    <div className="relative min-h-screen flex items-center justify-center p-5 lg:p-8 overflow-y-auto">
      <ScannerBackground />
      
      <div className="relative z-10 w-full max-w-4xl rounded-[20px] border border-line bg-[#090d0d]/92 p-6 shadow-[0_30px_120px_rgba(0,0,0,.35)] backdrop-blur-xl md:p-10 my-10">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-6">
          <div className="flex items-center gap-3 text-cyanx">
            <FileText size={22} />
            <span className="text-sm uppercase tracking-[0.24em] font-semibold">Astra-Scan terms</span>
          </div>
          <Link
            href="/auth/signup"
            className="flex items-center gap-2 px-4 py-2 text-xs font-semibold uppercase tracking-[0.12em] text-[#D1D8D7] rounded-full border border-line bg-black/20 hover:border-cyanx/40 hover:text-white transition"
          >
            <ArrowLeft size={14} />
            Back to Sign Up
          </Link>
        </div>

        <h1 className="text-3xl md:text-4xl font-bold tracking-tight text-white glow-text-cyan mb-2">
          Acceptable Use, Terms of Service, and Security Testing Agreement
        </h1>
        
        <div className="flex flex-wrap items-center gap-3 text-xs uppercase tracking-[0.18em] text-[#9AA5A3] mb-8 border-b border-line pb-6">
          <span className="rounded-full border border-line px-3 py-1">Version 2026-05-27</span>
          <span className="rounded-full border border-line px-3 py-1">Effective May 27, 2026</span>
          <span className="rounded-full border border-line px-3 py-1 text-cyanx">Mandatory acceptance</span>
        </div>

        <div className="space-y-6 text-[#D4DBDA] text-sm leading-7 max-h-[60vh] overflow-y-auto pr-4 border border-line/20 rounded-xl p-6 bg-black/30">
          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 1. Agreement Scope
            </h2>
            <p>
              Astra-Scan is a web-based security assessment platform intended only for lawful, authorized, defensive testing. By creating an account, signing in, or using any platform feature, you represent and warrant that you are acting on behalf of yourself or an organization with the authority to authorize testing of the target systems you submit.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 2. Authorized-Use Requirement
            </h2>
            <p>
              You may use Astra-Scan only against assets, domains, APIs, hosts, applications, cloud resources, or environments that you own or are expressly authorized to test. You must not use Astra-Scan to access, probe, enumerate, disrupt, degrade, exfiltrate from, or otherwise interfere with systems without prior written authorization.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 3. Prohibited Conduct
            </h2>
            <p>
              You must not use Astra-Scan for unlawful, abusive, fraudulent, deceptive, retaliatory, competitive-intelligence, surveillance, harassment, denial-of-service, credential-harvesting, malware-delivery, or unauthorized exploit activity. You must not use Astra-Scan in violation of computer misuse laws, privacy laws, export-control rules, sanctions rules, contract obligations, bug bounty rules, or third-party platform restrictions.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 4. Security Testing Responsibility
            </h2>
            <p>
              You are solely responsible for target scoping, credential handling, test timing, rate management, downstream impact, and approvals required for your assessments. You are responsible for ensuring that any target data, authentication materials, customer data, or regulated data processed through Astra-Scan is handled in compliance with applicable law and your contractual obligations.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 5. No Representation of Target Authorization by Platform
            </h2>
            <p>
              Astra-Scan does not independently verify whether you are authorized to test a submitted target. Submission of a target through the platform does not create permission, consent, or legal authority. You remain fully responsible for authorization, notices, and approvals.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 6. Cybersecurity-Safe Operation
            </h2>
            <p>
              You agree to use Astra-Scan in a manner consistent with recognized defensive-security practices, including least-impact testing, controlled execution windows, responsible handling of findings, and protection of credentials, logs, and evidence. You must not intentionally use the platform to increase operational risk beyond what is necessary for a legitimate assessment.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 7. Findings and False Positives
            </h2>
            <p>
              Astra-Scan provides automated analysis and may generate false positives, false negatives, heuristics, inferred findings, or incomplete evidence. You agree that findings require human validation before operational, legal, disciplinary, or customer-facing use.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 8. User Account Obligations
            </h2>
            <p>
              You must provide accurate registration information, maintain the confidentiality of your credentials, and promptly notify the operator if you suspect unauthorized account use. You are responsible for all actions performed through your account unless prohibited by law.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 9. Data You Submit
            </h2>
            <p>
              You are responsible for all targets, credentials, cookies, headers, tokens, files, and other content you submit. You represent that you have the right to provide that data and to allow the platform to process it for authorized security testing.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 10. Suspension and Termination
            </h2>
            <p>
              Access may be suspended or terminated if misuse, suspected misuse, fraud, abuse, legal risk, operational risk, or violation of these terms is detected. The operator may preserve relevant records as reasonably necessary to investigate misuse, protect the platform, or comply with legal obligations.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 11. Disclaimers
            </h2>
            <p>
              Astra-Scan is provided on an as-is and as-available basis without warranties of merchantability, fitness for a particular purpose, uninterrupted availability, complete accuracy, or legal sufficiency of results. Security testing can affect application performance, trigger security controls, or surface sensitive data. You assume that risk.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 12. Limitation of Responsibility
            </h2>
            <p>
              To the maximum extent permitted by law, the operator of Astra-Scan is not responsible for unauthorized use by users, losses caused by user-submitted targets, misuse of findings, or consequences arising from testing performed without proper authorization.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 13. Indemnity
            </h2>
            <p>
              You agree to indemnify and hold harmless the operator of Astra-Scan from claims, losses, liabilities, costs, or expenses arising from your misuse of the platform, your lack of authorization, your submitted targets or data, or your breach of these terms.
            </p>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 14. Updates to These Terms
            </h2>
            <p>
              These terms may be updated from time to time. Continued use after an update requires renewed acceptance where requested by the platform.
            </p>
          </section>

          <section className="space-y-3 pb-4">
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <ShieldCheck size={18} className="text-cyanx" /> 15. Mandatory Acknowledgment
            </h2>
            <p>
              By checking the required acceptance box and continuing, you affirm that:
            </p>
            <ul className="list-disc pl-5 space-y-1">
              <li>you will test only authorized targets,</li>
              <li>you understand that unauthorized scanning may violate law and contract,</li>
              <li>you accept responsibility for target authorization and safe operation,</li>
              <li>you consent to the platform storing acceptance records tied to your account.</li>
            </ul>
          </section>
        </div>
      </div>
    </div>
  );
}
