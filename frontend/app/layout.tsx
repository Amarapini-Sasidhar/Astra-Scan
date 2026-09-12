import type { Metadata } from "next";
import "./globals.css";
import { AppChrome } from "@/components/app-chrome";

export const metadata: Metadata = {
  title: "ASTRA SCAN",
  description: "Enterprise web vulnerability assessment platform",
  icons: {
    icon: [
      { url: "/favicon.png", type: "image/png" },
      { url: "/brand/astra-scan.png", type: "image/png" }
    ],
    apple: [{ url: "/favicon.png", type: "image/png" }]
  }
};

import { AuthHashHandler } from "@/components/auth-hash-handler";

import { VersionBanner } from "@/components/version-banner";

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body>
        <VersionBanner />
        <AuthHashHandler />
        <AppChrome>{children}</AppChrome>
      </body>
    </html>
  );
}
