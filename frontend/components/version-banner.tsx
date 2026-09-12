"use client";

import { useEffect, useState } from "react";
import { AlertCircle } from "lucide-react";

export function VersionBanner() {
  const [updateAvailable, setUpdateAvailable] = useState<string | null>(null);

  useEffect(() => {
    fetch("http://localhost:8011/api/system/version/check")
      .then(res => res.json())
      .then(data => {
        if (data.latest_version && data.latest_version !== data.current_version) {
          setUpdateAvailable(data.latest_version);
        }
      })
      .catch(err => console.error("Failed to check version:", err));
  }, []);

  if (!updateAvailable) return null;

  return (
    <div className="bg-primary/20 border-b border-primary/50 text-primary px-4 py-2 flex items-center justify-center text-sm font-medium z-50 relative">
      <AlertCircle className="w-4 h-4 mr-2" />
      A new version of Astra-Scan ({updateAvailable}) is available! Please download the latest installer from our website.
    </div>
  );
}
