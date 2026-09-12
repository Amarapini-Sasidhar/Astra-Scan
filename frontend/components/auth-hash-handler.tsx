"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";

export function AuthHashHandler() {
  const router = useRouter();

  useEffect(() => {
    const hash = window.location.hash;
    if (hash && hash.includes("access_token=")) {
      const params = new URLSearchParams(hash.substring(1));
      const accessToken = params.get("access_token");
      const type = params.get("type");

      if (accessToken) {
        if (type === "recovery") {
          // STRICT SECURITY: Do NOT establish a browser session for password recovery!
          // We only want them to reset their password and leave, not use the app in Chrome.
          window.history.replaceState(null, "", window.location.pathname);
          router.push("/auth/reset-password?token=" + accessToken);
          return;
        }

        // Send token to backend to establish secure cookie session and trigger admin alerts
        fetch("/api/auth/set-session", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ access_token: accessToken }),
        })
          .then((res) => res.json())
          .then((data) => {
            if (data.ok && typeof window !== "undefined") {
              sessionStorage.setItem("authenticated", "true");
              if (data.user && data.user.email) {
                sessionStorage.setItem("authenticated_email", data.user.email);
              }
            }
            // Clear hash
            window.history.replaceState(null, "", window.location.pathname);
            router.push("/dashboard");
          })
          .catch(console.error);
      }
    }
  }, [router]);

  return null;
}
