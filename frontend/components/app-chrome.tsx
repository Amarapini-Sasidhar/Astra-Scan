"use client";

import { ReactNode, useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import Link from "next/link";
import {
  CircleIcon,
  TriangleIcon,
  SquareIcon,
  PentagonIcon,
  HexagonIcon,
  BlocksIcon,
  User,
} from "lucide-react";
import { Dock, DockCard, DockCardInner, DockDivider } from "@/components/ui/dock";

// Custom hook to detect mobile viewport size and mobile device user agents
function useIsMobile() {
  const [isMobile, setIsMobile] = useState(false);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const userAgent = navigator.userAgent;
    const isSmall = window.matchMedia("(max-width: 768px)").matches;
    const isMobileDevice = Boolean(
      /Android|BlackBerry|iPhone|iPad|iPod|Opera Mini|IEMobile|WPDesktop/i.exec(
        userAgent
      )
    );

    const isDev = process.env.NODE_ENV !== "production";
    if (isDev) {
      setIsMobile(isSmall || isMobileDevice);
    } else {
      setIsMobile(isSmall && isMobileDevice);
    }
  }, []);

  return isMobile;
}

// Mesh gradients for the dock cards (from the user request)
const gradients = [
  "https://products.ls.graphics/mesh-gradients/images/03.-Snowy-Mint_1-p-130x130q80.jpeg",
  "https://products.ls.graphics/mesh-gradients/images/04.-Hopbush_1-p-130x130q80.jpeg",
  "https://products.ls.graphics/mesh-gradients/images/06.-Wisteria-p-130x130q80.jpeg",
  "https://products.ls.graphics/mesh-gradients/images/09.-Light-Sky-Blue-p-130x130q80.jpeg",
  "https://products.ls.graphics/mesh-gradients/images/12.-Tumbleweed-p-130x130q80.jpeg",
  "https://products.ls.graphics/mesh-gradients/images/15.-Perfume_1-p-130x130q80.jpeg",
  null, // Divider
  "https://products.ls.graphics/mesh-gradients/images/36.-Pale-Chestnut-p-130x130q80.jpeg",
];

// Mapping nav items to Dock elements (with System Console button removed)
const dockNavItems = [
  { href: "/", label: "Dashboard", icon: CircleIcon, originalIndex: 0, divider: false },
  { href: "/scan/new", label: "New Scan", icon: TriangleIcon, originalIndex: 1, divider: false },
  { href: "/operations", label: "Live Operations", icon: SquareIcon, originalIndex: 2, divider: false },
  { href: "/schedule", label: "Schedule", icon: PentagonIcon, originalIndex: 3, divider: false },
  { href: "/reports", label: "Reports", icon: HexagonIcon, originalIndex: 4, divider: false },
  { href: "#", label: "Divider", icon: null, originalIndex: 6, divider: true },
  { href: "/profile", label: "Profile", icon: User, originalIndex: 7, divider: false }
];

export function AppChrome({ children }: { children: ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const [routeChanging, setRouteChanging] = useState(false);
  const [authenticated, setAuthenticated] = useState<boolean | null>(() => {
    if (typeof window !== "undefined") {
      const isAuthOrLegal = window.location.pathname.startsWith("/auth") || window.location.pathname.startsWith("/legal");
      if (isAuthOrLegal) return true;
      return window.sessionStorage.getItem("authenticated") === "true" ? true : null;
    }
    return null;
  });

  const isMobile = useIsMobile();

  // Prefetch routes in the background
  useEffect(() => {
    dockNavItems.forEach((item) => {
      if (item.href !== "#" && item.href !== "logout") {
        router.prefetch(item.href);
      }
    });
  }, [router]);

  useEffect(() => {
    setRouteChanging(false);
    const timer = window.setTimeout(() => setRouteChanging(false), 420);
    return () => window.clearTimeout(timer);
  }, [pathname]);

  // Client-side authentication guard
  useEffect(() => {
    const isAuthOrLegal = pathname.startsWith("/auth") || pathname.startsWith("/legal");
    if (isAuthOrLegal) {
      setAuthenticated(true);
      return;
    }

    async function checkAuth() {
      try {
        const res = await fetch("/api/auth/me");
        if (res.ok) {
          const data = await res.json();
          window.sessionStorage.setItem("authenticated", "true");
          window.sessionStorage.setItem("authenticated_email", data.email);
          setAuthenticated(true);
        } else {
          window.sessionStorage.removeItem("authenticated");
          window.sessionStorage.removeItem("authenticated_email");
          setAuthenticated(false);
          router.push("/auth/login");
        }
      } catch (err) {
        window.sessionStorage.removeItem("authenticated");
        window.sessionStorage.removeItem("authenticated_email");
        setAuthenticated(false);
        router.push("/auth/login");
      }
    }

    checkAuth();
  }, [pathname, router]);

  async function handleLogout() {
    try {
      await fetch("/api/auth/logout", { method: "POST" });
    } catch (err) {
      // ignore
    }
    if (typeof window !== "undefined") {
      window.sessionStorage.removeItem("authenticated");
      window.sessionStorage.removeItem("authenticated_email");
    }
    setAuthenticated(false);
    router.push("/auth/login");
  }

  // Bypass layout wrapper for authentication and legal documents pages
  const isAuthOrLegalPage = pathname.startsWith("/auth") || pathname.startsWith("/legal");

  if (isAuthOrLegalPage) {
    const pageKey = pathname.startsWith("/auth") ? "/auth" : "/legal";
    return (
      <div className="workspace-theme min-h-screen">
        <div key={pageKey} className={`route-surface ${routeChanging ? "route-fade-out" : "route-fade-in"}`}>
          {children}
        </div>
      </div>
    );
  }

  // Prevent flash of secure content if unauthenticated
  if (authenticated === null) {
    return (
      <div className="workspace-theme min-h-screen bg-bg flex items-center justify-center">
        <div className="text-cyanx font-semibold tracking-widest text-xs uppercase animate-pulse">
          Securing session...
        </div>
      </div>
    );
  }

  if (!authenticated) {
    return (
      <div className="workspace-theme min-h-screen bg-bg flex items-center justify-center">
        <div className="text-cyanx font-semibold tracking-widest text-xs uppercase animate-pulse">
          Redirecting to Gateway...
        </div>
      </div>
    );
  }

  // Filter responsive icons and gradients based on screen size
  const responsiveItems = isMobile
    ? dockNavItems.filter((item) => item.originalIndex >= 3)
    : dockNavItems;

  return (
    <div className="workspace-theme min-h-screen bg-bg relative">
      {/* Main Full-Width Content */}
      <main className="pb-20 pl-0 relative z-10 pt-6">
        {/* Brand mark logo in normal document flow so it scrolls with UI and pushes content down properly */}
        {!(pathname.startsWith("/auth") || pathname.startsWith("/legal")) && (
          <div className="hidden md:block px-8 mb-4">
            <Link href="/" prefetch className="inline-block touch-manipulation" onMouseEnter={() => router.prefetch("/")}>
              <img src="/brand/astra-scan.png" alt="ASTRA SCAN" className="brand-mark !relative !block" />
            </Link>
          </div>
        )}

        <div key={pathname} className={`route-surface ${routeChanging ? "route-fade-out" : "route-fade-in"}`}>
          {children}
        </div>
      </main>

      {/* Interactive Glossy Navigation Dock fixed at the bottom center of the screen */}
      {!(pathname.startsWith("/auth") || pathname.startsWith("/legal")) && (
        <>
          <div className="fixed bottom-12 left-1/2 -translate-x-1/2 z-50 flex items-center justify-center w-full max-w-max px-4">
            <Dock>
              {responsiveItems.map((item, idx) => {
                if (item.divider) {
                  return <DockDivider key={`divider-${idx}`} />;
                }

                const Icon = item.icon;
                const active = pathname === item.href || (item.href !== "/" && pathname.startsWith(item.href));

                const handleClick = () => {
                  if (item.href === "logout") {
                    handleLogout();
                  } else if (item.href !== "#") {
                    router.push(item.href);
                    setRouteChanging(true);
                  }
                };

                const gradientUrl = gradients[item.originalIndex];

                return (
                  <DockCard
                    key={item.originalIndex}
                    id={`${item.originalIndex}`}
                    active={active}
                    label={item.label}
                    onClick={handleClick}
                  >
                    <DockCardInner src={gradientUrl!} id={`${item.originalIndex}`}>
                      {Icon && <Icon className="h-8 w-8 fill-black stroke-black rounded-full" />}
                    </DockCardInner>
                  </DockCard>
                );
              })}
            </Dock>
          </div>

          {/* Footer bar styled fixed at bottom-0 */}
          <div className="fixed inset-x-0 bottom-0 z-30 border-t border-line/60 bg-[linear-gradient(180deg,rgba(8,20,24,.92),rgba(6,8,10,.95))] px-4 py-2 backdrop-blur-md">
            <div className="mx-auto flex max-w-7xl items-center justify-center gap-2 text-[11px] font-medium uppercase tracking-[0.16em] text-[#AEB8B6]">
              <img src="/brand/astra-scan.png" alt="ASTRA SCAN" className="h-5 w-auto object-contain" />
              <span>Test on authorised targets only.</span>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
