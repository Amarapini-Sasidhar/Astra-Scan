"use client";

import React from "react";
import dynamic from "next/dynamic";

const AuthContainer = dynamic(
  () => import("@/components/auth-container").then((mod) => mod.AuthContainer),
  { ssr: false }
);

export default function ForgotPasswordPage() {
  return <AuthContainer initialMode="forgot" />;
}
