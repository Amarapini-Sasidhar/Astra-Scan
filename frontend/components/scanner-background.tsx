"use client";

import React from "react";

export function ScannerBackground() {
  return (
    <div className="scanner-container">
      <div className="scanner-grid" />
      <div className="scanner-sweep" />
      <div className="radar-sweep">
        <div className="radar-ring" />
        <div className="radar-ring" />
        <div className="radar-ring" />
        <div className="radar-ring" />
      </div>
    </div>
  );
}
