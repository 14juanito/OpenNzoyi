"use client";

import { useEffect, useRef } from "react";

export type TermKind = "cmd" | "info" | "run" | "ok" | "skip" | "warn" | "err" | "intent";
export type TermLine = { ts?: string; kind: TermKind; text: string };

const COLOR: Record<TermKind, string> = {
  cmd: "text-nzoyi-amber",
  info: "text-white/70",
  run: "text-emerald-400",
  ok: "text-emerald-400",
  skip: "text-white/40",
  warn: "text-amber-300",
  err: "text-rose-400",
  intent: "text-nzoyi-orange",
};

// Marqueurs ASCII façon console pentest (nmap/msf) — pas d'emoji, pas de symbole unicode.
const GLYPH: Record<TermKind, string> = {
  cmd: "$", info: "[*]", run: "[>]", ok: "[+]", skip: "[-]", warn: "[!]", err: "[x]", intent: "[~]",
};

export function Terminal({
  lines, title = "console", running = false, subtitle, height = "h-[460px]",
}: {
  lines: TermLine[];
  title?: string;
  running?: boolean;
  subtitle?: string;
  height?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => { ref.current?.scrollTo(0, ref.current.scrollHeight); }, [lines]);

  return (
    <div className="overflow-hidden rounded-2xl border border-nzoyi-border bg-[#0d1117] shadow-sm">
      {/* barre de titre */}
      <div className="flex items-center gap-2 border-b border-white/10 bg-white/5 px-4 py-2.5">
        <span className="flex gap-1.5">
          <span className="h-3 w-3 rounded-full bg-rose-500/80" />
          <span className="h-3 w-3 rounded-full bg-amber-400/80" />
          <span className="h-3 w-3 rounded-full bg-emerald-500/80" />
        </span>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8}
             strokeLinecap="round" strokeLinejoin="round" className="ml-1 h-4 w-4 text-white/50">
          <path d="M4 17l6-6-6-6M12 19h8" />
        </svg>
        <span className="font-mono text-xs text-white/70">{title}</span>
        {subtitle && <span className="font-mono text-xs text-white/40">— {subtitle}</span>}
        <span className="ml-auto flex items-center gap-1.5">
          <span className={`h-2 w-2 rounded-full ${running ? "animate-pulse bg-emerald-400" : "bg-white/30"}`} />
          <span className="font-mono text-[11px] text-white/50">{running ? "live" : "idle"}</span>
        </span>
      </div>

      {/* corps */}
      <div ref={ref} className={`${height} overflow-y-auto px-4 py-3 font-mono text-xs leading-relaxed`}>
        {lines.length === 0 && (
          <p className="text-white/40">En attente d'activité…</p>
        )}
        {lines.map((l, i) => (
          <div key={i} className="flex gap-2">
            {l.ts && <span className="shrink-0 text-white/25">{l.ts}</span>}
            <span className={`shrink-0 ${COLOR[l.kind]}`}>{GLYPH[l.kind]}</span>
            <span className={`whitespace-pre-wrap break-words ${l.kind === "info" ? "text-white/80" : COLOR[l.kind]}`}>
              {l.text}
            </span>
          </div>
        ))}
        {running && (
          <div className="flex gap-2 text-white/50">
            <span className="text-nzoyi-amber">$</span>
            <span className="inline-block h-4 w-2 animate-pulse bg-white/60" />
          </div>
        )}
      </div>
    </div>
  );
}
