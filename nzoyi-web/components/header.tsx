"use client";

import Link from "next/link";

export function Header() {
  return (
    <header className="flex items-center justify-between gap-4 px-6 pt-5">
      <div className="flex items-center gap-2">
        <Link href="/" className="flex items-center gap-2 md:hidden">
          <img src="/openzoyi-bee.png" alt="NZOYI" className="h-7 w-7 object-contain" />
          <img src="/openzoyi-wordmark.png" alt="NZOYI" className="h-4 w-auto object-contain" />
        </Link>
        <p className="hidden text-sm text-nzoyi-slate md:block">Voici l'état de vos audits</p>
      </div>

      <div className="flex items-center gap-2">
        {/* bascule de thème (visuel) */}
        <span className="flex items-center gap-2 rounded-full bg-nzoyi-ink px-1 py-1 text-white">
          <span className="flex h-6 w-6 items-center justify-center rounded-full bg-white/10">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} className="h-3.5 w-3.5">
              <path d="M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </span>
          <span className="h-5 w-5 rounded-full bg-white" />
        </span>

        <Link href="/tasks/new"
              className="flex h-9 w-9 items-center justify-center rounded-full bg-nzoyi-ink text-white transition hover:brightness-110"
              title="Nouvelle tâche">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} className="h-4 w-4">
            <path d="M12 5v14M5 12h14" strokeLinecap="round" />
          </svg>
        </Link>
      </div>
    </header>
  );
}
