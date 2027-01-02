"use client";

import { useEffect, useState } from "react";

export function ThemeToggle() {
  const [dark, setDark] = useState(false);

  // Synchronise l'état sur la classe déjà posée par le script anti-flash.
  useEffect(() => {
    setDark(document.documentElement.classList.contains("dark"));
  }, []);

  function toggle() {
    const next = !dark;
    setDark(next);
    const root = document.documentElement;
    root.classList.toggle("dark", next);
    try { localStorage.setItem("nz-theme", next ? "dark" : "light"); } catch { /* ignore */ }
  }

  return (
    <button
      onClick={toggle}
      title={dark ? "Passer en clair" : "Passer en sombre"}
      aria-label="Basculer le thème"
      aria-pressed={dark}
      className="relative flex h-8 w-14 items-center rounded-full bg-nzoyi-ink/90 px-1 transition"
    >
      {/* icônes fixes aux extrémités */}
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}
           className="absolute left-1.5 h-3.5 w-3.5 text-amber-300">
        <circle cx="12" cy="12" r="4" />
        <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"
              strokeLinecap="round" />
      </svg>
      <svg viewBox="0 0 24 24" fill="currentColor"
           className="absolute right-1.5 h-3.5 w-3.5 text-slate-300">
        <path d="M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z" />
      </svg>
      {/* pastille coulissante */}
      <span
        className={`z-10 h-6 w-6 rounded-full bg-white shadow transition-transform duration-200 ${
          dark ? "translate-x-6" : "translate-x-0"
        }`}
      />
    </button>
  );
}
