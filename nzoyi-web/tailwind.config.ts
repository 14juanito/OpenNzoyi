import type { Config } from "tailwindcss";

// Palette OpenNzoyi — extraite du logo (abeille orange sur fond clair).
const config: Config = {
  darkMode: "class",
  content: [
    "./app/**/*.{ts,tsx}",
    "./components/**/*.{ts,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        // Tokens pilotés par variables CSS (voir globals.css) → thème clair/sombre
        // swappable via la classe `.dark` sur <html>, sans toucher les composants.
        nzoyi: {
          orange: "rgb(var(--nz-orange) / <alpha-value>)",   // accent principal (abeille)
          amber: "rgb(var(--nz-amber) / <alpha-value>)",     // variante accent
          ink: "rgb(var(--nz-ink) / <alpha-value>)",         // texte / structure
          slate: "rgb(var(--nz-slate) / <alpha-value>)",     // texte secondaire
          bg: "rgb(var(--nz-bg) / <alpha-value>)",           // fond principal
          card: "rgb(var(--nz-card) / <alpha-value>)",       // cartes
          success: "rgb(var(--nz-success) / <alpha-value>)", // succès
          danger: "rgb(var(--nz-danger) / <alpha-value>)",   // alerte
          border: "rgb(var(--nz-border) / <alpha-value>)",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "monospace"],
      },
      borderRadius: {
        xl: "1rem",
        "2xl": "1.5rem",
      },
    },
  },
  plugins: [],
};

export default config;
