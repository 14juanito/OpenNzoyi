import { ReactNode } from "react";

/* ───────────────────────── badges (conservés) ───────────────────────── */
const SEV: Record<string, string> = {
  critical: "bg-nzoyi-danger/10 text-nzoyi-danger",
  high: "bg-nzoyi-orange/10 text-nzoyi-orange",
  medium: "bg-nzoyi-amber/10 text-nzoyi-amber",
  low: "bg-nzoyi-slate/10 text-nzoyi-slate",
  info: "bg-nzoyi-ink/5 text-nzoyi-slate",
};

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span className={`badge ${SEV[severity] ?? SEV.info}`}>
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {severity}
    </span>
  );
}

const STATUS: Record<string, string> = {
  running: "text-nzoyi-orange",
  done: "text-nzoyi-success",
  failed: "text-nzoyi-danger",
  killed: "text-nzoyi-danger",
  pending: "text-nzoyi-slate",
  paused: "text-nzoyi-slate",
};

export function StatusDot({ status }: { status: string }) {
  return (
    <span className={`badge ${STATUS[status] ?? "text-nzoyi-slate"}`}>
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {status}
    </span>
  );
}

export function StatCard({
  label, value, hint, accent, children,
}: {
  label: string; value: ReactNode; hint?: ReactNode; accent?: boolean; children?: ReactNode;
}) {
  return (
    <div className={`card ${accent ? "bg-nzoyi-orange text-white border-nzoyi-orange" : ""}`}>
      <p className={`text-sm ${accent ? "text-white/80" : "text-nzoyi-slate"}`}>{label}</p>
      <p className="mt-2 text-3xl font-bold tracking-tight">{value}</p>
      {hint && <p className={`mt-1 text-xs ${accent ? "text-white/80" : "text-nzoyi-slate"}`}>{hint}</p>}
      {children}
    </div>
  );
}

/* ───────────────────── contrôle segmenté (onglets) ───────────────────── */
export function SegmentedTabs({
  tabs, active, onChange,
}: {
  tabs: string[]; active: string; onChange: (t: string) => void;
}) {
  return (
    <div className="inline-flex items-center gap-1 rounded-full border border-nzoyi-border bg-nzoyi-card p-1">
      {tabs.map((t) => (
        <button
          key={t}
          onClick={() => onChange(t)}
          className={`rounded-full px-4 py-1.5 text-sm font-medium transition ${
            active === t
              ? "bg-nzoyi-ink text-white shadow-sm"
              : "text-nzoyi-slate hover:text-nzoyi-ink"
          }`}
        >
          {t}
        </button>
      ))}
    </div>
  );
}

/* ───────────────────────── jauge circulaire ──────────────────────────── */
export function CircularGauge({
  pct, size = 56, stroke = 6, accent = "orange", label,
}: {
  pct: number; size?: number; stroke?: number;
  accent?: "orange" | "ink" | "slate"; label?: ReactNode;
}) {
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const clamped = Math.max(0, Math.min(100, pct));
  const dash = (clamped / 100) * c;
  const col =
    accent === "ink" ? "#1F2937" : accent === "slate" ? "#9CA3AF" : "#F59E0B";
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="rgb(var(--nz-border))" strokeWidth={stroke} />
        <circle
          cx={size / 2} cy={size / 2} r={r} fill="none" stroke={col} strokeWidth={stroke}
          strokeLinecap="round" strokeDasharray={`${dash} ${c}`}
        />
      </svg>
      <div className="absolute inset-0 flex items-center justify-center text-xs font-bold">
        {label ?? `${Math.round(clamped)}%`}
      </div>
    </div>
  );
}

/* ─────────────── ligne de progression (libellé + valeur + jauge) ─────── */
export function ProgressRow({
  title, value, sub, pct, gaugeLabel, accent = "orange",
}: {
  title: string; value: ReactNode; sub?: ReactNode; pct: number;
  gaugeLabel?: ReactNode; accent?: "orange" | "ink" | "slate";
}) {
  const barCol =
    accent === "ink" ? "bg-nzoyi-ink" : accent === "slate" ? "bg-nzoyi-slate" : "bg-nzoyi-orange";
  return (
    <div className="flex items-center gap-4">
      <div className="min-w-0 flex-1">
        <p className="text-sm text-nzoyi-slate">{title}</p>
        <div className="mt-1 flex items-baseline gap-1.5">
          <span className="text-xl font-bold">{value}</span>
          {sub && <span className="text-xs text-nzoyi-slate">{sub}</span>}
        </div>
        <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-nzoyi-bg">
          <div className={`h-full rounded-full ${barCol}`}
               style={{ width: `${Math.max(0, Math.min(100, pct))}%` }} />
        </div>
      </div>
      <CircularGauge pct={pct} accent={accent} label={gaugeLabel} />
    </div>
  );
}

/* ─────────────────── bande de jours (série / streak) ─────────────────── */
export type DayMark = { label: string; state: "ok" | "now" | "todo" | "miss" };
export function DayStrip({ days }: { days: DayMark[] }) {
  return (
    <div className="flex items-center gap-2">
      {days.map((d, i) => {
        const base = "flex h-10 w-10 items-center justify-center rounded-full text-sm font-semibold";
        if (d.state === "now")
          return (
            <span key={i} className={`${base} bg-nzoyi-ink text-nzoyi-orange`}>
              <svg viewBox="0 0 24 24" fill="currentColor" className="h-4 w-4">
                <path d="M12 2s4 4 4 8a4 4 0 01-8 0c0-1 .5-2 .5-2S7 10 7 13a5 5 0 0010 0c0-5-5-11-5-11z" />
              </svg>
            </span>
          );
        if (d.state === "ok")
          return (
            <span key={i} className={`${base} bg-white/90 text-nzoyi-ink`}>
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={3}
                   className="h-4 w-4"><path d="M5 13l4 4L19 7" strokeLinecap="round" strokeLinejoin="round" /></svg>
            </span>
          );
        if (d.state === "miss")
          return <span key={i} className={`${base} bg-white/40 text-white/70`}>{d.label}</span>;
        return <span key={i} className={`${base} border border-white/50 text-white/80`}>{d.label}</span>;
      })}
    </div>
  );
}

/* ───────────────── sparkline lissée (SVG, sans dépendance) ───────────── */
export function Sparkline({
  data, width = 560, height = 150, highlight,
}: {
  data: number[]; width?: number; height?: number; highlight?: number;
}) {
  if (data.length < 2) return <div style={{ height }} />;
  const pad = 16;
  const max = Math.max(...data, 1);
  const min = Math.min(...data, 0);
  const span = max - min || 1;
  const xs = data.map((_, i) => pad + (i * (width - 2 * pad)) / (data.length - 1));
  const ys = data.map((v) => height - pad - ((v - min) / span) * (height - 2 * pad));
  // Catmull-Rom → Bézier pour une courbe lissée.
  let d = `M ${xs[0]} ${ys[0]}`;
  for (let i = 0; i < data.length - 1; i++) {
    const x0 = xs[i === 0 ? 0 : i - 1], y0 = ys[i === 0 ? 0 : i - 1];
    const x1 = xs[i], y1 = ys[i];
    const x2 = xs[i + 1], y2 = ys[i + 1];
    const x3 = xs[i + 2 >= data.length ? data.length - 1 : i + 2];
    const y3 = ys[i + 2 >= data.length ? data.length - 1 : i + 2];
    const c1x = x1 + (x2 - x0) / 6, c1y = y1 + (y2 - y0) / 6;
    const c2x = x2 - (x3 - x1) / 6, c2y = y2 - (y3 - y1) / 6;
    d += ` C ${c1x} ${c1y}, ${c2x} ${c2y}, ${x2} ${y2}`;
  }
  const area = `${d} L ${xs[xs.length - 1]} ${height - pad} L ${xs[0]} ${height - pad} Z`;
  return (
    <svg width="100%" viewBox={`0 0 ${width} ${height}`} className="overflow-visible">
      <defs>
        <linearGradient id="spark" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#F59E0B" stopOpacity="0.18" />
          <stop offset="100%" stopColor="#F59E0B" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={area} fill="url(#spark)" />
      <path d={d} fill="none" stroke="rgb(var(--nz-ink))" strokeWidth={2.5} strokeLinecap="round" />
      {data.map((_, i) => (
        <circle key={i} cx={xs[i]} cy={ys[i]} r={highlight === i ? 5 : 3}
                fill={highlight === i ? "#F59E0B" : "rgb(var(--nz-card))"} stroke="rgb(var(--nz-ink))" strokeWidth={2} />
      ))}
    </svg>
  );
}

/* ───────────────────────────── chip / puce ───────────────────────────── */
export function Chip({ dot, children }: { dot?: string; children: ReactNode }) {
  return (
    <span className="inline-flex items-center gap-2 rounded-xl border border-nzoyi-border bg-nzoyi-card px-3 py-2 text-sm">
      {dot && <span className="h-2 w-2 rounded-full" style={{ background: dot }} />}
      {children}
    </span>
  );
}

/* ───────────────────────── bouton icône rond ─────────────────────────── */
export function IconButton({
  children, onClick, title,
}: { children: ReactNode; onClick?: () => void; title?: string }) {
  return (
    <button onClick={onClick} title={title}
            className="flex h-9 w-9 items-center justify-center rounded-full border border-nzoyi-border bg-nzoyi-card text-nzoyi-slate transition hover:text-nzoyi-ink">
      {children}
    </button>
  );
}
