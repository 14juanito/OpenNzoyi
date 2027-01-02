"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { api, Task, FindingsAgg, AttackCoverage, GlobalTelemetry } from "@/lib/api";
import {
  SegmentedTabs, ProgressRow, DayStrip, DayMark, Sparkline, Chip, StatusDot,
} from "@/components/ui";

const TABS = ["Vue d'ensemble", "Recon", "Exploitation", "Évasion"];

export default function Dashboard() {
  const [tab, setTab] = useState(TABS[0]);
  const [view, setView] = useState<"timeline" | "list">("timeline");
  const [tasks, setTasks] = useState<Task[]>([]);
  const [agg, setAgg] = useState<FindingsAgg | null>(null);
  const [cov, setCov] = useState<AttackCoverage | null>(null);
  const [tel, setTel] = useState<GlobalTelemetry | null>(null);
  const [online, setOnline] = useState<boolean | null>(null);

  useEffect(() => {
    api.listTasks().then((t) => { setTasks(t); setOnline(true); }).catch(() => setOnline(false));
    api.allFindings().then(setAgg).catch(() => {});
    api.attackCoverage().then(setCov).catch(() => {});
    api.telemetry().then(setTel).catch(() => {});
  }, []);

  const done = tasks.filter((t) => t.status === "done").length;
  const running = tasks.filter((t) => t.status === "running").length;

  // KPIs dérivés des vraies données (repli neutre si absent).
  const covPct = cov && cov.techniques_total
    ? (cov.techniques_exercised / cov.techniques_total) * 100 : 0;
  const total = agg?.total ?? 0;
  const pending = agg?.pending ?? 0;
  const verified = Math.max(0, total - pending);
  const verifPct = total ? (verified / total) * 100 : 0;
  const stealth = tel?.avg_stealth_score ?? null;
  const stealthPct = stealth != null ? stealth * 100 : 0;

  // Série d'activité (7 jours) : dérivée des étapes par tâche si dispo.
  const series = buildSeries(tel);
  const maxDayIdx = series.indexOf(Math.max(...series));

  // Bande de série de runs (7 dernières tâches : done = ✓, running = 🔥).
  const days: DayMark[] = buildDayStrip(tasks);
  const streak = days.filter((d) => d.state === "ok").length + (running ? 1 : 0);

  return (
    <div className="mx-auto max-w-[1180px] space-y-6 pb-10">
      {/* en-tête */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">Bonjour, Opérateur</h1>
          <p className="mt-1 text-sm text-nzoyi-slate">
            {online === false
              ? "API injoignable — démarrez nzoyi-api (:8000)."
              : `${running} audit(s) en cours · ${done} terminé(s)`}
          </p>
        </div>
        <SegmentedTabs tabs={TABS} active={tab} onChange={setTab} />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* ── colonne gauche ───────────────────────────────────────── */}
        <div className="space-y-5 lg:col-span-5">
          {/* hero : série de runs */}
          <div className="relative overflow-hidden rounded-2xl bg-nzoyi-orange p-5 text-white shadow-sm">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 rounded-full bg-white/20 px-2.5 py-1 text-xs font-medium">
                <svg viewBox="0 0 24 24" fill="currentColor" className="h-3.5 w-3.5">
                  <path d="M12 2s4 4 4 8a4 4 0 01-8 0c0-1 .5-2 .5-2S7 10 7 13a5 5 0 0010 0c0-5-5-11-5-11z" />
                </svg>
                Série de runs
              </span>
              <Link href="/tasks" className="flex h-8 w-8 items-center justify-center rounded-full bg-white/20 transition hover:bg-white/30">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} className="h-4 w-4">
                  <path d="M7 17L17 7M17 7H8M17 7v9" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </Link>
            </div>
            <div className="mt-3 flex items-end gap-3">
              <span className="text-6xl font-bold leading-none">{streak}</span>
              <span className="pb-1 text-sm text-white/85">
                runs réussis d'affilée<br />sur {done} audit(s) terminé(s)
              </span>
            </div>
            <div className="mt-4">
              <DayStrip days={days} />
            </div>
          </div>

          {/* progression (3 lignes à jauge) */}
          <div className="card space-y-5">
            <ProgressRow
              title="Couverture ATT&CK" accent="orange"
              value={cov ? `${cov.techniques_exercised}/${cov.techniques_total}` : "—"}
              sub="techniques" pct={covPct} />
            <div className="h-px bg-nzoyi-border" />
            <ProgressRow
              title="Findings vérifiés" accent="ink"
              value={total ? `${verified}/${total}` : "—"}
              sub={pending ? `${pending} à re-tester` : "findings"} pct={verifPct}
              gaugeLabel={total ? undefined : "—"} />
            <div className="h-px bg-nzoyi-border" />
            <ProgressRow
              title="Furtivité IDS (évasion)" accent="orange"
              value={stealth != null ? `${Math.round(stealthPct)}%` : "—"}
              sub="score furtivité RL" pct={stealthPct}
              gaugeLabel={stealth != null ? undefined : "—"} />
          </div>

          {/* agent IA */}
          <div className="card">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-nzoyi-ink text-nzoyi-orange">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} className="h-4 w-4">
                    <path d="M12 2l2.4 7.4H22l-6 4.6 2.3 7.4-6.3-4.6-6.3 4.6L8 14 2 9.4h7.6z" strokeLinejoin="round" />
                  </svg>
                </span>
                <div>
                  <p className="text-sm font-semibold leading-tight">Agent principal</p>
                  <p className="flex items-center gap-1.5 text-xs text-nzoyi-slate">
                    <span className={`inline-block h-2 w-2 rounded-full ${
                      online === false ? "bg-nzoyi-danger" : online ? "bg-nzoyi-success" : "bg-nzoyi-slate"}`} />
                    {online === false ? "Hors ligne — API injoignable" : "En ligne · orchestrateur"}
                  </p>
                </div>
              </div>
              <Link href="/chat" className="text-nzoyi-slate hover:text-nzoyi-ink">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} className="h-4 w-4">
                  <path d="M7 17L17 7M17 7H8M17 7v9" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </Link>
            </div>
            <p className="mt-3 text-sm text-nzoyi-ink">
              {pending > 0
                ? `Vous avez ${pending} finding(s) à re-tester. Confirmez la reproductibilité avant le rapport.`
                : "Aucun finding en attente. Lancez un audit ou enrichissez les CVE/KEV."}
            </p>
            <div className="mt-3 grid grid-cols-2 gap-2">
              <Chip dot="#F59E0B">Re-test findings · {pending}</Chip>
              <Chip dot="rgb(var(--nz-ink))">Enrichir CVE/KEV</Chip>
            </div>
            <div className="mt-3 flex gap-2">
              <Link href="/chat" className="btn-primary flex-1">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} className="h-4 w-4">
                  <path d="M21 11.5a8.38 8.38 0 01-.9 3.8 8.5 8.5 0 01-7.6 4.7 8.38 8.38 0 01-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 01-.9-3.8 8.5 8.5 0 014.7-7.6 8.38 8.38 0 013.8-.9h.5a8.48 8.48 0 018 8v.5z" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
                Ouvrir le chat
              </Link>
              <Link href="/tasks/new" className="btn-ghost flex-1">Nouvelle tâche</Link>
            </div>
          </div>
        </div>

        {/* ── colonne droite ───────────────────────────────────────── */}
        <div className="space-y-5 lg:col-span-7">
          {/* activité de la tâche (timeline / liste) */}
          <div className="card">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="font-semibold">Activité de la campagne</h2>
                <p className="text-xs text-nzoyi-slate">Phases du kill-chain · temps réel</p>
              </div>
              <div className="inline-flex rounded-full border border-nzoyi-border p-0.5 text-xs">
                {(["timeline", "list"] as const).map((v) => (
                  <button key={v} onClick={() => setView(v)}
                    className={`rounded-full px-3 py-1 font-medium capitalize transition ${
                      view === v ? "bg-nzoyi-ink text-white" : "text-nzoyi-slate"}`}>
                    {v === "timeline" ? "Timeline" : "Liste"}
                  </button>
                ))}
              </div>
            </div>

            <div className="mt-4 flex gap-6 text-sm">
              <KPI dot="#F59E0B" label="Progression" value={`${Math.round(covPct)}%`} />
              <KPI dot="rgb(var(--nz-ink))" label="Étapes" value={tel ? `${tel.total_steps}` : "—"} />
              <KPI dot="#9CA3AF" label="En attente" value={`${pending}`} />
            </div>

            {view === "timeline" ? (
              <PhaseTimeline active={tab} hasActivity={(tel?.total_steps ?? 0) > 0 || tasks.length > 0} />
            ) : (
              <RecentTasks tasks={tasks} />
            )}
          </div>

          {/* activité d'audit (sparkline) */}
          <div className="card">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="font-semibold">Activité d'exploration</h2>
                <p className="text-xs text-nzoyi-slate">étapes réparties par tâche</p>
              </div>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-bold">{tel ? tel.total_steps : "—"}</span>
              <span className="text-xs text-nzoyi-slate">étapes au total · {tel?.tasks ?? 0} tâche(s)</span>
            </div>
            {tel && tel.total_steps > 0 ? (
              <div className="mt-2">
                <Sparkline data={series} highlight={maxDayIdx} />
              </div>
            ) : (
              <p className="mt-4 text-sm text-nzoyi-slate">Aucune activité — lancez un audit.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function KPI({ dot, label, value }: { dot: string; label: string; value: string }) {
  return (
    <div>
      <p className="flex items-center gap-1.5 text-xs text-nzoyi-slate">
        <span className="h-2 w-2 rounded-full" style={{ background: dot }} /> {label}
      </p>
      <p className="mt-0.5 text-xl font-bold">{value}</p>
    </div>
  );
}

const PHASES = [
  { key: "Recon", label: "Reconnaissance" },
  { key: "Exploitation", label: "Exploitation" },
  { key: "Évasion", label: "Évasion IDS" },
];

function PhaseTimeline({ active, hasActivity }: { active: string; hasActivity: boolean }) {
  if (!hasActivity)
    return (
      <div className="mt-5 rounded-xl border border-dashed border-nzoyi-border bg-nzoyi-bg/40 p-6 text-center">
        <p className="text-sm text-nzoyi-slate">Aucune campagne active.</p>
        <p className="mt-1 text-xs text-nzoyi-slate">Lancez un audit pour voir les phases du kill-chain.</p>
      </div>
    );
  // Phases du kill-chain (réelles dans le pipeline NZOYI) ; pas d'horaires inventés.
  return (
    <div className="mt-5 rounded-xl border border-nzoyi-border bg-nzoyi-bg/40 p-4">
      <div className="flex items-center gap-2">
        {PHASES.map((p, i) => {
          const on = active === "Vue d'ensemble" || active === p.key;
          return (
            <div key={p.key} className="flex flex-1 items-center gap-2">
              <span className={`flex-1 rounded-full px-3 py-1.5 text-center text-xs font-medium shadow-sm ${
                on ? "bg-nzoyi-ink text-white" : "bg-nzoyi-card text-nzoyi-slate"}`}>
                {p.label}
              </span>
              {i < PHASES.length - 1 && (
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}
                     className="h-4 w-4 shrink-0 text-nzoyi-slate">
                  <path d="M9 6l6 6-6 6" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function RecentTasks({ tasks }: { tasks: Task[] }) {
  if (!tasks.length)
    return <p className="py-10 text-center text-sm text-nzoyi-slate">Aucune tâche. Créez un audit pour commencer.</p>;
  return (
    <div className="mt-4 divide-y divide-nzoyi-border">
      {tasks.slice(0, 5).map((t) => (
        <Link key={t.id} href={`/tasks/${t.id}`}
              className="flex items-center justify-between py-2.5 text-sm transition hover:text-nzoyi-orange">
          <span className="min-w-0">
            <span className="font-medium">{t.name}</span>
            <span className="ml-2 font-mono text-xs text-nzoyi-slate">{t.target}</span>
          </span>
          <StatusDot status={t.status} />
        </Link>
      ))}
    </div>
  );
}

/* série d'activité 7 points, dérivée de la télémétrie si dispo, sinon plate. */
function buildSeries(tel: GlobalTelemetry | null): number[] {
  if (tel && tel.per_task.length) {
    const vals = tel.per_task.map((p) => p.steps || 0);
    const out = [0, 0, 0, 0, 0, 0, 0];
    vals.forEach((v, i) => { out[i % 7] += v; });
    if (out.some((v) => v > 0)) return out;
  }
  return [0, 0, 0, 0, 0, 0, 0]; // aucune donnée → plat (pas de forme inventée)
}

/* 7 dernières tâches → bande de série (done ✓, running 🔥, sinon à venir). */
function buildDayStrip(tasks: Task[]): DayMark[] {
  const L = ["L", "M", "M", "J", "V", "S", "D"];
  const recent = tasks.slice(-7);
  return L.map((label, i) => {
    const t = recent[i];
    if (!t) return { label, state: "todo" };
    if (t.status === "running") return { label, state: "now" };
    if (t.status === "done") return { label, state: "ok" };
    if (t.status === "failed" || t.status === "killed") return { label, state: "miss" };
    return { label, state: "todo" };
  });
}
