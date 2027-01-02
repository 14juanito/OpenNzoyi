"use client";

import { useState } from "react";
import { api, ADResult } from "@/lib/api";
import { SeverityBadge } from "@/components/ui";
import { Terminal, TermLine } from "@/components/terminal";

function readFile(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result || ""));
    r.onerror = reject;
    r.readAsText(file);
  });
}

const SEV_KIND: Record<string, TermLine["kind"]> = {
  critical: "err", high: "err", medium: "warn", low: "info", info: "info",
};

export default function ADPage() {
  const [tid, setTid] = useState("");
  const [bh, setBh] = useState("");
  const [cp, setCp] = useState("");
  const [owned, setOwned] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [res, setRes] = useState<ADResult | null>(null);
  const [lines, setLines] = useState<TermLine[]>([]);
  const [help, setHelp] = useState(false);

  const now = () => new Date().toTimeString().slice(0, 8);
  const push = (kind: TermLine["kind"], text: string) =>
    setLines((l) => [...l, { ts: now(), kind, text }]);

  const run = async () => {
    setBusy(true); setErr(null); setRes(null); setLines([]);
    let bloodhound: any = null, certipy: any = null;
    try {
      if (bh.trim()) bloodhound = JSON.parse(bh);
      if (cp.trim()) certipy = JSON.parse(cp);
    } catch (e: any) {
      setErr("JSON invalide : " + (e?.message || "")); setBusy(false); return;
    }
    if (!bloodhound && !certipy) { setErr("Fournir un export BloodHound et/ou Certipy."); setBusy(false); return; }
    const taskId = tid.trim() || "ad-adhoc";
    const ownedList = owned.split(",").map((s) => s.trim()).filter(Boolean);
    push("cmd", `nzoyi ad-analyze ${taskId}`);
    push("info", `ingestion : bloodhound=${bloodhound ? "oui" : "non"} · certipy=${certipy ? "oui" : "non"}${ownedList.length ? ` · possédés=${ownedList.length}` : ""}`);
    try {
      await api.adIngest(taskId, { bloodhound, certipy, owned: ownedList.length ? ownedList : null });
      const r = await api.adResult(taskId);
      setRes(r);
      const st = r.summary.stats;
      push("ok", `graphe : ${st.user ?? 0} users · ${st.group ?? 0} groupes · ${st.computer ?? 0} ordinateurs · ${st.edges ?? 0} arêtes`);
      // Sévérité comptée sur les élévations elles-mêmes (pas les findings agrégés).
      const bySev: Record<string, number> = {};
      r.escalations.forEach((e) => { bySev[e.severity] = (bySev[e.severity] || 0) + 1; });
      const order = ["critical", "high", "medium", "low", "info"];
      const sevStr = order.filter((k) => bySev[k]).map((k) => `${bySev[k]} ${k}`).join(", ");
      if (r.summary.escalations > 0) push("warn", `élévations : ${r.summary.escalations}${sevStr ? ` (${sevStr})` : ""}`);
      else push("skip", "élévations : aucune");
      r.escalations.forEach((e) =>
        push(SEV_KIND[e.severity] || "warn", `${e.kind.toUpperCase()} · ${e.title} @ ${e.target}`));
      if (r.summary.paths > 0) {
        push("run", `chemins vers Tier-0 : ${r.summary.paths} (plus court ${r.summary.shortest_path} étape(s))`);
        r.paths.forEach((p) => push("intent", `${p.start} → ${p.target} (${p.length} étape(s))`));
      } else push("skip", "chemins Tier-0 : aucun");
      if (r.summary.tier0_targets?.length)
        push("info", `cibles Tier-0 : ${r.summary.tier0_targets.join(", ")}`);
      push("ok", `terminé : ${r.escalations.length} élévation(s) · ${r.paths.length} chemin(s)`);
    } catch (e: any) {
      push("err", `échec de l'analyse : ${e?.message || "erreur"}`);
      setErr(e?.message || "échec de l'analyse");
    } finally {
      setBusy(false);
    }
  };

  const s = res?.summary;
  const cards = s
    ? [
        { label: "Utilisateurs", value: s.stats.user ?? 0 },
        { label: "Groupes", value: s.stats.group ?? 0 },
        { label: "Ordinateurs", value: s.stats.computer ?? 0 },
        { label: "Élévations", value: s.escalations, cls: "text-nzoyi-danger" },
        { label: "Chemins Tier-0", value: s.paths, cls: "text-nzoyi-orange" },
        { label: "Plus court", value: s.shortest_path ?? "—", cls: "text-nzoyi-amber" },
      ]
    : [];

  return (
    <div className="mx-auto max-w-7xl space-y-5">
      <div>
        <h1 className="text-2xl font-bold">Active Directory</h1>
        <p className="text-sm text-nzoyi-slate">
          Analyse hors-ligne d'exports BloodHound (SharpHound) et Certipy : élévations et chemins vers Tier-0.
        </p>
      </div>

      {/* Aide : générer les exports (repliable) */}
      <div className="card">
        <button onClick={() => setHelp((h) => !h)}
          className="flex w-full items-center justify-between text-sm font-medium">
          <span className="flex items-center gap-2">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} className="h-4 w-4 text-nzoyi-orange">
              <circle cx="12" cy="12" r="10" /><path d="M12 16v-4M12 8h.01" strokeLinecap="round" />
            </svg>
            Comment générer les exports (en lab)
          </span>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}
               className={`h-4 w-4 text-nzoyi-slate transition ${help ? "rotate-180" : ""}`}>
            <path d="M6 9l6 6 6-6" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </button>
        {help && (
          <div className="mt-3 space-y-2 border-t border-nzoyi-border pt-3 font-mono text-xs text-nzoyi-slate">
            <p><span className="text-nzoyi-ink">BloodHound</span> (collecteur SharpHound) :</p>
            <pre className="overflow-x-auto rounded-lg bg-nzoyi-bg p-2">SharpHound.exe -c All --zipfilename corp
# ou Python : bloodhound-python -d corp.local -u user -p pass -c All -ns &lt;DC-IP&gt;</pre>
            <p className="pt-1"><span className="text-nzoyi-ink">Certipy</span> (ADCS) :</p>
            <pre className="overflow-x-auto rounded-lg bg-nzoyi-bg p-2">certipy find -u user@corp.local -p pass -dc-ip &lt;DC-IP&gt; -json -output certipy</pre>
            <p className="pt-1">Chargez ensuite les fichiers JSON ci-dessous. Tout est analysé hors-ligne — rien n'est envoyé à la cible.</p>
          </div>
        )}
      </div>

      <div className="card space-y-4">
        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <label className="label">ID de tâche <span className="text-nzoyi-slate">(optionnel)</span></label>
            <input className="input" placeholder="ad-adhoc"
                   value={tid} onChange={(e) => setTid(e.target.value)} />
          </div>
          <div>
            <label className="label">Comptes possédés <span className="text-nzoyi-slate">(optionnel, séparés par virgule)</span></label>
            <input className="input" placeholder="LOW@CORP.LOCAL, SVC@CORP.LOCAL"
                   value={owned} onChange={(e) => setOwned(e.target.value)} />
          </div>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          {[
            { label: "Export BloodHound (JSON)", val: bh, set: setBh },
            { label: "Export Certipy (JSON)", val: cp, set: setCp },
          ].map((f) => (
            <div key={f.label}>
              <div className="flex items-center justify-between">
                <label className="text-xs font-medium text-nzoyi-ink">{f.label}</label>
                <input type="file" accept=".json,application/json"
                  className="text-xs text-nzoyi-slate file:mr-2 file:rounded file:border-0 file:bg-nzoyi-bg file:px-2 file:py-1 file:text-nzoyi-ink"
                  onChange={async (e) => { const fl = e.target.files?.[0]; if (fl) f.set(await readFile(fl)); }} />
              </div>
              <textarea className="input mt-1 h-36 font-mono text-xs"
                placeholder='{"data":[...],"meta":{...}}'
                value={f.val} onChange={(e) => f.set(e.target.value)} />
            </div>
          ))}
        </div>

        <div className="flex items-center gap-3">
          <button className="btn-primary" onClick={run} disabled={busy}>
            {busy ? "Analyse…" : "Analyser"}
          </button>
          {err && <span className="text-sm text-nzoyi-danger">{err}</span>}
        </div>
      </div>

      {/* Terminal live — déroulé réel de l'analyse */}
      {lines.length > 0 && (
        <Terminal title={`ad-analyze ${tid.trim() || "ad-adhoc"}`} subtitle="analyse hors-ligne"
                  running={busy} lines={lines} height="h-[320px]" />
      )}

      {s && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
            {cards.map((c) => (
              <div key={c.label} className="card py-4">
                <p className="text-xs text-nzoyi-slate">{c.label}</p>
                <p className={`mt-1 text-xl font-bold ${(c as any).cls || "text-nzoyi-ink"}`}>{c.value}</p>
              </div>
            ))}
          </div>

          {s.tier0_targets?.length > 0 && (
            <div className="card">
              <p className="mb-2 text-sm font-semibold">Cibles Tier-0 ({s.tier0_targets.length})</p>
              <div className="flex flex-wrap gap-2">
                {s.tier0_targets.map((t) => (
                  <span key={t} className="rounded-full bg-nzoyi-danger/10 px-2.5 py-1 font-mono text-xs text-nzoyi-danger">{t}</span>
                ))}
              </div>
            </div>
          )}

          {res!.paths.length > 0 && (
            <div className="card">
              <h2 className="mb-3 text-lg font-semibold">Chemins vers Tier-0 ({res!.paths.length})</h2>
              <div className="space-y-3">
                {res!.paths.map((p, i) => (
                  <div key={i} className="rounded-lg border border-nzoyi-border p-3">
                    <div className="mb-2 flex items-center gap-2 text-xs text-nzoyi-slate">
                      <span className="rounded bg-nzoyi-danger/10 px-2 py-0.5 text-nzoyi-danger">
                        {p.length} étape(s)
                      </span>
                      <span>{p.start} → {p.target}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1 text-sm">
                      {p.steps.map((st, k) => (
                        <span key={k} className="flex items-center gap-1">
                          <span className="font-medium">{st.from}</span>
                          <span className="rounded bg-nzoyi-orange/10 px-1.5 py-0.5 text-xs text-nzoyi-orange">
                            {st.relation}
                          </span>
                          {k === p.steps.length - 1 && <span className="font-medium">{st.to}</span>}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {res!.escalations.length > 0 && (
            <div className="card">
              <h2 className="mb-3 text-lg font-semibold">Élévations ({res!.escalations.length})</h2>
              <div className="space-y-2">
                {res!.escalations.map((e, i) => (
                  <div key={i} className="flex items-start gap-3 rounded-lg border border-nzoyi-border p-3">
                    <SeverityBadge severity={e.severity} />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium">{e.title}</span>
                        {e.attack.map((a) => (
                          <span key={a} className="rounded bg-nzoyi-ink/5 px-1.5 py-0.5 text-xs text-nzoyi-slate">{a}</span>
                        ))}
                      </div>
                      <p className="text-xs text-nzoyi-slate">{e.target}</p>
                      {e.detail && <p className="mt-1 text-xs text-nzoyi-slate">{e.detail}</p>}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {res!.paths.length === 0 && res!.escalations.length === 0 && (
            <div className="card text-sm text-nzoyi-slate">
              Aucune élévation ni chemin Tier-0 détecté dans cet export.
            </div>
          )}
        </>
      )}
    </div>
  );
}
