"use client";

import { useState } from "react";
import { api, ADResult } from "@/lib/api";
import { SeverityBadge } from "@/components/ui";

function readFile(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result || ""));
    r.onerror = reject;
    r.readAsText(file);
  });
}

export default function ADPage() {
  const [tid, setTid] = useState("");
  const [bh, setBh] = useState("");
  const [cp, setCp] = useState("");
  const [owned, setOwned] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [res, setRes] = useState<ADResult | null>(null);

  const run = async () => {
    setBusy(true); setErr(null); setRes(null);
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
    try {
      await api.adIngest(taskId, { bloodhound, certipy, owned: ownedList.length ? ownedList : null });
      setRes(await api.adResult(taskId));
    } catch (e: any) {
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

      <div className="card space-y-4">
        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <label className="text-xs text-nzoyi-slate">ID de tâche (optionnel)</label>
            <input className="input mt-1 w-full" placeholder="ad-adhoc"
                   value={tid} onChange={(e) => setTid(e.target.value)} />
          </div>
          <div>
            <label className="text-xs text-nzoyi-slate">Comptes possédés (optionnel, séparés par virgule)</label>
            <input className="input mt-1 w-full" placeholder="LOW@CORP.LOCAL, SVC@CORP.LOCAL"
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
                <label className="text-xs text-nzoyi-slate">{f.label}</label>
                <input type="file" accept=".json,application/json" className="text-xs"
                  onChange={async (e) => { const fl = e.target.files?.[0]; if (fl) f.set(await readFile(fl)); }} />
              </div>
              <textarea className="input mt-1 h-36 w-full font-mono text-xs"
                placeholder='{"data":[...],"meta":{...}}'
                value={f.val} onChange={(e) => f.set(e.target.value)} />
            </div>
          ))}
        </div>

        <div className="flex items-center gap-3">
          <button className="btn btn-primary" onClick={run} disabled={busy}>
            {busy ? "Analyse…" : "Analyser"}
          </button>
          {err && <span className="text-sm text-nzoyi-danger">{err}</span>}
        </div>
      </div>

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

          {res!.paths.length > 0 && (
            <div className="card">
              <h2 className="mb-3 text-lg font-semibold">Chemins vers Tier-0 ({res!.paths.length})</h2>
              <div className="space-y-3">
                {res!.paths.map((p, i) => (
                  <div key={i} className="rounded-lg border border-nzoyi-line p-3">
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
                  <div key={i} className="flex items-start gap-3 rounded-lg border border-nzoyi-line p-3">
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
        </>
      )}
    </div>
  );
}
