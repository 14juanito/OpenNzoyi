"use client";

import { useState } from "react";
import { api, WebScanSummary, WebResult } from "@/lib/api";
import { SeverityBadge } from "@/components/ui";

const CLASSES = ["xss", "sqli", "ssti", "lfi", "open_redirect", "ssrf", "cmdi"];

export default function WebPage() {
  const [seed, setSeed] = useState("");
  const [tid, setTid] = useState("");
  const [live, setLive] = useState(true);
  const [render, setRender] = useState(false);
  const [classes, setClasses] = useState<string[]>(["xss", "sqli", "ssti", "lfi", "open_redirect"]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [summary, setSummary] = useState<WebScanSummary | null>(null);
  const [result, setResult] = useState<WebResult | null>(null);

  const toggleClass = (c: string) =>
    setClasses((cs) => (cs.includes(c) ? cs.filter((x) => x !== c) : [...cs, c]));

  const run = async () => {
    if (!seed.trim()) return;
    setBusy(true); setErr(null); setResult(null); setSummary(null);
    const host = (() => { try { return new URL(seed).hostname; } catch { return "cible"; } })();
    const taskId = tid.trim() || `web-${host}`;
    try {
      const s = await api.webScan(taskId, { seed: seed.trim(), live, render, classes });
      setSummary(s);
      if (s.ran) setResult(await api.webResult(taskId).catch(() => null));
    } catch (e: any) {
      setErr(e?.message || "échec du scan");
    } finally {
      setBusy(false);
    }
  };

  const d = summary?.dast;
  const cards = summary?.ran
    ? [
        { label: "Pages", value: summary?.sitemap?.pages ?? 0, cls: "text-nzoyi-ink" },
        { label: "Points d'injection", value: summary?.sitemap?.injectable_points ?? 0, cls: "text-nzoyi-ink" },
        { label: "Vulnérables", value: d?.vulnerable ?? 0, cls: "text-nzoyi-danger" },
        { label: "WAF", value: summary?.waf?.detected ? (summary.waf.vendor || "oui") : "non", cls: "text-nzoyi-amber" },
        { label: "WAF contourné", value: d?.bypassed ?? 0, cls: "text-nzoyi-orange" },
        { label: "Passif", value: summary?.passive ?? 0, cls: "text-nzoyi-slate" },
      ]
    : [];

  return (
    <div className="mx-auto max-w-7xl space-y-5">
      <div>
        <h1 className="text-2xl font-bold">Audit web</h1>
        <p className="text-sm text-nzoyi-slate">
          Crawl authentifié, analyse passive, détection WAF et DAST (avec évasion). Cibles autorisées uniquement.
        </p>
      </div>

      <div className="card space-y-4">
        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <label className="text-xs text-nzoyi-slate">URL cible (seed)</label>
            <input className="input mt-1 w-full" placeholder="http://10.0.0.5:8080/"
                   value={seed} onChange={(e) => setSeed(e.target.value)} />
          </div>
          <div>
            <label className="text-xs text-nzoyi-slate">ID de tâche (optionnel)</label>
            <input className="input mt-1 w-full" placeholder="web-<hôte>"
                   value={tid} onChange={(e) => setTid(e.target.value)} />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-4">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} />
            Scan actif (live) — crawl + DAST réels
          </label>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={render} onChange={(e) => setRender(e.target.checked)} />
            Navigateur headless (JS)
          </label>
        </div>

        <div>
          <p className="text-xs text-nzoyi-slate mb-1">Classes testées (DAST)</p>
          <div className="flex flex-wrap gap-2">
            {CLASSES.map((c) => (
              <button key={c} onClick={() => toggleClass(c)}
                className={`rounded-full px-3 py-1 text-xs border ${
                  classes.includes(c)
                    ? "bg-nzoyi-orange/10 border-nzoyi-orange text-nzoyi-orange"
                    : "border-nzoyi-line text-nzoyi-slate"}`}>
                {c}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-3">
          <button className="btn btn-primary" onClick={run} disabled={busy || !seed.trim()}>
            {busy ? "Scan en cours…" : "Lancer le scan"}
          </button>
          {err && <span className="text-sm text-nzoyi-danger">{err}</span>}
          {summary && !summary.ran && (
            <span className="text-sm text-nzoyi-danger">Refusé : {summary.reason}</span>
          )}
        </div>
      </div>

      {summary?.ran && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
          {cards.map((c) => (
            <div key={c.label} className="card py-4">
              <p className="text-xs text-nzoyi-slate">{c.label}</p>
              <p className={`mt-1 text-xl font-bold ${c.cls}`}>{c.value}</p>
            </div>
          ))}
        </div>
      )}

      {result?.findings?.length ? (
        <div className="card">
          <h2 className="mb-3 text-lg font-semibold">Findings web ({result.findings.length})</h2>
          <div className="space-y-2">
            {result.findings.map((f) => (
              <div key={f.id} className="flex items-start gap-3 rounded-lg border border-nzoyi-line p-3">
                <SeverityBadge severity={f.severity} />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{f.title}</span>
                    {f.waf_bypassed && (
                      <span className="rounded bg-nzoyi-orange/10 px-2 py-0.5 text-xs text-nzoyi-orange">
                        WAF contourné
                      </span>
                    )}
                    {f.cwe && <span className="text-xs text-nzoyi-slate">{f.cwe}</span>}
                    {f.owasp && <span className="text-xs text-nzoyi-slate">{f.owasp}</span>}
                  </div>
                  {f.matched_at && <p className="truncate text-xs text-nzoyi-slate">{f.matched_at}</p>}
                  {f.detail && <p className="mt-1 text-xs text-nzoyi-slate">{f.detail}</p>}
                </div>
                <span className="text-xs text-nzoyi-slate">{f.tool}</span>
              </div>
            ))}
          </div>
        </div>
      ) : summary?.ran ? (
        <div className="card text-sm text-nzoyi-slate">Aucun finding.</div>
      ) : null}
    </div>
  );
}
