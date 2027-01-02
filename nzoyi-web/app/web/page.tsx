"use client";

import { useState } from "react";
import { api, WebScanSummary, WebResult } from "@/lib/api";
import { SeverityBadge } from "@/components/ui";
import { Terminal, TermLine } from "@/components/terminal";

export default function WebPage() {
  const [domain, setDomain] = useState("");
  const [ip, setIp] = useState("");
  const [busy, setBusy] = useState(false);
  const [summary, setSummary] = useState<WebScanSummary | null>(null);
  const [result, setResult] = useState<WebResult | null>(null);
  const [lines, setLines] = useState<TermLine[]>([]);

  const now = () => new Date().toTimeString().slice(0, 8);
  const push = (kind: TermLine["kind"], text: string) =>
    setLines((l) => [...l, { ts: now(), kind, text }]);

  const run = async () => {
    const host = (ip.trim() || domain.trim());
    if (!host) return;
    setBusy(true); setResult(null); setSummary(null); setLines([]);
    const seed = `http://${host}/`;
    const taskId = `web-${domain.trim() || host}`;
    push("cmd", `nzoyi web-scan ${seed}`);
    push("info", `cible : ${domain.trim() || "—"} (${ip.trim() || "—"}) · périmètre : ${host}`);
    push("info", "scan actif : crawl + analyse passive + WAF + DAST (avec évasion)…");
    try {
      const s = await api.webScan(taskId, {
        seed,
        live: true,
        render: false,
        classes: ["xss", "sqli", "ssti", "lfi", "open_redirect", "ssrf", "cmdi"],
      });
      setSummary(s);
      if (!s.ran) {
        push("err", `refusé (hors périmètre) : ${s.reason || "scope"}`);
        return;
      }
      const sm = s.sitemap;
      push("ok", `sitemap : ${sm?.pages ?? 0} pages · ${sm?.forms ?? 0} formulaires · ${sm?.injectable_points ?? 0} points d'injection`);
      if (s.waf?.detected) push("warn", `WAF détecté : ${s.waf.vendor || "inconnu"}`);
      else push("skip", "WAF : non détecté");
      if (s.passive) push("info", `analyse passive : ${s.passive} signal(aux)`);
      const d = s.dast;
      if (d) push("run", `DAST : ${d.tests} tests · ${d.blocked} bloqués · ${d.bypassed} contournés · ${d.vulnerable} vulnérables (bypass ${Math.round((d.bypass_rate || 0) * 100)}%)`);
      const res = await api.webResult(taskId).catch(() => null);
      setResult(res);
      (res?.findings || []).forEach((f) => {
        const k = f.severity === "critical" || f.severity === "high" ? "err" : "warn";
        push(k, `${f.severity.toUpperCase()} · ${f.title}${f.matched_at ? " @ " + f.matched_at : ""}${f.waf_bypassed ? " [WAF contourné]" : ""} [${f.tool || "dast"}]`);
      });
      push("ok", `terminé : ${res?.findings?.length ?? 0} finding(s)`);
    } catch (e: any) {
      push("err", `échec du scan : ${e?.message || "erreur réseau"}`);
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
          Crawl, analyse passive, détection WAF et DAST avec évasion. Cibles autorisées (en lab) uniquement.
        </p>
      </div>

      <div className="card space-y-4">
        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <label className="label">Nom de domaine</label>
            <input className="input font-mono" placeholder="app.lab.local"
                   value={domain} onChange={(e) => setDomain(e.target.value)} />
          </div>
          <div>
            <label className="label">Adresse IP</label>
            <input className="input font-mono" placeholder="10.0.0.5"
                   value={ip} onChange={(e) => setIp(e.target.value)} />
          </div>
        </div>
        <p className="text-xs text-nzoyi-slate">
          L'IP est privilégiée comme cible ; le domaine définit le périmètre autorisé.
          Au moins l'un des deux est requis.
        </p>
        <div className="flex items-center gap-3">
          <button className="btn-primary" onClick={run} disabled={busy || (!domain.trim() && !ip.trim())}>
            {busy ? "Scan en cours…" : "Lancer l'attaque"}
          </button>
          {summary && !summary.ran && (
            <span className="text-sm text-nzoyi-danger">Refusé : {summary.reason}</span>
          )}
        </div>
      </div>

      {/* Terminal live — ce qui se passe en arrière-plan */}
      {(lines.length > 0 || busy) && (
        <Terminal title={`web-scan ${ip.trim() || domain.trim() || ""}`.trim()}
                  subtitle="arrière-plan" running={busy} lines={lines} height="h-[360px]" />
      )}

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
              <div key={f.id} className="flex items-start gap-3 rounded-lg border border-nzoyi-border p-3">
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
