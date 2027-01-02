"use client";

import { useEffect, useState } from "react";
import { api, LlmProfile, LlmActive, LlmProvider, LlmTestResp } from "@/lib/api";

const OLLAMA_BASE = "http://127.0.0.1:11434/v1";

// Presets locaux courants (un clic pré-remplit le formulaire).
const PRESETS: { label: string; name: string; model: string }[] = [
  { label: "llama3.2:3b (rapide)", name: "llama3.2 (rapide)", model: "llama3.2:3b" },
  { label: "llama3.2:1b (très rapide)", name: "llama3.2 (éclair)", model: "llama3.2:1b" },
  { label: "Foundation-Sec 8B", name: "Foundation-Sec", model: "hf.co/fdtn-ai/Foundation-Sec-8B-Instruct-Q8_0-GGUF:latest" },
  { label: "Lily-Cybersecurity 7B", name: "Lily-Cyber", model: "hf.co/mradermacher/Lily-Cybersecurity-7B-v0.2-GGUF:latest" },
  { label: "WhiteRabbitNeo 8B", name: "WhiteRabbitNeo", model: "hf.co/mradermacher/Llama-3.1-WhiteRabbitNeo-2-8B-GGUF:Q5_K_M" },
];

function Dot({ on }: { on: boolean }) {
  return <span className={`inline-block h-2.5 w-2.5 rounded-full ${on ? "bg-nzoyi-success" : "bg-nzoyi-danger"}`} />;
}

export default function LlmPage() {
  const [active, setActive] = useState<LlmActive | null>(null);
  const [profiles, setProfiles] = useState<LlmProfile[]>([]);
  const [provider, setProvider] = useState<LlmProvider>("openai_compatible");
  const [name, setName] = useState("llama3.2 (rapide)");
  const [model, setModel] = useState("llama3.2:3b");
  const [baseUrl, setBaseUrl] = useState(OLLAMA_BASE);
  const [maxTokens, setMaxTokens] = useState("256");
  const [apiKey, setApiKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [test, setTest] = useState<LlmTestResp | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const load = () =>
    api.llmProfiles().then((r) => { setProfiles(r.profiles); setActive(r.active); }).catch(() => {});
  useEffect(() => { load(); }, []);

  function applyPreset(p: { name: string; model: string }) {
    setProvider("openai_compatible"); setBaseUrl(OLLAMA_BASE);
    setName(p.name); setModel(p.model); setApiKey("");
  }

  async function saveActivate() {
    setBusy(true); setMsg(null); setTest(null);
    try {
      const prof = await api.createLlmProfile({
        name: name.trim() || provider,
        provider,
        model: model.trim(),
        base_url: provider === "openai_compatible" ? baseUrl.trim() : "",
        max_tokens: maxTokens ? Number(maxTokens) : undefined,
        api_key: apiKey.trim() || undefined,
      });
      const act = await api.activateLlmProfile(prof.id);
      setActive(act); setApiKey(""); setMsg("Modèle enregistré et activé.");
      await load();
    } catch (e: any) {
      setMsg(e.message || "Échec de l'enregistrement");
    } finally { setBusy(false); }
  }

  async function runTest() {
    setBusy(true); setTest(null);
    try { setTest(await api.llmTest()); }
    catch (e: any) { setTest({ ok: false, error: e.message }); }
    finally { setBusy(false); }
  }

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Modèles IA</h1>
        <p className="text-sm text-nzoyi-slate">
          Fournisseurs LLM de la couche stratégique (planner · chat · triage).
          Jamais dans la boucle d'évasion RL. Repli déterministe garanti.
        </p>
      </div>

      {/* Statut du modèle actif */}
      <div className="card">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
          <span className="flex items-center gap-2 font-medium">
            <Dot on={!!active?.backend_ready} />
            Backend {active?.backend_ready ? "prêt" : "non prêt"}
          </span>
          {active?.provider && (
            <span className="rounded-full bg-nzoyi-bg px-2.5 py-1 font-mono text-xs">{active.provider}</span>
          )}
          {active?.model && <span className="font-mono text-xs text-nzoyi-slate">{active.model}</span>}
          {active?.base_url && <span className="font-mono text-xs text-nzoyi-slate">{active.base_url}</span>}
          {active?.max_tokens ? <span className="font-mono text-xs text-nzoyi-slate">{active.max_tokens} tok</span> : null}
          <span className="ml-auto flex items-center gap-2 text-xs">
            <Dot on={!!active?.has_key} /> clé {active?.has_key ? "présente" : "absente"}
          </span>
        </div>
      </div>

      {/* Ajouter / activer un modèle */}
      <div className="card space-y-4">
        <h2 className="font-semibold">Ajouter un modèle / une API</h2>

        {/* presets */}
        <div>
          <p className="mb-1.5 text-xs text-nzoyi-slate">Modèles locaux courants</p>
          <div className="flex flex-wrap gap-2">
            {PRESETS.map((p) => (
              <button key={p.model} onClick={() => applyPreset(p)}
                className="rounded-full border border-nzoyi-border bg-nzoyi-card px-3 py-1 text-xs text-nzoyi-ink transition hover:border-nzoyi-orange hover:text-nzoyi-orange">
                {p.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div>
            <label className="label">Fournisseur</label>
            <select className="input" value={provider}
                    onChange={(e) => {
                      const p = e.target.value as LlmProvider; setProvider(p);
                      if (p === "openai_compatible" && !baseUrl) setBaseUrl(OLLAMA_BASE);
                    }}>
              <option value="openai_compatible">OpenAI-compatible (Ollama, LM Studio, vLLM…)</option>
              <option value="anthropic">Anthropic</option>
            </select>
          </div>
          <div>
            <label className="label">Nom du profil</label>
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="sm:col-span-2">
            <label className="label">Modèle <span className="text-nzoyi-slate">(doit matcher exactement — ex. `ollama list`)</span></label>
            <input className="input font-mono" value={model} onChange={(e) => setModel(e.target.value)}
                   placeholder={provider === "openai_compatible" ? "llama3.2:3b" : "claude-sonnet-5"} />
          </div>
          {provider === "openai_compatible" && (
            <div>
              <label className="label">Base URL</label>
              <input className="input font-mono" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
            </div>
          )}
          <div>
            <label className="label">Max tokens <span className="text-nzoyi-slate">(plus bas = plus rapide)</span></label>
            <input className="input" type="number" min={16} max={8192} value={maxTokens}
                   onChange={(e) => setMaxTokens(e.target.value)} placeholder="256" />
          </div>
          <div className="sm:col-span-2">
            <label className="label">
              Clé API {provider === "openai_compatible" && <span className="text-nzoyi-slate">(optionnelle pour Ollama — dummy auto)</span>}
            </label>
            <input className="input" type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)}
                   placeholder={provider === "anthropic" ? "sk-ant-…" : "laisser vide pour Ollama"} />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button className="btn-primary" onClick={saveActivate} disabled={busy}>
            {busy ? "…" : "Enregistrer & activer"}
          </button>
          <button className="btn-ghost" onClick={runTest} disabled={busy}>Tester le modèle</button>
          {msg && <span className="text-sm text-nzoyi-slate">{msg}</span>}
          {test && (
            <span className={`text-sm ${test.ok ? "text-nzoyi-success" : "text-nzoyi-danger"}`}>
              {test.ok ? `OK · ${test.latency_ms} ms · « ${test.sample} »` : `Échec : ${test.error}`}
            </span>
          )}
        </div>
        {test && !test.ok && test.hint && (
          <p className="flex items-start gap-2 rounded-lg border border-nzoyi-amber/40 bg-nzoyi-amber/10 px-3 py-2 text-xs text-nzoyi-ink">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8}
                 className="mt-0.5 h-4 w-4 shrink-0 text-nzoyi-amber">
              <path d="M9 18h6M10 22h4M12 2a7 7 0 00-4 12.7c.6.5 1 1.3 1 2.1h6c0-.8.4-1.6 1-2.1A7 7 0 0012 2z"
                    strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            <span>{test.hint}</span>
          </p>
        )}
      </div>

      {/* Modèles enregistrés */}
      <div className="card">
        <h2 className="mb-3 font-semibold">Modèles enregistrés</h2>
        {profiles.length === 0 ? (
          <p className="text-sm text-nzoyi-slate">Aucun modèle. Ajoutez-en un ci-dessus.</p>
        ) : (
          <ul className="divide-y divide-nzoyi-border/60">
            {profiles.map((p) => {
              const on = active?.active_id === p.id;
              return (
                <li key={p.id} className="flex items-center justify-between gap-3 py-3">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <Dot on={on} />
                    <div className="min-w-0">
                      <p className="truncate text-sm font-medium">
                        {p.name} {on && <span className="ml-1 text-xs text-nzoyi-success">(actif)</span>}
                      </p>
                      <p className="truncate font-mono text-xs text-nzoyi-slate">
                        {p.provider} · {p.model || "—"} {p.base_url && `· ${p.base_url}`} {p.max_tokens ? `· ${p.max_tokens} tok` : ""}
                      </p>
                    </div>
                  </div>
                  <div className="flex shrink-0 gap-3">
                    {!on && (
                      <button onClick={() => api.activateLlmProfile(p.id).then(load)}
                              className="text-xs font-medium text-nzoyi-orange hover:underline">Activer</button>
                    )}
                    <button onClick={() => api.deleteLlmProfile(p.id).then(load)}
                            className="text-xs text-nzoyi-danger hover:underline">Supprimer</button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}
