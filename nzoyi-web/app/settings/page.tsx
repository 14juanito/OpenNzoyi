"use client";

import { useEffect, useState } from "react";
import { api, Secret, InterceptionRule, LlmProfile, LlmActive, LlmProvider, LlmTestResp } from "@/lib/api";

export default function SettingsPage() {
  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Paramètres</h1>
        <p className="text-sm text-nzoyi-slate">Modèle LLM, secrets chiffrés et règles d'interception</p>
      </div>
      <LlmSection />
      <SecretsSection />
      <RulesSection />
    </div>
  );
}

const OLLAMA_BASE = "http://127.0.0.1:11434/v1";

function LlmSection() {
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
      setActive(act); setApiKey(""); setMsg("Profil enregistré et activé.");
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

  const Dot = ({ on }: { on: boolean }) => (
    <span className={`inline-block h-2.5 w-2.5 rounded-full ${on ? "bg-nzoyi-success" : "bg-nzoyi-danger"}`} />
  );

  return (
    <div className="card">
      <h2 className="mb-1 font-semibold">Modèle LLM (couche stratégique)</h2>
      <p className="mb-4 text-sm text-nzoyi-slate">
        Provider du planner, du chat main agent et du triage. Jamais dans la
        boucle d'évasion RL. Repli déterministe garanti si indisponible.
      </p>

      {active && (
        <div className="mb-4 flex flex-wrap items-center gap-4 rounded-lg border border-nzoyi-border bg-nzoyi-bg/50 px-4 py-3 text-sm">
          <span className="flex items-center gap-2"><Dot on={active.backend_ready} />
            Backend {active.backend_ready ? "prêt" : "non prêt"}</span>
          <span className="text-nzoyi-slate">·</span>
          <span className="font-mono text-xs">{active.provider}</span>
          {active.model && <span className="font-mono text-xs text-nzoyi-slate">{active.model}</span>}
          {active.base_url && <span className="font-mono text-xs text-nzoyi-slate">{active.base_url}</span>}
          {active.max_tokens ? <span className="font-mono text-xs text-nzoyi-slate">{active.max_tokens} tok</span> : null}
          <span className="flex items-center gap-2 text-xs"><Dot on={active.has_key} />
            clé {active.has_key ? "présente" : "absente"}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label className="label">Provider</label>
          <select className="input" value={provider}
                  onChange={(e) => {
                    const p = e.target.value as LlmProvider; setProvider(p);
                    if (p === "openai_compatible" && !baseUrl) setBaseUrl(OLLAMA_BASE);
                  }}>
            <option value="openai_compatible">OpenAI-compatible (Ollama local)</option>
            <option value="anthropic">Anthropic</option>
          </select>
        </div>
        <div>
          <label className="label">Nom du profil</label>
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <div>
          <label className="label">Modèle</label>
          <input className="input font-mono" value={model} onChange={(e) => setModel(e.target.value)}
                 placeholder={provider === "openai_compatible" ? "foundation-sec (cf. ollama list)" : "claude-sonnet-5"} />
        </div>
        {provider === "openai_compatible" && (
          <div>
            <label className="label">Base URL</label>
            <input className="input font-mono" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
          </div>
        )}
        <div>
          <label className="label">Max tokens <span className="text-nzoyi-slate">(réponse — plus bas = plus rapide)</span></label>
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

      <div className="mt-4 flex flex-wrap items-center gap-3">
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
        <p className="mt-2 flex items-start gap-2 rounded-lg border border-nzoyi-amber/40 bg-nzoyi-amber/10 px-3 py-2 text-xs text-nzoyi-ink">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8}
               className="mt-0.5 h-4 w-4 shrink-0 text-nzoyi-amber">
            <path d="M9 18h6M10 22h4M12 2a7 7 0 00-4 12.7c.6.5 1 1.3 1 2.1h6c0-.8.4-1.6 1-2.1A7 7 0 0012 2z"
                  strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span>{test.hint}</span>
        </p>
      )}

      {profiles.length > 0 && (
        <ul className="mt-4 divide-y divide-nzoyi-border/60">
          {profiles.map((p) => (
            <li key={p.id} className="flex items-center justify-between py-2.5 text-sm">
              <span className="font-mono text-xs">
                {active?.active_id === p.id && <span className="mr-2 text-nzoyi-success">●</span>}
                {p.name} · {p.provider} · {p.model || "—"} {p.base_url && `· ${p.base_url}`}
              </span>
              <span className="flex gap-3">
                {active?.active_id !== p.id && (
                  <button onClick={() => api.activateLlmProfile(p.id).then(load)}
                          className="text-xs text-nzoyi-orange hover:underline">Activer</button>
                )}
                <button onClick={() => api.deleteLlmProfile(p.id).then(load)}
                        className="text-xs text-nzoyi-danger hover:underline">Supprimer</button>
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function SecretsSection() {
  const [secrets, setSecrets] = useState<Secret[]>([]);
  const [name, setName] = useState("");
  const [value, setValue] = useState("");
  const load = () => api.listSecrets().then(setSecrets).catch(() => {});
  useEffect(() => { load(); }, []);

  async function add() {
    if (!name.trim() || !value.trim()) return;
    await api.setSecret(name.trim(), value).catch(() => {});
    setName(""); setValue(""); load();
  }

  return (
    <div className="card">
      <h2 className="mb-1 font-semibold">Secrets (AES-256-GCM)</h2>
      <p className="mb-4 text-sm text-nzoyi-slate">
        Clés LLM, proxies, identifiants — chiffrés au repos. Les valeurs ne sont
        jamais réaffichées.
      </p>
      <div className="mb-4 flex flex-wrap gap-2">
        <input className="input max-w-[200px]" placeholder="NOM (ex. ANTHROPIC_API_KEY)"
               value={name} onChange={(e) => setName(e.target.value)} />
        <input className="input max-w-[220px]" type="password" placeholder="valeur"
               value={value} onChange={(e) => setValue(e.target.value)} />
        <button className="btn-primary" onClick={add}>Ajouter</button>
      </div>
      {secrets.length === 0 ? (
        <p className="text-sm text-nzoyi-slate">Aucun secret.</p>
      ) : (
        <ul className="divide-y divide-nzoyi-border/60">
          {secrets.map((s) => (
            <li key={s.name} className="flex items-center justify-between py-2.5 text-sm">
              <span className="font-mono">{s.name} <span className="text-nzoyi-slate">••••••</span></span>
              <button onClick={() => api.deleteSecret(s.name).then(load)}
                      className="text-xs text-nzoyi-danger hover:underline">Supprimer</button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function RulesSection() {
  const [rules, setRules] = useState<InterceptionRule[]>([]);
  const [type, setType] = useState("string");
  const [pattern, setPattern] = useState("");
  const [action, setAction] = useState("deny");
  const load = () => api.listRules().then(setRules).catch(() => {});
  useEffect(() => { load(); }, []);

  async function add() {
    if (!pattern.trim()) return;
    await api.addRule(type, pattern.trim(), action).catch(() => {});
    setPattern(""); load();
  }

  const ACTION_CLS: Record<string, string> = {
    deny: "text-nzoyi-danger", approve: "text-nzoyi-success", require_human: "text-nzoyi-amber",
  };

  return (
    <div className="card">
      <h2 className="mb-1 font-semibold">Règles d'interception</h2>
      <p className="mb-4 text-sm text-nzoyi-slate">
        Forcer approve / deny / require_human pour les commandes correspondant à
        une chaîne, une regex ou un préfixe argv.
      </p>
      <div className="mb-4 flex flex-wrap gap-2">
        <select className="input max-w-[150px]" value={type} onChange={(e) => setType(e.target.value)}>
          <option value="string">string</option>
          <option value="regex">regex</option>
          <option value="argv_prefix">argv_prefix</option>
        </select>
        <input className="input max-w-[240px] font-mono" placeholder="motif (ex. --dump)"
               value={pattern} onChange={(e) => setPattern(e.target.value)} />
        <select className="input max-w-[150px]" value={action} onChange={(e) => setAction(e.target.value)}>
          <option value="deny">deny</option>
          <option value="approve">approve</option>
          <option value="require_human">require_human</option>
        </select>
        <button className="btn-primary" onClick={add}>Ajouter</button>
      </div>
      {rules.length === 0 ? (
        <p className="text-sm text-nzoyi-slate">Aucune règle — comportement par défaut (mode autonome).</p>
      ) : (
        <ul className="divide-y divide-nzoyi-border/60">
          {rules.map((r) => (
            <li key={r.id} className="flex items-center justify-between py-2.5 text-sm">
              <span className="font-mono text-xs">
                <span className="rounded bg-nzoyi-ink/5 px-1.5 py-0.5">{r.rule_type}</span>{" "}
                {Array.isArray(r.pattern) ? r.pattern.join(" ") : r.pattern}{" "}
                → <span className={ACTION_CLS[r.action]}>{r.action}</span>
              </span>
              <button onClick={() => api.deleteRule(r.id).then(load)}
                      className="text-xs text-nzoyi-danger hover:underline">Supprimer</button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
