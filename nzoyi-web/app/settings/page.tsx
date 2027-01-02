"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { api, Secret, InterceptionRule } from "@/lib/api";

function SectionIcon({ d }: { d: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8}
         strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5 text-nzoyi-orange">
      <path d={d} />
    </svg>
  );
}

export default function SettingsPage() {
  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Paramètres</h1>
        <p className="text-sm text-nzoyi-slate">Modèle IA, secrets chiffrés et règles d'interception</p>
      </div>
      <LlmLinkCard />
      <SecretsSection />
      <RulesSection />
    </div>
  );
}

function LlmLinkCard() {
  return (
    <Link href="/llm"
      className="card flex items-center justify-between gap-4 transition hover:border-nzoyi-orange">
      <div className="flex items-center gap-3">
        <SectionIcon d="M9 3v2M15 3v2M9 19v2M15 19v2M3 9h2M3 15h2M19 9h2M19 15h2M6 6h12v12H6zM10 10h4v4h-4z" />
        <div>
          <h2 className="font-semibold">Modèles IA</h2>
          <p className="text-sm text-nzoyi-slate">Provider LLM (Ollama local, Anthropic…), test et activation.</p>
        </div>
      </div>
      <span className="flex items-center gap-1 text-sm font-medium text-nzoyi-orange">
        Gérer
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}
             className="h-4 w-4"><path d="M9 6l6 6-6 6" strokeLinecap="round" strokeLinejoin="round" /></svg>
      </span>
    </Link>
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
      <div className="mb-1 flex items-center gap-2">
        <SectionIcon d="M12 2a5 5 0 00-5 5v3H6a2 2 0 00-2 2v8a2 2 0 002 2h12a2 2 0 002-2v-8a2 2 0 00-2-2h-1V7a5 5 0 00-5-5zm-3 8V7a3 3 0 016 0v3z" />
        <h2 className="font-semibold">Secrets (AES-256-GCM)</h2>
      </div>
      <p className="mb-4 text-sm text-nzoyi-slate">
        Proxies, identifiants, clés diverses — chiffrés au repos et persistés.
        Les valeurs ne sont jamais réaffichées. (Les clés LLM se gèrent dans Modèles IA.)
      </p>
      <div className="mb-4 flex flex-wrap gap-2">
        <input className="input max-w-[220px]" placeholder="NOM (ex. PROXY_TOKEN)"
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
      <div className="mb-1 flex items-center gap-2">
        <SectionIcon d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        <h2 className="font-semibold">Règles d'interception</h2>
      </div>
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
                <span className="text-nzoyi-slate">→</span> <span className={ACTION_CLS[r.action]}>{r.action}</span>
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
