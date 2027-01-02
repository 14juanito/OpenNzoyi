<p align="center">
  <img src="assets/openzoyi-wordmark.png" width="440" alt="OpenNzoyi — Multi-agent automated intrusion system">
</p>

<p align="center">
  <strong>Système multi-agents autonome qui découvre, exploite et prouve des vulnérabilités<br>
  sur Ubuntu / Windows Server — en contournant IDS et SDN grâce à un moteur d'évasion par renforcement.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/statut-outil%20d'audit%20autonome-F59E0B?style=for-the-badge&labelColor=1F2937" alt="Statut">
  <img src="https://img.shields.io/badge/refonte-7%2F7%20phases-10B981?style=for-the-badge&labelColor=1F2937" alt="Phases">
  <img src="https://img.shields.io/badge/tests-72%20+%20184-10B981?style=for-the-badge&labelColor=1F2937" alt="Tests">
</p>

<p align="center">
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/contributions-welcome-F59E0B?style=flat-square&labelColor=1F2937" alt="Contributions welcome"></a>
  <a href="https://github.com/14juanito/OpenNzoyi/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22"><img src="https://img.shields.io/github/issues/14juanito/OpenNzoyi/good%20first%20issue?style=flat-square&labelColor=1F2937&color=10B981" alt="good first issues"></a>
  <a href="https://github.com/14juanito/OpenNzoyi/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22"><img src="https://img.shields.io/github/issues/14juanito/OpenNzoyi/help%20wanted?style=flat-square&labelColor=1F2937&color=EAB308" alt="help wanted"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.13-F59E0B?style=flat-square&labelColor=1F2937&logo=python&logoColor=F59E0B">
  <img src="https://img.shields.io/badge/Next.js-15-F59E0B?style=flat-square&labelColor=1F2937&logo=nextdotjs&logoColor=F59E0B">
  <img src="https://img.shields.io/badge/FastAPI-0.11x-F59E0B?style=flat-square&labelColor=1F2937&logo=fastapi&logoColor=F59E0B">
  <img src="https://img.shields.io/badge/PostgreSQL-16-F59E0B?style=flat-square&labelColor=1F2937&logo=postgresql&logoColor=F59E0B">
  <img src="https://img.shields.io/badge/Docker-compose-F59E0B?style=flat-square&labelColor=1F2937&logo=docker&logoColor=F59E0B">
</p>

---

## Qu'est-ce qu'OpenNzoyi ?

OpenNzoyi (*nzoyi* = « abeille » en lingala) est un **outil d'audit offensif
autonome**. Vous lui donnez une cible et un périmètre ; une équipe d'agents
spécialisés enchaîne reconnaissance → analyse → exploitation → post-exploitation,
**apprend à rester discrète** face à Suricata et aux règles SDN, et produit des
**findings vérifiés avec preuves capturées**.

Ce qui le distingue d'un scanner classique :

- 🐝 **Multi-agents sur un graphe partagé** — Planner (stratégie) + Dispatcher
  (tactique) + workers spécialisés, une seule mémoire (graphe d'exploration).
- 🧠 **Évasion apprise par renforcement** — un Q-Learning tabulaire choisit
  outil, timing, délai et fragmentation pour minimiser les alertes IDS.
  **Jamais de LLM dans cette boucle** (contrainte d'architecture vérifiable).
- 🛡️ **Garde-fous déterministes** — scope gate, interception des actions
  destructrices, budgets, borne de débit réseau, lab restaurable.
- 🧾 **Preuves liées aux findings** — proxy MITM qui capture requête + réponse.
- 🎛️ **UI temps réel** — création de tâche, flux live (SSE), tableau de findings.

> OpenNzoyi s'utilise **exclusivement** sur un lab **que vous contrôlez** et
> êtes **autorisé** à tester. Voir [`docs/SECURITY.md`](docs/SECURITY.md).

---

## Aperçu de l'interface

<p align="center">
  <img src="assets/ui/dashboard.png" width="90%" alt="Dashboard OpenNzoyi">
  <br><sub><b>Dashboard</b> — cartes de résumé, tâches récentes, état du système (charte OpenNzoyi).</sub>
</p>

<table>
  <tr>
    <td width="50%">
      <img src="assets/ui/chat.png" alt="Chat main agent">
      <br><sub><b>Chat — main agent</b> (human-in-the-loop) : analyse du graphe, orientation, injection de hints prioritaires.</sub>
    </td>
    <td width="50%">
      <img src="assets/ui/task-graph.png" alt="Graphe d'exploration">
      <br><sub><b>Graphe d'exploration</b> (React Flow) — nœuds goal/intent/fact/finding, arêtes colorées par relation.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="assets/ui/tasks.png" alt="Gestion des tâches">
      <br><sub><b>Tâches</b> — statut, étapes, findings (C/H/M/L) par audit.</sub>
    </td>
    <td width="50%">
      <img src="assets/ui/findings.png" alt="Findings cross-task">
      <br><sub><b>Findings</b> — vue multi-tâches, stat cards par sévérité, tags MITRE ATT&CK.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="assets/ui/traffic.png" alt="Trafic MITM">
      <br><sub><b>Trafic</b> — flux capturés par le proxy MITM (port 8788).</sub>
    </td>
    <td width="50%">
      <img src="assets/ui/live.png" alt="Vue live SSE">
      <br><sub><b>Vue live</b> — flux SSE des tool calls, décisions du RL, compteurs.</sub>
    </td>
  </tr>
</table>

<p align="center">
  <img src="assets/ui/approvals.png" width="90%" alt="Approval records">
  <br><sub><b>Approbations</b> — journal des décisions d'interception (outil, règle, arguments, statut), autoriser / refuser les actions destructrices.</sub>
</p>

---

## Architecture

```
                         ┌───────────────────────────┐
                         │         nzoyi-web          │  UI Next.js 15
                         │  dashboard · live · findings│  (palette OpenNzoyi)
                         └─────────────┬──────────────┘
                                       │ REST + SSE
                         ┌─────────────▼──────────────┐
                         │          nzoyi-api          │  Orchestrateur
                         │  Planner → Dispatcher        │  FastAPI
                         │  ├─ gates (scope/intercept/  │
                         │  │   budget/untrusted)       │
                         │  ├─ noise governor           │
                         │  ├─ tools/ (catalogue)       │
                         │  ├─ graph/ (expl. + assets)  │
                         │  └─ evidence/ (MITM 8788)    │
                         └───────┬──────────────┬───────┘
                       next_action│      update │
                         ┌────────▼──────────────▼──────┐
                         │         nzoyi-core           │  Microservice RL
                         │  Q-Learning (sans LLM)       │  FastAPI
                         │  state 1512 · action/phase   │
                         └──────────────┬───────────────┘
                                        │
                               ┌────────▼────────┐
                               │   PostgreSQL     │  tâches, graphe, findings,
                               │   (13 tables)    │  preuves, Q-tables, secrets
                               └──────────────────┘
```

**Boucle d'exécution :** `graphe → Planner → intent → Dispatcher`
→ `scope ✓ · interception ✓ · budget ✓` → `RL.next_action` → `governor.clamp`
→ `tool.run` → `evidence.capture` → `reward` → `RL.update` → write-back graphe.

Détails : [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Démarrage rapide (Docker)

```bash
git clone https://github.com/14juanito/OpenNzoyi.git
cd OpenNzoyi
cp .env.example .env            # ajuste POSTGRES_PASSWORD, etc.
docker compose up -d            # db + core (RL) + api + web
```

| Service | URL |
|---------|-----|
| Interface | http://localhost:3000 |
| API | http://localhost:8000 |
| Microservice RL | http://localhost:8800 |

Les migrations PostgreSQL s'appliquent automatiquement au démarrage. Les
binaires offensifs (nmap, nuclei, …) ne sont pas inclus dans les images :
installez-les dans votre lab (voir [`docs/LAB_SETUP.md`](docs/LAB_SETUP.md)).

### Démarrage natif (sans build d'image)

Postgres en conteneur, les trois services en natif (utile en machine à disque
contraint ou sans GPU) :

```bash
docker compose up -d db
( cd db && NZOYI_DATABASE_URL=postgresql://nzoyi:nzoyi@localhost:5432/nzoyi alembic upgrade head )

export NZOYI_DATABASE_URL=postgresql://nzoyi:nzoyi@localhost:5432/nzoyi
( cd nzoyi-core && uvicorn api:app --host 127.0.0.1 --port 8800 )          # RL
( cd nzoyi-api  && NZOYI_CORE_URL=http://127.0.0.1:8800 \
                   uvicorn server:app --host 127.0.0.1 --port 8000 )        # API
( cd nzoyi-web  && NEXT_PUBLIC_API_URL=http://localhost:8000 npm run dev )  # UI
```

Panel LLM local (Ollama) — le planner lit l'environnement du **process API** ;
`NZOYI_OPENAI_COMPAT_API_KEY` doit être **non vide** sinon repli déterministe
silencieux (aucun appel LLM) :

```bash
export NZOYI_LLM_PROVIDER=openai_compatible
export NZOYI_OPENAI_COMPAT_BASE_URL=http://127.0.0.1:11434/v1
export NZOYI_OPENAI_COMPAT_MODEL=<tag Ollama>       # cf. `ollama list`
export NZOYI_OPENAI_COMPAT_API_KEY=ollama-local     # non vide = LLM en boucle
```

### Dépannage

- **UI — `TypeError: Cannot read properties of undefined (reading 'call')`**
  (typiquement sur `<Header />` / `<Sidebar />` dans `app/layout.tsx`) : cache de
  build Next corrompu, généralement après un changement de commit
  (`git reset --hard`, `git checkout`) alors que `next dev` tournait. **Ce n'est
  pas un bug source** (le build de production passe). Correctif :

  ```bash
  cd nzoyi-web && npm run dev:clean      # = rm -rf .next node_modules/.cache && next dev
  ```

- **`verify.sh` affiche des échecs de clé étrangère** : `NZOYI_DATABASE_URL` est
  exportée dans le shell de test alors que les tests tournent en mémoire.
  Lancer dans un shell propre : `env -u NZOYI_DATABASE_URL bash scripts/verify.sh`.

### En ligne de commande

```bash
cd nzoyi-api
python main.py --target 192.168.100.11 --scope 192.168.100.0/24
# → results/report_*.json (actifs, findings, graphe)
```

---

## Catalogue d'outils

Chaque outil est un **wrapper** autour d'un binaire standard (aucun payload
embarqué) ; il dégrade proprement (`skipped`) si le binaire est absent. Le RL
choisit l'outil au sein de la phase.

| Phase | Outils |
|-------|--------|
| **recon** | nmap · rustscan · httpx · subfinder |
| **vuln** | nuclei · ffuf · sqlmap · nikto |
| **ad_enum** | netexec · impacket · bloodhound · sharphound |
| **linux** | linpeas · linux-exploit-suggester |
| **lateral** | impacket · evil-winrm · chisel |
| **evasion** | sdn-toolkit · iodine · scapy |
| **post** | mimikatz · winpeas · rubeus · certipy |

Au-delà du catalogue, deux surfaces dédiées alimentent le même graphe de
findings : **Web** (`nzoyi-api/web/` — crawl, DAST live, fuzzing d'API,
OAST/OOB, exposition de secrets/SCA, surface LLM, évasion WAF par bandit) et
**Active Directory** (`agents/ad_agent.py`). La stratégie (planner, triage,
rationale) s'appuie sur un **panel LLM multi-fournisseur** (`nzoyi/llm/`,
Anthropic ou tout endpoint OpenAI-compatible dont Ollama local), avec **repli
déterministe** systématique et rotation optionnelle pour le benchmark.

---

## Garde-fous & sécurité

| Garde-fou | Rôle |
|-----------|------|
| **Scope gate** | Refuse toute cible hors CIDR/domaine déclaré (+ anti-invention) |
| **Interception gate** | Actions destructrices gatées (modes autonome / semi-autonome), règles string/regex/argv_prefix |
| **Budget** | Plafond tokens/turns, wrap-up forcé |
| **Noise governor** | Plafonne le débit par profil — **borne** le RL (il propose, le governor clampe) |
| **Untrusted boundary** | Sorties d'outils encadrées par nonce (data, jamais instruction) |
| **Kill + restore** | Annule les workers, défait les persistances, remet le lab aux snapshots |

Le moteur d'évasion est **libre** d'optimiser objectif + discrétion ; ce sont
les *gates* (code déterministe), pas une récompense, qui bloquent le hors-scope
et le destructeur. Voir [`docs/SECURITY.md`](docs/SECURITY.md).

---

## Évasion par renforcement (sans LLM)

Le cœur tactique est un **Q-Learning tabulaire** isolé dans le microservice
`nzoyi-core`. Il observe un état discret (OS cible, ports ouverts, privilèges,
alertes 5 min, blocages SDN, phase — **1512 états**) et choisit une action
`{outil, timing, délai, fragmentation}` pour maximiser :

```
reward = objectif_atteint − 10·alertes − 0.1·temps − 5·quarantaine
```

Aucun LLM ne touche cette boucle (contrainte vérifiée en CI) :

```bash
grep -rn "llm" nzoyi-core/evasion/    # → 0 résultat
```

Les couches LLM (stratégie, triage, raffinement, rationale) restent cantonnées
à l'orchestrateur et disposent toujours d'un **repli déterministe**.

---

## Structure du projet

```
OpenNzoyi/
├── docker-compose.yml          # db + core + api + web
├── .env.example
├── nzoyi-core/                 # microservice RL (FastAPI, sans LLM)
│   └── evasion/                # q_learner, state (1512), action/phase, policy_store
├── nzoyi-api/                  # orchestrateur
│   ├── agents/                 # planner, dispatcher, web_agent, ad_agent, oast_agent,
│   │                           #   llm_planner, llm_discovery, evaluation, noise_governor
│   ├── web/                    # surface web : crawler, dast, fuzzer, oob, exposure,
│   │                           #   waf + waf_rl (évasion WAF par bandit), llm_scan
│   ├── tools/implementations/  # catalogue (wrappers)
│   ├── gates/                  # scope, interception, budget, untrusted, lifecycle
│   ├── evidence/               # mitm_proxy (8788), capture
│   ├── graph/                  # exploration + assets
│   ├── server.py               # API HTTP + SSE (+ /api/llm/profiles|rotation, /web/agent)
│   └── main.py                 # CLI
├── nzoyi/llm/                  # panel LLM multi-fournisseur : backend_resolver, rotation,
│                               #   backends/{anthropic,openai_compat} — repli déterministe
├── nzoyi-web/                  # UI Next.js 15 (palette OpenNzoyi)
├── db/migrations/              # Alembic (13 tables)
├── scripts/
│   ├── verify.sh               # CI locale (tests + gate LLM + smoke RL)
│   └── restore_lab.sh          # snapshots libvirt
└── docs/                       # ARCHITECTURE · SECURITY · LAB_SETUP
```

---

## Vérification

```bash
bash scripts/verify.sh
#   [1/4] 72 tests d'origine (non-régression)
#   [2/4] 0 référence LLM dans nzoyi-core/evasion/
#   [3/4] smoke microservice RL
#   [4/4] suite nzoyi-api complète — 184 passed / 1 skipped
#         (outils, graphe, E2E, gates, serveur, web/AD, panel LLM)
```

---

## Environnement de lab

Banc **KVM/libvirt** isolé (`nzoyi-lab` 192.168.100.0/24, sans egress) :
Kali (attaquant) + Ubuntu Server 24.04 (Suricata 8.0.6, services cibles) ;
cible Windows Server en projet. Guide complet :
[`docs/LAB_SETUP.md`](docs/LAB_SETUP.md).

---

## Avertissement légal

OpenNzoyi est destiné **exclusivement** à la recherche et aux tests de
pénétration **autorisés** sur un réseau **isolé que vous contrôlez**. Ne jamais
l'utiliser contre des systèmes sans autorisation écrite explicite. L'auteur
décline toute responsabilité en cas d'usage illégal. Voir [`LICENSE`](LICENSE).

## Auteur

**Jean El-rohi Mukendi** — Faculté des Sciences Informatiques, Université
Protestante au Congo (UPC).

## Licence

Licence d'usage restreint — recherche académique et tests de pénétration
**autorisés** uniquement. Voir [`LICENSE`](LICENSE).
