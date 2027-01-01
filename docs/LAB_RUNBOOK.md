# NZOYI — Runbook d'audit en laboratoire isolé

Procédure opérateur pour conduire un audit **web** et **Active Directory** avec
NZOYI sur un réseau de test isolé. À lire avec `docs/LAB_SETUP.md` (topologie,
cibles, Suricata) et `docs/SECURITY.md` (garde-fous, secrets).

> ⚠️ N'utiliser que contre des systèmes que vous possédez ou êtes **explicitement
> autorisé** à tester. NZOYI applique un *scope gate* sur le scan web actif, mais
> la responsabilité du périmètre reste la vôtre.

---

## 1. Prérequis

- Réseau de labo **isolé** (pas de route vers la production / Internet de prod).
- Cibles : au moins une app web (ex. DVWA, Juice Shop) et un domaine AD de test
  (DC Windows Server) — voir `docs/LAB_SETUP.md`.
- **Snapshots** des VM cibles avant tout test (restauration après).
- Docker + Docker Compose sur la machine NZOYI.

## 2. Démarrer la stack

```bash
cp .env.example .env   # si présent ; sinon les valeurs par défaut suffisent
docker compose up -d --build
```

| Service | URL | Rôle |
|---|---|---|
| UI | http://localhost:3000 | Interface |
| API | http://localhost:8000 | Orchestrateur |
| Core RL | http://localhost:8800 | Moteur d'évasion (Q-Learning) |
| DB | localhost:5432 | PostgreSQL (migrations auto) |

Vérifier la santé :

```bash
curl -s http://localhost:8000/health    # {"status":"ok","service":"nzoyi-api",...}
curl -s http://localhost:8800/health
```

## 3. Audit WEB

### 3a. Via l'interface (recommandé)
1. Menu **Web**.
2. **URL cible** (ex. `http://10.0.0.20:8080/`), laisser l'**ID de tâche** vide.
3. Cocher **Scan actif (live)** ; **Navigateur headless** si l'app dépend de JS.
4. Choisir les classes DAST (XSS, SQLi, SSTI, LFI, open-redirect…).
5. **Lancer le scan** → cartes de synthèse (pages, points d'injection,
   vulnérables, WAF, WAF contourné) + liste des findings.

### 3b. Via l'API
```bash
curl -s -X POST http://localhost:8000/api/tasks/web-lab1/web/agent \
  -H 'Content-Type: application/json' \
  -d '{"seed":"http://10.0.0.20:8080/","live":true,
       "classes":["xss","sqli","ssti","lfi","open_redirect"]}'
# Détail ensuite :
curl -s http://localhost:8000/api/tasks/web-lab1/web
```

Le scan : crawl same-host → analyse passive (en-têtes, cookies, CORS,
divulgation) → empreinte WAF → DAST avec variantes d'évasion. Toute requête hors
du host du seed est **refusée par le scope guard** avant d'atteindre le réseau.

## 4. Audit ACTIVE DIRECTORY

NZOYI analyse **hors-ligne** les exports des collecteurs standard (pas de
collecte active depuis NZOYI). Exécuter d'abord les collecteurs sur la cible
autorisée :

```bash
# BloodHound (SharpHound) — depuis une machine du domaine / avec creds de test
SharpHound.exe -c All            # produit *_bloodhound.zip (fichiers JSON)
# ou netexec : nxc ldap DC -u user -p pass --bloodhound --collection All

# Certipy (ADCS) — optionnel
certipy find -u user@corp.local -p 'Pass' -dc-ip 10.0.0.10 -json   # -> *_Certipy.json
```

### 4a. Via l'interface
1. Menu **Active Directory**.
2. Coller (ou **uploader**) le JSON BloodHound et/ou Certipy.
3. (Optionnel) **Comptes possédés** : points de départ connus.
4. **Analyser** → stats, **élévations** (Kerberoast, AS-REP, DCSync, ACL, ADCS
   ESC1–8) et **chemins vers Tier-0** (chaîne `A --relation--> B`).

### 4b. Via l'API
```bash
curl -s -X POST http://localhost:8000/api/tasks/ad-lab1/ad/ingest \
  -H 'Content-Type: application/json' \
  -d @- <<'JSON'
{ "bloodhound": { "...": "contenu des fichiers SharpHound" },
  "certipy":    { "...": "sortie certipy -json" } }
JSON
curl -s http://localhost:8000/api/tasks/ad-lab1/ad         # analyse complète
curl -s http://localhost:8000/api/tasks/ad-lab1/ad/paths   # chemins seuls
```

## 5. Consulter les résultats

- **Findings** (menu *Findings*) : web + AD **unifiés**, filtrables par sévérité,
  avec mapping ATT&CK / OWASP / CWE. `GET /api/findings`.
- **Web** / **Active Directory** : détail spécifique (sitemap/WAF ; chemins Tier-0).
- Rapport agrégé de la tâche : `GET /api/tasks/{id}/findings`.

## 6. Garde-fous

- **Scope gate** : le scan web *live* refuse tout host hors périmètre.
- **Interception / approbations** : les actions sensibles passent par le menu
  *Approbations* (mode semi-autonome). Voir `docs/SECURITY.md`.
- **Évasion IDS** : le cœur RL ajuste la furtivité ; Suricata côté labo mesure le
  bruit (voir `docs/LAB_SETUP.md`).
- **Restauration** : après test, restaurer les snapshots des cibles.

## 7. Arrêt

```bash
docker compose down            # garde les données (volume)
docker compose down -v         # efface aussi la base
```

## 8. Dépannage

- UI sans données → vérifier `NEXT_PUBLIC_API_URL` et la santé de l'API.
- Scan web *live* « Refusé : hors périmètre » → le host du seed n'est pas dans le
  périmètre de la tâche ; utiliser un ID de tâche neuf (périmètre = host du seed)
  ou ajuster le scope de la tâche.
- Certificat auto-signé sur la cible → le scan *live* tolère déjà
  `verify=False`.
- Erreur de dépickle scikit-learn → le modèle exige `scikit-learn==1.9.0`
  (épinglé dans `requirements.txt`).
