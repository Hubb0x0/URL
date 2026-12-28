# URL

**Générateur / agrégateur d'URL** pour la reconnaissance. À partir de seeds
(tes URL et/ou des listes classées : Tranco, DomCop Top 10M, Majestic Million,
Cisco Umbrella 1M), il agrège une liste de cibles en combinant plusieurs
sources — crawl actif **katana**, archives (Common Crawl, Wayback),
**Certificate Transparency (crt.sh)**, découverte `robots.txt`/`sitemap.xml`/JS,
et génération de variantes par wordlist/patterns — puis déduplique et exporte
la liste.

> **Division du travail** : URL **produit la liste d'URL**. La détection de
> secrets exposés est le rôle d'un outil dédié (ex. **clearkey**), à qui l'on
> passe la liste produite ici. URL ne fait plus de scan de secrets.

## Installation

```bash
pip install -r requirements.txt
# optionnel, pour --katana : binaire katana dans le PATH
#   go install github.com/projectdiscovery/katana/cmd/katana@latest
```

## Interface web (le plus simple)

```bash
python generate_urls.py --serve        # ouvre http://127.0.0.1:8711
```

Une page : on colle les seeds (ou un fichier Tranco), on coche les sources
(katana, archives, découverte, wordlist…), on lance, et on obtient deux
tableaux triables — **Sites par probabilité d'exposition** et la liste d'URL —
avec exports TXT/CSV/JSON. Le scan tourne en tâche de fond avec un indicateur
d'avancement. (nécessite `flask`)

## Ligne de commande

```bash
python generate_urls.py -i urls.txt -o urls.txt          # un URL par ligne
python generate_urls.py --tranco tranco.csv --tranco-top 1000 -o urls.txt
python generate_urls.py --fetch-tranco --tranco-top 1000 -o urls.txt   # sans fichier à gérer
```

Au moins une source de seeds est requise : `-i` (fichier d'URL), `--tranco`,
`--domcop`, `--majestic`, `--umbrella` (ou un `--fetch-*` correspondant).

### Seeds & crawl actif

| Option | Effet |
| --- | --- |
| `-i`, `--input FILE` | Fichier d'URL en entrée (une par ligne, `#` = commentaire) |
| `--tranco FILE` | Liste Tranco (`rang,domaine`) utilisée comme domaines seeds |
| `--tranco-top N` | Limite la liste Tranco aux N premiers rangs |
| `--fetch-tranco` | Télécharge automatiquement la dernière liste Tranco top-1M (aucun fichier à gérer) ; à combiner avec `--tranco-top N` |
| `--domcop FILE` | DomCop Top 10M (`Rank,Domain,Open Page Rank`), `.csv`/`.csv.zip` |
| `--majestic FILE` | Majestic Million (`GlobalRank,TldRank,Domain,…`), `.csv` |
| `--umbrella FILE` | Cisco Umbrella 1M (`rang,domaine`), `.csv`/`.csv.zip` |
| `--fetch-domcop` / `--fetch-majestic` / `--fetch-umbrella` | Télécharge la liste automatiquement (dans `--fetch-dir`) |
| `--fetch-dir DIR` | Dossier des listes téléchargées (défaut : `lists`) |
| `--list-top N` | Limite DomCop/Majestic/Umbrella aux N premiers rangs |

> **Listes classées** : chaque source accepte un **fichier local** déjà
> téléchargé *et/ou* un **téléchargement automatique** (`--fetch-*`). Formats
> `.csv`, `.csv.gz`, `.csv.zip` gérés de façon transparente.
> - **Tranco** : `--tranco fichier.csv` (+ `--tranco-top N`) prend les domaines
>   comme seeds. Sans friction : `--fetch-tranco` récupère la dernière liste
>   top-1M depuis l'URL permanente officielle (aucun fichier à gérer).
> - **DomCop Top 10M** : CSV gratuit adossé à l'**Open PageRank** — usage libre
>   **avec attribution** (<https://www.domcop.com/openpagerank/>).
> - **Majestic Million** : CSV gratuit (<https://majestic.com/reports/majestic-million>).
> - **Cisco Umbrella 1M** : zip public sur S3. ⚠ Peu/plus mis à jour ces
>   dernières années — **vérifiez la fraîcheur** avant de vous y fier.
| `--katana` | Lance le crawler externe **katana** sur les seeds (URL profondes / chemins spécifiques) |
| `--katana-depth N` | Profondeur de crawl katana (défaut : 2) |
| `--katana-bin PATH` | Chemin du binaire katana (défaut : `katana` dans le PATH) |

### Sources passives

| Option | Effet |
| --- | --- |
| `--common-crawl` | Enrichit via l'index Common Crawl |
| `--wayback` | Enrichit via la Wayback Machine |
| `--crt-sh` | Enrichit via **Certificate Transparency / crt.sh** (sous-domaines/hôtes réels d'un domaine) |
| `--cc-domain DOMAIN` | Domaine cible pour Common Crawl / Wayback / crt.sh (sinon déduit des seeds) |
| `--discover` | Analyse `robots.txt` et `sitemap.xml` de chaque seed |
| `--extract-js` | Télécharge les JS liés et en extrait les endpoints |
| `--crawl` / `--crawl-depth N` / `--max-pages N` | Crawler intégré borné same-origin (repli si pas de katana) |

### Génération de variantes

| Option | Effet |
| --- | --- |
| `--paths` | Variantes de chemins (`/api`, `/admin`, …) |
| `--wordlist FILE` | Chemins depuis une wordlist (type SecLists) au lieu des chemins par défaut |
| `--patterns` | Patterns courants (`/users/{id}`, `/graphql`, …) — nécessite `--patterns-config` ou `--config` |
| `--keys` / `--api-key` | Variantes d'URL avec paramètres de clé |
| `--smtp` | Endpoints liés au SMTP |
| `--extensions` | Variantes d'extensions de fichiers |
| `--extended` | Active toutes les générations |
| `--depth N` | Profondeur de génération des chemins (défaut : 2) |
| `--config FILE` | Config YAML/JSON : `paths`, `patterns`, `keys`, `extensions` |

### Validation (liveness) & sortie

| Option | Effet |
| --- | --- |
| `--validate` | Vérifie quelles URL répondent (Session + pooling + retry, concurrent) |
| `--threads N` | Workers concurrents, backend threads (défaut : 10) |
| `--async` / `--async-concurrency N` | Backend asynchrone (aiohttp) pour passer à l'échelle |
| `--delay S` | Délai (s) entre requêtes par worker |
| `--user-agent UA` | User-Agent personnalisé |
| `--no-verify-tls` | Désactive la vérification du certificat TLS |
| `--no-calibrate` | Désactive la calibration soft-404 (par défaut, les 200 des sites catch-all sont filtrés) |
| `--rank-sites` | Classe les sites par probabilité d'exposition SMTP/clés (chemins indicateurs *réellement exposés* ; nécessite `--validate`) |
| `--deduplicate` | Déduplication normalisée des URL |
| `--filter-type T…` | Ne garde que les URL contenant ces types |
| `--resume` | Ignore les URL déjà présentes dans la sortie existante (`.txt`/`.ndjson`) |
| `-o`, `--output FILE` | Sortie ; format déduit de l'extension (`.txt`, `.tsv`, `.json`, `.ndjson`, `.html`) |

### Classement des sites (probabilité d'exposition)

Avec `--validate --rank-sites`, chaque domaine reçoit un score (0–100) d'après
les **chemins indicateurs réellement exposés** : un `.env`, un `.git/config`,
`/actuator/env`, un `docker-compose`, une sauvegarde `.sql`… pèsent lourd ; un
`/admin` en 404 ne compte pas. Les domaines sont triés décroissant, pour viser
les plus prometteurs d'abord (puis clearkey). Même logique dans l'interface web,
où les sites les mieux classés remontent en haut.

**Calibration soft-404 (anti faux positifs).** Beaucoup de sites (SPA, pages
d'erreur custom, WAF) répondent **200 pour tout** : un `/.env` inexistant renvoie
alors la page d'accueil, et le classement se mettrait à mentir. Avant de tester,
l'outil sonde un chemin bidon par domaine pour capturer la **réponse par défaut**
(code + taille + type), et ne compte un chemin comme **vrai hit** que si sa réponse
en **diffère** nettement — un `.env` en `text/plain` là où le défaut est de l'HTML
est un signal fort. Résultat : les sites catch-all n'inflationnent plus le score,
et tu peux utiliser une **grosse wordlist sans perdre en fiabilité**. Activé par
défaut ; `--no-calibrate` pour revenir au simple `status < 400`.

Avec une sortie `.ndjson` + backend threads, les résultats sont écrits **au fil
de l'eau** (streaming), ce qui permet les très gros scans et la reprise.

### Fichiers fournis

- `wordlists/paths.txt` — wordlist curée de ~270 PATH haute valeur (défaut rapide, pour beaucoup de domaines).
- `wordlists/paths-medium.txt` — ~970 PATH orientés fuite de config/SMTP/clés (frameworks, cloud/CI, mail, sauvegardes) ; à passer avec `--wordlist` pour creuser un site. La calibration soft-404 garde le résultat fiable malgré la taille.
- `config/default.yaml` — chemins, patterns d'endpoints, clés et extensions, à passer avec `--config`.
- `example/urls.txt` — exemple d'entrée.

### Exemples

```bash
# Pipeline complet : Tranco + katana + archives + wordlist -> liste dédupliquée
python generate_urls.py --tranco tranco.csv --tranco-top 500 \
    --katana --common-crawl --wayback \
    --wordlist wordlists/paths.txt --paths -o cibles.txt

# Puis détection avec clearkey
clearkey cibles.txt -o rapport.html

# Générer + garder seulement les URL vivantes, en JSON
python generate_urls.py -i urls.txt --paths --config config/default.yaml \
    --validate --threads 20 -o urls.json
```

## Avertissement

La validation (`--validate`), katana et les sources d'archives effectuent des
requêtes réseau vers les domaines fournis. À n'utiliser que sur des actifs dont
vous êtes propriétaire ou pour lesquels vous disposez d'une autorisation explicite.

## Licence

Voir [LICENSE](LICENSE).
