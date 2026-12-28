# URL

Outil en ligne de commande pour générer des variantes d'URL à partir d'une liste
de base : chemins, endpoints courants, extensions de fichiers, et URL exposant des
clés d'API ou des endpoints SMTP. Chaque URL reçoit un score de criticité, et la
sortie peut être exportée en `.txt`, TSV, JSON, NDJSON ou HTML.

Pensé comme générateur de cibles candidates en amont d'un scanner (ex. détection
de clés exposées).

## Installation

```bash
pip install -r requirements.txt
```

## Utilisation

```bash
python generate_urls.py -i urls.txt -o output.txt
```

Le fichier d'entrée contient une URL par ligne ; les lignes vides et celles
commençant par `#` sont ignorées (voir `example/urls.txt`).

### Génération

| Option | Effet |
| --- | --- |
| `-i`, `--input` | Fichier d'URL en entrée (obligatoire) |
| `-o`, `--output` | Fichier de sortie ; le format est déduit de l'extension (`.txt`, `.tsv`, `.json`, `.ndjson`, `.html`) |
| `--paths` | Variantes de chemins (`/api`, `/admin`, …) |
| `--keys` | URL avec clés exposées (Stripe, AWS, OpenAI, GitHub, SMTP) |
| `--patterns` | Patterns courants (`/users/{id}`, `/graphql`, …) — nécessite `--patterns-config` |
| `--smtp` | Endpoints liés au SMTP |
| `--api-key` | Variantes de paramètres de clé d'API |
| `--extensions` | Variantes d'extensions de fichiers |
| `--extended` | Active toutes les générations |
| `--depth N` | Profondeur de génération des chemins (défaut : 2) |
| `--wordlist FILE` | Charge les chemins depuis une wordlist (type SecLists) au lieu des chemins par défaut |
| `--config FILE` | Config YAML/JSON : `paths`, `patterns`, `keys`, `extensions`, `secret_patterns`, `secret_weights` |
| `--deduplicate` | Déduplication normalisée des URL |

### Découverte réelle

| Option | Effet |
| --- | --- |
| `--discover` | Analyse `robots.txt` et `sitemap.xml` de chaque URL de base pour extraire de vrais chemins |
| `--extract-js` | Télécharge les fichiers JS liés à chaque page et en extrait les endpoints |
| `--common-crawl` | Enrichit via l'index Common Crawl |
| `--wayback` | Enrichit via la Wayback Machine |
| `--cc-domain DOMAIN` | Domaine cible pour Common Crawl / Wayback (sinon déduit des URL d'entrée) |

### Validation & scan de secrets

| Option | Effet |
| --- | --- |
| `--validate` | Validation HTTP active des URL générées (Session + pooling + retry/backoff, concurrente) |
| `--scan-secrets` | Scanne le corps, les en-têtes et la chaîne de redirection à la recherche de secrets (implique la validation) |
| `--entropy` | Signale aussi les chaînes à forte entropie (secrets sans format connu) |
| `--min-confidence low\|medium\|high` | Seuil de confiance minimal des secrets rapportés (défaut : low) |
| `--verify-secrets` | Vérifie les secrets trouvés auprès des API d'identité (Stripe, GitHub, OpenAI, SendGrid, Slack, GitLab) |
| `--threads N` | Workers concurrents, backend threads (défaut : 10) |
| `--async` / `--async-concurrency N` | Backend asynchrone (aiohttp) pour passer à l'échelle (défaut : 100) |
| `--delay S` | Délai (s) entre requêtes par worker (limitation de débit) |
| `--user-agent UA` | User-Agent personnalisé |
| `--no-verify-tls` | Désactive la vérification du certificat TLS |

Secrets détectés : Stripe, AWS, GitHub, OpenAI, Google, Slack, SendGrid, Mailgun,
Twilio, clés privées, JWT, identifiants SMTP, numéros de carte (validés par Luhn),
chaînes à forte entropie, plus des patterns maison via `--config`. Réduction des
faux positifs (allowlist de placeholders, gate d'entropie, niveau de confiance).
Les secrets sont affichés **masqués** (jamais en clair, même après vérification)
et font monter la criticité.

> **Vérification** : `--verify-secrets` envoie le secret trouvé à l'API du
> fournisseur (appel lecture seule) pour savoir s'il est encore actif. À
> n'utiliser que sur des actifs dont vous êtes propriétaire ou autorisé à tester.

### Passage à l'échelle

| Option | Effet |
| --- | --- |
| `--crawl` | Crawler borné same-origin à partir de chaque URL de base |
| `--crawl-depth N` | Profondeur max du crawl (défaut : 2) |
| `--max-pages N` | Pages max récupérées pendant le crawl (défaut : 100) |
| `--resume` | Ignore les URL déjà présentes dans la sortie existante (`.txt`/`.ndjson`) |

Avec une sortie `.ndjson` et le backend threads, les résultats sont écrits **au
fil de l'eau** (streaming), ce qui permet les très gros scans et la reprise.

### Fichiers fournis

Le dépôt embarque de quoi être utilisable immédiatement :

- `wordlists/paths.txt` — wordlist de ~270 PATH haute valeur (env/config, VCS, backups, cloud, admin, API, SMTP…), à passer avec `--wordlist`.
- `config/default.yaml` — config prête à l'emploi : patterns d'endpoints, clés, extensions et patterns de secrets supplémentaires (GitLab, npm, DigitalOcean, Square, Shopify, Firebase, Postman, GCP, PayPal…), à passer avec `--config` (et `--patterns-config`).
- `example/urls.txt` — exemple d'entrée.

### Exemples

```bash
# Génération simple
python generate_urls.py -i urls.txt --paths --keys --extensions -o output.tsv

# Pleine puissance : wordlist + config + découverte + scan de secrets
python generate_urls.py -i urls.txt \
    --wordlist wordlists/paths.txt --config config/default.yaml \
    --paths --keys --discover --extract-js \
    --scan-secrets --threads 20 -o report.html

# Archives (Wayback + Common Crawl) sur un domaine
python generate_urls.py -i urls.txt --wayback --common-crawl --cc-domain example.com -o out.json
```

> Avec `--config config/default.yaml`, `--patterns` et `--extended` fonctionnent
> (la config fournit la liste de patterns).

## Avertissement

Les options de validation active (`--validate`, `--common-crawl`) effectuent des
requêtes réseau vers les domaines fournis. À n'utiliser que sur des actifs dont
vous êtes propriétaire ou pour lesquels vous disposez d'une autorisation explicite.

## Licence

Voir [LICENSE](LICENSE).
