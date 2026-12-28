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

### Options principales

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
| `--validate` | Validation HTTP active des URL générées |
| `--deduplicate` | Déduplication normalisée des URL |
| `--common-crawl --cc-domain DOMAIN` | Enrichit via l'index Common Crawl |

### Exemples

```bash
python generate_urls.py -i urls.txt --paths --keys --extensions -o output.tsv
python generate_urls.py -i urls.txt --extended --depth 3 -o results.json
```

## Avertissement

Les options de validation active (`--validate`, `--common-crawl`) effectuent des
requêtes réseau vers les domaines fournis. À n'utiliser que sur des actifs dont
vous êtes propriétaire ou pour lesquels vous disposez d'une autorisation explicite.

## Licence

Voir [LICENSE](LICENSE).
