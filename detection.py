"""
detection.py - Détection de secrets exposés dans du texte.

Fournit une bibliothèque de patterns (clés d'API, tokens, clés privées,
identifiants SMTP, etc.) et une fonction scan_text() qui renvoie les secrets
trouvés sous forme redacted (jamais le secret complet).

Les patterns peuvent être étendus via un fichier de config externe (voir
generate_urls.py --config).
"""

import re
from typing import Dict, List

# Patterns haute confiance (spécifiques à un fournisseur), associés à un poids
# de criticité. Chaque entrée : nom -> (regex compilée, poids).
_RAW_PATTERNS: Dict[str, str] = {
    "stripe_secret_key": r"sk_live_[0-9a-zA-Z]{24,}",
    "stripe_restricted_key": r"rk_live_[0-9a-zA-Z]{24,}",
    "aws_access_key_id": r"AKIA[0-9A-Z]{16}",
    "github_pat": r"ghp_[0-9A-Za-z]{36}",
    "github_oauth": r"gho_[0-9A-Za-z]{36}",
    "github_fine_grained": r"github_pat_[0-9A-Za-z_]{22,}",
    "openai_key": r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}",
    "google_api_key": r"AIza[0-9A-Za-z_\-]{35}",
    "slack_token": r"xox[baprs]-[0-9A-Za-z-]{10,}",
    "slack_webhook": r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+",
    "sendgrid_key": r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",
    "mailgun_key": r"key-[0-9a-f]{32}",
    "twilio_sid": r"AC[0-9a-f]{32}",
    "private_key_block": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
    "jwt": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "smtp_url_credentials": r"smtp(?:s)?://[^:\s/]+:[^@\s/]+@[^\s/]+",
    # Contextuel (plus bruyant) : clé/secret/token/mot de passe affectés en clair.
    "generic_secret_assignment": r"(?i)(?:api[_-]?key|secret|token|passwd|password)\s*[=:]\s*[\"']?([A-Za-z0-9_\-\.]{12,})",
}

# Poids de criticité par type (0-100 partiel, cumulé puis plafonné en amont).
SECRET_WEIGHTS: Dict[str, int] = {
    "stripe_secret_key": 50,
    "stripe_restricted_key": 40,
    "aws_access_key_id": 50,
    "github_pat": 45,
    "github_oauth": 45,
    "github_fine_grained": 45,
    "openai_key": 40,
    "google_api_key": 35,
    "slack_token": 35,
    "slack_webhook": 25,
    "sendgrid_key": 40,
    "mailgun_key": 35,
    "twilio_sid": 25,
    "private_key_block": 60,
    "jwt": 20,
    "smtp_url_credentials": 50,
    "generic_secret_assignment": 15,
}

_DEFAULT_WEIGHT = 20

# Patterns compilés (nom -> regex). Reconstruit si on ajoute des patterns.
_COMPILED: Dict[str, "re.Pattern"] = {
    name: re.compile(pat) for name, pat in _RAW_PATTERNS.items()
}


def add_patterns(patterns: Dict[str, str], weights: Dict[str, int] = None) -> None:
    """Ajoute/écrase des patterns de secrets (depuis une config externe)."""
    for name, pat in (patterns or {}).items():
        try:
            _COMPILED[name] = re.compile(pat)
            _RAW_PATTERNS[name] = pat
        except re.error:
            # Pattern invalide : ignoré silencieusement (pas de garde-fou ici).
            continue
    if weights:
        SECRET_WEIGHTS.update(weights)


def _mask(value: str) -> str:
    """Masque un secret pour l'affichage : garde le début et la fin."""
    value = value.strip()
    if len(value) <= 12:
        return value[:2] + "***"
    return f"{value[:6]}…{value[-4:]}"


def scan_text(text: str, max_findings: int = 100) -> List[Dict[str, object]]:
    """
    Cherche des secrets dans `text`.

    Renvoie une liste de dicts : {type, sample (redacted), weight}.
    Les doublons (même type + même valeur) sont fusionnés.
    """
    if not text:
        return []

    seen = set()
    findings: List[Dict[str, object]] = []
    for name, regex in _COMPILED.items():
        for match in regex.finditer(text):
            raw = match.group(0)
            key = (name, raw)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                {
                    "type": name,
                    "sample": _mask(raw),
                    "weight": SECRET_WEIGHTS.get(name, _DEFAULT_WEIGHT),
                }
            )
            if len(findings) >= max_findings:
                return findings
    return findings


def secret_score(findings: List[Dict[str, object]]) -> int:
    """Score de criticité cumulé (0-100) pour une liste de secrets trouvés."""
    return min(sum(int(f.get("weight", _DEFAULT_WEIGHT)) for f in findings), 100)
