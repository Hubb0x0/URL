"""
detection.py - Détection de secrets exposés dans du texte.

Trois mécanismes :
  1. patterns haute confiance (spécifiques à un fournisseur)
  2. détection par entropie (chaînes à forte entropie non couvertes par un pattern)
  3. réduction des faux positifs : allowlist de placeholders, gate d'entropie sur
     les patterns génériques, validation Luhn des numéros de carte, niveau de
     confiance par finding.

Chaque finding : {type, sample (masqué), weight, confidence}.
"""

import math
import re
from typing import Dict, List, Tuple

# --- Patterns spécifiques (nom -> regex) ---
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
    # Numéros de carte (validés par Luhn ci-dessous).
    "credit_card": r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b",
    # Contextuel (bruyant) : valeur gatée par entropie plus bas.
    "generic_secret_assignment": r"(?i)(?:api[_-]?key|secret|token|passwd|password)\s*[=:]\s*[\"']?([A-Za-z0-9_\-\.]{12,})",
}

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
    "credit_card": 40,
    "generic_secret_assignment": 15,
    "high_entropy_string": 20,
}

# Niveau de confiance par type (sinon "high" pour tout pattern spécifique ajouté).
CONFIDENCE: Dict[str, str] = {
    "jwt": "medium",
    "generic_secret_assignment": "low",
    "high_entropy_string": "medium",
}

_DEFAULT_WEIGHT = 20
_CONF_RANK = {"low": 0, "medium": 1, "high": 2}

_COMPILED: Dict[str, "re.Pattern"] = {
    name: re.compile(pat) for name, pat in _RAW_PATTERNS.items()
}

# Valeurs factices fréquentes (placeholders/exemples) à ne jamais signaler.
_PLACEHOLDER_SUBSTRINGS = (
    "example",
    "xxxx",
    "placeholder",
    "your_",
    "your-",
    "yourkey",
    "yourtoken",
    "changeme",
    "dummy",
    "test_key",
    "sample",
    "redacted",
    "<",
    "{{",
)


def add_patterns(patterns: Dict[str, str], weights: Dict[str, int] = None) -> None:
    """Ajoute/écrase des patterns de secrets (depuis une config externe)."""
    for name, pat in (patterns or {}).items():
        try:
            _COMPILED[name] = re.compile(pat)
            _RAW_PATTERNS[name] = pat
            CONFIDENCE.setdefault(name, "high")
        except re.error:
            continue
    if weights:
        SECRET_WEIGHTS.update(weights)


def shannon_entropy(data: str) -> float:
    """Entropie de Shannon (bits/caractère) d'une chaîne."""
    if not data:
        return 0.0
    freq = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def luhn_valid(number: str) -> bool:
    """Validation Luhn d'un numéro (chiffres uniquement)."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 12:
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(s in low for s in _PLACEHOLDER_SUBSTRINGS):
        return True
    # Valeur trop répétitive (aaaa…, 0000…, 1234…).
    if len(set(value)) <= 2:
        return True
    return False


def _mask(value: str) -> str:
    value = value.strip()
    if len(value) <= 12:
        return value[:2] + "***"
    return f"{value[:6]}…{value[-4:]}"


# Tokens candidats pour l'analyse d'entropie.
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _entropy_findings(
    text: str, already: set, min_len: int = 24
) -> List[Dict[str, object]]:
    """Trouve des chaînes à forte entropie non déjà couvertes par un pattern."""
    findings = []
    seen = set()
    for match in _TOKEN_RE.finditer(text):
        token = match.group(0)
        if token in seen or token in already:
            continue
        if any(token in a or a in token for a in already):
            continue
        if _is_placeholder(token):
            continue
        ent = shannon_entropy(token)
        is_hex = bool(_HEX_RE.match(token))
        # Seuils : hex >= 3.0 (len>=32), sinon base64-like >= 4.3.
        if (is_hex and len(token) >= 32 and ent >= 3.0) or (
            not is_hex and ent >= 4.3
        ):
            seen.add(token)
            findings.append(
                {
                    "type": "high_entropy_string",
                    "sample": _mask(token),
                    "weight": SECRET_WEIGHTS["high_entropy_string"],
                    "confidence": "medium",
                    "entropy": round(ent, 2),
                }
            )
    return findings


def scan_text(
    text: str,
    entropy: bool = False,
    min_confidence: str = "low",
    max_findings: int = 200,
    include_raw: bool = False,
) -> List[Dict[str, object]]:
    """
    Cherche des secrets dans `text`.

    - entropy=True active aussi la détection par entropie.
    - min_confidence filtre les findings ("low" | "medium" | "high").
    - include_raw=True attache le secret brut sous "_raw" (usage interne, pour
      la vérification ; à retirer avant tout export).
    """
    if not text:
        return []

    min_rank = _CONF_RANK.get(min_confidence, 0)
    seen: set = set()
    matched_values: set = set()
    findings: List[Dict[str, object]] = []

    for name, regex in _COMPILED.items():
        for match in regex.finditer(text):
            raw = match.group(0)
            # Valeur capturée (groupe 1) pour les patterns contextuels.
            captured = match.group(1) if match.groups() else raw

            if name == "credit_card" and not luhn_valid(raw):
                continue
            if _is_placeholder(captured):
                continue

            confidence = CONFIDENCE.get(name, "high")
            # Gate d'entropie sur le pattern générique : une valeur à faible
            # entropie (ex: password=password) n'est pas un vrai secret.
            if name == "generic_secret_assignment":
                if shannon_entropy(captured) < 3.0:
                    continue
                if shannon_entropy(captured) >= 4.0:
                    confidence = "medium"

            if _CONF_RANK[confidence] < min_rank:
                matched_values.add(raw)
                continue

            key = (name, raw)
            if key in seen:
                continue
            seen.add(key)
            matched_values.add(raw)
            entry = {
                "type": name,
                "sample": _mask(raw),
                "weight": SECRET_WEIGHTS.get(name, _DEFAULT_WEIGHT),
                "confidence": confidence,
            }
            # Valeur verifiable : le secret lui-même (groupe capturé si présent).
            if include_raw:
                entry["_raw"] = captured if match.groups() else raw
            findings.append(entry)
            if len(findings) >= max_findings:
                return findings

    if entropy and _CONF_RANK["medium"] >= min_rank:
        for f in _entropy_findings(text, matched_values):
            findings.append(f)
            if len(findings) >= max_findings:
                break

    return findings


def secret_score(findings: List[Dict[str, object]]) -> int:
    """Score de criticité cumulé (0-100) pour une liste de secrets trouvés."""
    return min(sum(int(f.get("weight", _DEFAULT_WEIGHT)) for f in findings), 100)
