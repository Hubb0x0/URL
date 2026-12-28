"""
verification.py - Vérifie si un secret trouvé est encore VALIDE (live).

Chaque vérificateur fait un appel LECTURE SEULE vers l'endpoint d'identité du
fournisseur (whoami) : 200 => valide, 401/403 => invalide, autre => inconnu.

AVERTISSEMENT : la vérification envoie le secret trouvé à l'API du fournisseur.
À n'utiliser que sur des actifs dont vous êtes propriétaire ou autorisé à tester.
Désactivé par défaut (--verify-secrets).
"""

from typing import Dict, List, Any

import requests

# valid | invalid | unknown | error | unsupported


def _status_from_code(code: int) -> str:
    if code == 200:
        return "valid"
    if code in (401, 403):
        return "invalid"
    return "unknown"


def _bearer(session, url, token, timeout):
    r = session.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=timeout)
    return _status_from_code(r.status_code)


def _verify_stripe(session, token, timeout):
    r = session.get("https://api.stripe.com/v1/account", auth=(token, ""), timeout=timeout)
    return _status_from_code(r.status_code)


def _verify_github(session, token, timeout):
    r = session.get(
        "https://api.github.com/user",
        headers={"Authorization": f"token {token}"},
        timeout=timeout,
    )
    return _status_from_code(r.status_code)


def _verify_openai(session, token, timeout):
    return _bearer(session, "https://api.openai.com/v1/models", token, timeout)


def _verify_sendgrid(session, token, timeout):
    return _bearer(session, "https://api.sendgrid.com/v3/scopes", token, timeout)


def _verify_slack(session, token, timeout):
    r = session.post(
        "https://slack.com/api/auth.test",
        headers={"Authorization": f"Bearer {token}"},
        timeout=timeout,
    )
    try:
        return "valid" if r.json().get("ok") else "invalid"
    except ValueError:
        return "unknown"


def _verify_gitlab(session, token, timeout):
    r = session.get(
        "https://gitlab.com/api/v4/user",
        headers={"PRIVATE-TOKEN": token},
        timeout=timeout,
    )
    return _status_from_code(r.status_code)


# type de secret -> vérificateur
_VERIFIERS = {
    "stripe_secret_key": _verify_stripe,
    "stripe_restricted_key": _verify_stripe,
    "github_pat": _verify_github,
    "github_oauth": _verify_github,
    "github_fine_grained": _verify_github,
    "openai_key": _verify_openai,
    "sendgrid_key": _verify_sendgrid,
    "slack_token": _verify_slack,
    "gitlab_pat": _verify_gitlab,
}


def verify_secret(secret_type: str, raw: str, session=None, timeout: int = 8) -> str:
    """Vérifie un secret. Renvoie valid | invalid | unknown | error | unsupported."""
    verifier = _VERIFIERS.get(secret_type)
    if not verifier or not raw:
        return "unsupported"
    sess = session or requests.Session()
    try:
        return verifier(sess, raw, timeout)
    except requests.exceptions.RequestException:
        return "error"


def verify_findings(
    findings: List[Dict[str, Any]], timeout: int = 8, session=None
) -> int:
    """
    Vérifie en place chaque finding disposant d'un '_raw'.

    Ajoute finding['verified'] et retire '_raw' (le secret brut n'est jamais
    conservé au-delà de la vérification). Renvoie le nombre de secrets valides.
    """
    sess = session or requests.Session()
    valid_count = 0
    for f in findings:
        raw = f.pop("_raw", None)
        status = verify_secret(f.get("type", ""), raw, sess, timeout)
        f["verified"] = status
        if status == "valid":
            valid_count += 1
    return valid_count
