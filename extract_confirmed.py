#!/usr/bin/env python3
"""extract_confirmed.py - Extrait les expositions CONFIRMEES d'une sortie .ndjson.

Une exposition est « confirmee » quand la verification de contenu UHQ a trouve la
signature attendue (un vrai .env avec des CLE=valeur, un .git/config avec [core],
un dump SQL avec INSERT INTO, etc.) -- pas juste un chemin qui repond 200.

Usage :
    python extract_confirmed.py <sortie.ndjson> [fichier_sortie.txt]

Sans fichier de sortie, n'affiche que le resume a l'ecran.
"""

import json
import sys


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python extract_confirmed.py <in.ndjson> [out.txt]")
        return 2
    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else None

    confirmed = []   # (kind, url) : contenu verifie = exposition certaine
    live_risky = []  # (kind, url) : chemin sensible vivant mais NON confirme
    try:
        with open(src, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                url = d.get("url", "")
                kind = d.get("exposure_kind", "") or "?"
                if d.get("confirmed") is True:
                    confirmed.append((kind, url))
                elif d.get("confirmed") is False and d.get("valid"):
                    live_risky.append((kind, url))
    except OSError as e:
        print("erreur lecture %s : %s" % (src, e))
        return 1

    confirmed.sort()
    live_risky.sort()

    if dst:
        with open(dst, "w", encoding="utf-8") as f:
            f.write("# Expositions CONFIRMEES (contenu verifie) : %d\n" % len(confirmed))
            for kind, url in confirmed:
                f.write("%-14s %s\n" % (kind, url))
            if live_risky:
                f.write("\n# Vivantes mais NON confirmees (a verifier a la main) : %d\n"
                        % len(live_risky))
                for kind, url in live_risky:
                    f.write("%-14s %s\n" % (kind, url))

    print("=" * 52)
    print("  Expositions CONFIRMEES : %d" % len(confirmed))
    print("  Vivantes non confirmees : %d" % len(live_risky))
    print("=" * 52)
    for kind, url in confirmed[:60]:
        print("  [%s] %s" % (kind, url))
    if len(confirmed) > 60:
        print("  ... (+%d, voir le fichier)" % (len(confirmed) - 60))
    if dst:
        print("\nDetail ecrit dans : %s" % dst)
    return 0


if __name__ == "__main__":
    sys.exit(main())
