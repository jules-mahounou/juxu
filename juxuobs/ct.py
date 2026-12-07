"""
Module CT — decouverte de domaines via Certificate Transparency (crt.sh).

Chaque certificat HTTPS jamais emis est publie dans des journaux publics. En y
cherchant le suffixe .bj, on decouvre des sous-domaines que le balayage d'IP ne
voit pas (serveurs en virtual-host, interfaces oubliees...). 100 % passif :
on lit un journal public, on ne touche aucune machine.
"""

from .core import db, log, http_json

CRT = "https://crt.sh/?q={}&output=json"


def discover(c, query="%.bj", timeout=90):
    """Interroge crt.sh et enregistre les domaines trouves. `query` accepte
    le joker % de SQL (ex: %.bj pour tout le Benin, %.gouv.bj pour l'Etat)."""
    url = CRT.format(query.replace("%", "%25"))
    log(f"[ct] interrogation de crt.sh pour '{query}' (peut etre long)...")
    try:
        rows = http_json(url, timeout=timeout, retries=4)
    except Exception as e:
        log(f"[ct] echec crt.sh ({e}) — crt.sh est souvent surcharge, on reessaiera a la prochaine passe.")
        return 0
    seen = {}
    for r in rows:
        for name in str(r.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if not name.endswith(".bj") or " " in name:
                continue
            na = r.get("not_after", "")
            if name not in seen or na > seen[name]:
                seen[name] = na
    for name, na in seen.items():
        c.execute(
            "INSERT INTO domains(name, source, ct_not_after, first_seen, last_seen) "
            "VALUES(?, 'ct', ?, datetime('now'), datetime('now')) "
            "ON CONFLICT(name) DO UPDATE SET ct_not_after=excluded.ct_not_after, "
            "last_seen=datetime('now')",
            (name, na))
    c.commit()
    log(f"[ct] {len(seen)} domaines .bj en base (nouveaux + vus).")
    return len(seen)
