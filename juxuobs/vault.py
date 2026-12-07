"""
Module vault — petit coffre a cles API (GitHub, Shodan, ...).

Plusieurs cles par service, avec bascule automatique : si une cle est expiree ou
a atteint son quota, les modules passent a la suivante. Les cles vivent dans
`secrets.json` (a cote du code, NON versionne) et ne quittent jamais la machine.
"""

import os
import json
import time
import uuid

from .core import BASE

PATH = os.path.join(BASE, "secrets.json")


def _load():
    if not os.path.exists(PATH):
        return {}
    try:
        with open(PATH, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _save(d):
    with open(PATH, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2)
    try:
        os.chmod(PATH, 0o600)  # lecture proprietaire seul (POSIX)
    except OSError:
        pass


def _mask(tok):
    return (tok[:4] + "…" + tok[-4:]) if len(tok) > 8 else "…"


def add(service, label, token):
    d = _load()
    d.setdefault(service, []).append({
        "id": uuid.uuid4().hex[:8], "label": label, "token": token,
        "status": "inconnu", "added": time.strftime("%Y-%m-%d")})
    _save(d)


def remove(kid):
    d = _load()
    for s in list(d):
        d[s] = [k for k in d[s] if k["id"] != kid]
    _save(d)


def listing(service=None, masked=True):
    d = _load()
    svcs = [service] if service else list(d.keys())
    out = []
    for s in svcs:
        for k in d.get(s, []):
            out.append({
                "service": s, "id": k["id"], "label": k.get("label", ""),
                "status": k.get("status", "inconnu"), "added": k.get("added", ""),
                "token": _mask(k["token"]) if masked else k["token"]})
    return out


def tokens(service):
    """Liste (id, token) a essayer : d'abord le coffre, puis la variable
    d'environnement en dernier recours (retro-compatibilite)."""
    d = _load()
    toks = [(k["id"], k["token"]) for k in d.get(service, [])]
    env = os.environ.get(service.upper() + "_TOKEN")
    if not env and service == "github":
        env = os.environ.get("GITHUB_TOKEN")
    if env:
        toks.append((None, env))
    return toks


def mark(service, kid, status):
    if kid is None:
        return
    d = _load()
    for k in d.get(service, []):
        if k["id"] == kid:
            k["status"] = status
            k["checked"] = time.strftime("%Y-%m-%d %H:%M")
    _save(d)
