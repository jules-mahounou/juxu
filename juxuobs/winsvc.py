"""
Module winsvc — instantane des services Windows de la machine locale.  LOCAL.

Liste les services (nom, etat, demarrage) via PowerShell/CIM. Purement local :
on observe SA PROPRE machine, aucun reseau, aucune cible. Ne fait rien hors
Windows (le daemon peut tourner sur un serveur Linux). Desactive par defaut.
"""

import json
import platform
import subprocess

from .core import db, log

_PS = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command"]
_CMD = ("Get-CimInstance Win32_Service | "
        "Select-Object Name,DisplayName,State,StartMode | ConvertTo-Json -Compress")


def snapshot(c):
    if platform.system() != "Windows":
        log("[winsvc] ignore : pas sous Windows.")
        return 0
    try:
        out = subprocess.run(_PS + [_CMD], capture_output=True, text=True, timeout=60)
    except Exception as e:
        log(f"[winsvc] echec: {e}")
        return 0
    try:
        data = json.loads(out.stdout or "[]")
    except Exception:
        log("[winsvc] sortie PowerShell illisible.")
        return 0
    if isinstance(data, dict):
        data = [data]
    c.execute("DELETE FROM win_services")   # on garde l'instantane courant
    n = 0
    for s in data:
        c.execute("INSERT OR REPLACE INTO win_services "
                  "VALUES(?,?,?,?,datetime('now'))",
                  (s.get("Name", ""), s.get("DisplayName", ""),
                   s.get("State", ""), str(s.get("StartMode", ""))))
        n += 1
    c.commit()
    log(f"[winsvc] {n} services Windows releves.")
    return n
