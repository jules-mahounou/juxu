"""
Module logwatch — surveillance des echecs de connexion locaux.  LOCAL.

Compte les evenements 4625 (echec d'ouverture de session) du journal Security
sur 24 h, via PowerShell. Purement local. La lecture du journal Security exige
en general des droits administrateur ; sans ca, le module le signale et passe.
Ne fait rien hors Windows. Desactive par defaut.
"""

import platform
import subprocess

from .core import db, log

_PS = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command"]
_CMD = ("try { (Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;"
        "StartTime=(Get-Date).AddDays(-1)} -ErrorAction Stop | "
        "Measure-Object).Count } catch { 'ERR' }")


def check(c):
    if platform.system() != "Windows":
        log("[logwatch] ignore : pas sous Windows.")
        return 0
    try:
        out = subprocess.run(_PS + [_CMD], capture_output=True, text=True, timeout=60)
    except Exception as e:
        log(f"[logwatch] echec: {e}")
        return 0
    val = (out.stdout or "").strip()
    if val == "ERR" or not val.isdigit():
        log("[logwatch] journal Security illisible (droits admin requis ?).")
        return 0
    count = int(val)
    c.execute("INSERT INTO sec_events(kind, detail, at) "
              "VALUES('failed_logons_24h', ?, datetime('now'))", (str(count),))
    c.commit()
    log(f"[logwatch] {count} echecs de connexion sur 24 h.")
    return count
