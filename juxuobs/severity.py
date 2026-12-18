"""
Calibration de la gravite — transformer une CVE brute en un verdict honnete.

Lecon de terrain : le CVSS dit la gravite THEORIQUE, l'EPSS dit la probabilite
REELLE d'exploitation (30 j), le KEV dit "exploitee en ce moment". Un CVSS 9
avec un EPSS a 2 % est presque toujours du bruit — souvent un faux positif de
detection de version. On trie et on etiquette d'apres ce bon sens, jamais
d'apres le seul CVSS.

Et surtout : une CVE deduite d'une banniere de version n'est JAMAIS une
certitude. La distribution (Debian/Ubuntu...) retroporte souvent le correctif
sans changer le numero de version affiche. D'ou CVE_CAVEAT, a coller partout ou
l'on presente une CVE issue d'une version : c'est un POTENTIEL, pas un fait.
"""

# Avertissement a afficher sur toute vulnerabilite deduite d'une version.
CVE_CAVEAT = (
    "potentiel — deduit de la version annoncee, NON confirme : un correctif "
    "retroporte peut deja couvrir la faille. Confirmation = test autorise (mandat)."
)


def verdict(kev, cvss, epss):
    """Classe une CVE. Retourne (rang, etiquette). Rang eleve = a traiter d'abord.

    Rangs : 4 KEV · 3 EPSS eleve · 2 EPSS plausible · 1 faible · 0 bruit probable
    (le bruit est tout en bas : CVSS eleve mais EPSS minuscule = trompeur)."""
    cvss = float(cvss or 0)
    epss = float(epss or 0)
    if kev:
        return 4, "CRITIQUE — activement exploitee (KEV)"
    if epss >= 0.50:
        return 3, f"ELEVE — exploitation probable (EPSS {epss:.0%})"
    if epss >= 0.10:
        return 2, f"MOYEN — exploitation plausible (EPSS {epss:.0%})"
    if cvss >= 7.0:
        return 0, (f"BRUIT probable — CVSS {cvss:g} mais EPSS {epss:.0%} "
                   "(souvent faux positif de version)")
    return 1, f"FAIBLE (CVSS {cvss:g}, EPSS {epss:.0%})"


def host_rank(idx, cve_list):
    """Priorite d'un hote = sa pire CVE. Retourne (rang, epss_max, cvss_max, kev)
    pour trier les hotes entre eux. idx = {cve: (cvss, epss, kev)}."""
    best = (-1, 0.0, 0.0, 0)
    for v in cve_list:
        cvss, epss, kev = idx.get(v, (0, 0, 0))
        rang, _ = verdict(kev, cvss, epss)
        cand = (rang, float(epss or 0), float(cvss or 0), 1 if kev else 0)
        if cand > best:
            best = cand
    return best


def rank_cves(idx, cve_list):
    """CVE triees (pire d'abord). Retourne [(etiquette, cvss, epss, kev, cve)]."""
    rows = []
    for v in cve_list:
        cvss, epss, kev = idx.get(v, (0, 0, 0))
        rang, lab = verdict(kev, cvss, epss)
        rows.append((rang, float(epss or 0), float(cvss or 0),
                     lab, float(cvss or 0), float(epss or 0), 1 if kev else 0, v))
    rows.sort(key=lambda r: (r[0], r[1], r[2]), reverse=True)
    return [(r[3], r[4], r[5], r[6], r[7]) for r in rows]
