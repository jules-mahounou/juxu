#!/usr/bin/env python3
"""
Point d'entree historique, conserve pour la tache de fond
(`pythonw bjscan.py daemon`). Tout le code vit desormais dans le paquet juxuobs.
Utilise de preference la commande `juxu`.
"""

from juxuobs.cli import main

if __name__ == "__main__":
    main()
