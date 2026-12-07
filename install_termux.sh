#!/data/data/com.termux/files/usr/bin/bash
# Installe juxu en arriere-plan sur Termux, via Termux:Boot.
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"

# Commande 'juxu' (juxu stats, juxu status, juxu hits ...)
echo "Installation de la commande 'juxu'..."
pip install -e "$DIR"

BOOT="$HOME/.termux/boot"
mkdir -p "$BOOT"

cat > "$BOOT/juxu.sh" <<EOF
#!/data/data/com.termux/files/usr/bin/bash
# Empeche Android d'endormir le collecteur, puis le lance en fond.
termux-wake-lock 2>/dev/null || true
cd "$DIR"
nohup python bjscan.py daemon >> "$DIR/juxu.log" 2>&1 &
EOF
chmod +x "$BOOT/juxu.sh"

echo "Script de demarrage installe : $BOOT/juxu.sh"
echo
echo "Il reste 2 choses a faire :"
echo "  1. Installer l'appli 'Termux:Boot' (F-Droid) et l'ouvrir une fois"
echo "     (sinon Android ne lance rien au demarrage)."
echo "  2. Pour demarrer tout de suite, sans redemarrer le telephone :"
echo "       termux-wake-lock; nohup python $DIR/bjscan.py daemon >> $DIR/juxu.log 2>&1 &"
echo
echo "Suivi du journal : tail -f $DIR/juxu.log"
