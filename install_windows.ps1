# Installe juxu sur Windows :
#   1. la commande 'juxu' (juxu stats, juxu status, juxu hits ...) ;
#   2. une tache planifiee qui lance le daemon en arriere-plan au demarrage
#      de session et se relance si elle tombe.
# Le script demande lui-meme les droits administrateur (UAC) pour la tache.

param([switch]$Elevated)
$dir = $PSScriptRoot

# --- Etape 1 (en utilisateur) : installer la commande 'juxu' -----------------
if (-not $Elevated) {
    Write-Host "Installation de la commande 'juxu'..."
    python -m pip install -e $dir
}

# --- Auto-elevation : on se relance en admin pour enregistrer la tache -------
$admin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
if (-not $admin) {
    Write-Host "Demande des droits administrateur (UAC) pour la tache de fond..."
    Start-Process powershell.exe -Verb RunAs -ArgumentList `
        "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Elevated"
    exit
}

# --- Etape 2 (en admin) : la tache de fond -----------------------------------
$ErrorActionPreference = "Stop"
# pythonw = pas de fenetre console (vrai arriere-plan)
$py = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $py) { $py = (Get-Command python.exe -ErrorAction Stop).Source }
$script = Join-Path $dir "bjscan.py"

$action    = New-ScheduledTaskAction -Execute $py -Argument "`"$script`" daemon" -WorkingDirectory $dir
$trigger   = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" `
    -LogonType Interactive -RunLevel Limited
$settings  = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 5)

Register-ScheduledTask -TaskName "juxu" -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings `
    -Description "Collecteur juxu (services exposes du Benin)" -Force | Out-Null

Start-ScheduledTask -TaskName "juxu"

Write-Host ""
Write-Host "OK : commande 'juxu' + tache de fond installees et demarrees."
Write-Host "Verifier : juxu status"
Write-Host "Journal  : juxu watch"
Write-Host "Arret    : Unregister-ScheduledTask -TaskName juxu -Confirm:`$false"
Write-Host ""
Write-Host "Cette fenetre administrateur peut etre fermee."
pause
