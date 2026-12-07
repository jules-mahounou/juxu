# Installe juxu en arriere-plan au demarrage de session (Windows).
# Equivalent sans dependance d'un service : une tache planifiee qui tourne en
# continu, demarre a l'ouverture de session et se relance si elle tombe.
# Le script demande lui-meme les droits administrateur (UAC), comme eNetenv.

# --- Auto-elevation : si on n'est pas admin, on se relance en admin ----------
$admin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
if (-not $admin) {
    Write-Host "Demande des droits administrateur (UAC)..."
    Start-Process powershell.exe -Verb RunAs -ArgumentList `
        "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit
}

$ErrorActionPreference = "Stop"
$dir = $PSScriptRoot
# pythonw = pas de fenetre console (vrai arriere-plan)
$py = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $py) { $py = (Get-Command python.exe -ErrorAction Stop).Source }
$script = Join-Path $dir "bjscan.py"

$action    = New-ScheduledTaskAction -Execute $py -Argument "`"$script`" daemon" -WorkingDirectory $dir
$trigger   = New-ScheduledTaskTrigger -AtLogOn
# la tache tourne comme TOI, a l'ouverture de session (pas besoin de droits admin pour tourner)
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
Write-Host "OK : tache 'juxu' installee et demarree."
Write-Host "Journal : $dir\juxu.log"
Write-Host "Etat    : Get-ScheduledTask juxu | Get-ScheduledTaskInfo"
Write-Host "Arret   : Unregister-ScheduledTask -TaskName juxu -Confirm:`$false"
Write-Host ""
Write-Host "Cette fenetre administrateur peut etre fermee."
pause
