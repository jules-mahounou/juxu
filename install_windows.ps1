# Installe juxu en arriere-plan au demarrage de session (Windows).
# Equivalent sans dependance d'un service : une tache planifiee qui tourne
# en continu, demarre toute seule a l'ouverture de session et se relance
# si elle tombe. (Pour un vrai service sans ouverture de session, voir le README : NSSM.)
$ErrorActionPreference = "Stop"

$dir = $PSScriptRoot
# pythonw = pas de fenetre console (vrai arriere-plan)
$py = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $py) { $py = (Get-Command python.exe -ErrorAction Stop).Source }
$script = Join-Path $dir "bjscan.py"

$action   = New-ScheduledTaskAction -Execute $py -Argument "`"$script`" daemon" -WorkingDirectory $dir
$trigger  = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 5)

Register-ScheduledTask -TaskName "juxu" -Action $action -Trigger $trigger `
    -Settings $settings -Description "Collecteur juxu (services exposes du Benin)" -Force

Start-ScheduledTask -TaskName "juxu"
Write-Host "Tache 'juxu' installee et demarree."
Write-Host "Journal : $dir\juxu.log"
Write-Host "Etat   : Get-ScheduledTask juxu | Get-ScheduledTaskInfo"
Write-Host "Arret  : Unregister-ScheduledTask -TaskName juxu -Confirm:`$false"
