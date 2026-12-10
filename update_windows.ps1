# Relance la tache de fond "juxu" apres une mise a jour (appele par: juxu update).
# Essaie d'abord sans elevation ; ne demande l'UAC que si le redemarrage l'exige.
param([switch]$Elevated)

function Restart-Juxu {
    $t = Get-ScheduledTask -TaskName "juxu" -ErrorAction SilentlyContinue
    if (-not $t) {
        Write-Host "Tache 'juxu' introuvable — lance d'abord install_windows.ps1."
        return $false
    }
    Stop-ScheduledTask  -TaskName "juxu" -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    Start-ScheduledTask -TaskName "juxu" -ErrorAction Stop
    Write-Host "Tache 'juxu' redemarree — le nouveau code est charge."
    return $true
}

try {
    if (Restart-Juxu) { exit 0 } else { exit 1 }
} catch {
    if (-not $Elevated) {
        Write-Host "Redemarrage : droits administrateur requis — demande UAC..."
        Start-Process powershell.exe -Verb RunAs -ArgumentList `
            "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Elevated"
        exit 0
    }
    Write-Host "Echec du redemarrage meme en administrateur : $_"
    exit 1
}
