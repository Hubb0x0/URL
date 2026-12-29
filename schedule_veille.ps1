<#
  schedule_veille.ps1 - Planifie la veille quotidienne (Planificateur Windows).

  Usage (clic droit -> Executer avec PowerShell, ou) :
      powershell -ExecutionPolicy Bypass -File schedule_veille.ps1 -Time 09:00

  Cree/MAJ une tache "URL-sentinel veille" qui lance la veille chaque jour,
  sans ouvrir de fenetre de navigateur (--no-open). Le rapport est ecrit dans
  reports\veille.html. Pour supprimer la tache :
      Unregister-ScheduledTask -TaskName "URL-sentinel veille" -Confirm:$false
#>
param([string]$Time = "09:00")

$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { $py = (Get-Command py -ErrorAction SilentlyContinue).Source }
if (-not $py) { Write-Error "Python introuvable dans le PATH."; exit 1 }

if (-not (Test-Path (Join-Path $dir "sites.txt"))) {
  Write-Warning "sites.txt absent : copiez sites.example.txt en sites.txt et mettez vos cibles d'abord."
}

$action  = New-ScheduledTaskAction -Execute $py `
             -Argument "sentinel.py -t sites.txt --no-open" -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -Daily -At $Time
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable

Register-ScheduledTask -TaskName "URL-sentinel veille" -Action $action `
  -Trigger $trigger -Settings $settings `
  -Description "Veille quotidienne de surface d'attaque (URL-sentinel)" -Force | Out-Null

Write-Host "OK - tache 'URL-sentinel veille' planifiee tous les jours a $Time." -ForegroundColor Green
Write-Host "Rapport quotidien : $(Join-Path $dir 'reports\veille.html')"
