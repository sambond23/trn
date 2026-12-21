# setup-autostart.ps1 - автозапуск TRN VPN при входе в Windows.
#
# Создаёт плановое задание "TRN VPN", которое при входе пользователя
# запускает trn.exe --vpn с наивысшими правами (без окна UAC при каждом
# входе). Задание не имеет ограничения по времени (VPN работает, пока
# не закрыто окно сессии).
#
# Запуск (от администратора):
#   powershell -ExecutionPolicy Bypass -File scripts\setup-autostart.ps1
# Отключить автозапуск:
#   powershell -ExecutionPolicy Bypass -File scripts\setup-autostart.ps1 -Disable
#
param([switch]$Disable)

$ErrorActionPreference = 'Stop'
$TaskName = 'TRN VPN'

if ($Disable) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Output "Автозапуск '$TaskName' отключён (задание удалено)."
    exit 0
}

$exe = Join-Path (Split-Path $PSScriptRoot -Parent) 'trn.exe'
if (-not (Test-Path $exe)) { Write-Error "trn.exe не найден: $exe"; exit 1 }

$action = New-ScheduledTaskAction -Execute $exe -Argument '--vpn'
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal `
    -UserId "$env:USERDOMAIN\$env:USERNAME" `
    -LogonType Interactive -RunLevel Highest

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Settings $settings -Principal $principal -Force | Out-Null

Write-Output "Плановое задание '$TaskName' создано: trn.exe --vpn при входе в систему."
Get-ScheduledTask -TaskName $TaskName | Select-Object TaskName, State | Format-List