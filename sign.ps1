# Подпись trn.exe self-signed сертификатом (TRN Code Signing).
#
# Использование (из корня репозитория E:\Goprojects\trn):
#   .\sign.ps1              — подписать trn.exe
#   .\sign.ps1 -Path .\other.exe — подписать другой файл
#
# Требует: сертификат в хранилище CurrentUser\My (FriendlyName "TRN Code Signing")
# или PFX-файл trn-signing.pfx (пароль "trn-signing").
#
# ВАЖНО: self-signed подпись доверяется только на машине, где сертификат
# добавлен в доверенные корневые ЦС + Trusted Publishers (сделано один раз).
# На других машинах подпись будет NotTrusted — для реального распространения
# нужен OV/EV-сертификат или Azure Trusted Signing.

param(
    [string]$Path = ".\trn.exe",
    [string]$Pfx = ".\trn-signing.pfx"
)

$ErrorActionPreference = "Stop"

# Ищем сертификат в хранилище или используем PFX.
$cert = Get-ChildItem Cert:\CurrentUser\My |
    Where-Object { $_.FriendlyName -eq "TRN Code Signing" } |
    Select-Object -First 1

if (-not $cert) {
    if (Test-Path $Pfx) {
        $pwd = ConvertTo-SecureString -String "trn-signing" -AsPlainText -Force
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Pfx, $pwd)
        Write-Host "Сертификат загружен из $Pfx"
    } else {
        throw "Сертификат 'TRN Code Signing' не найден в хранилище и $Pfx отсутствует"
    }
}

if (-not (Test-Path $Path)) {
    throw "Файл не найден: $Path"
}

Write-Host "Подписываю $Path ..."
Set-AuthenticodeSignature -FilePath $Path -Certificate $cert -HashAlgorithm SHA256 | Out-Null
$sig = Get-AuthenticodeSignature $Path
Write-Host ("Статус: " + $sig.Status + " (" + $sig.StatusMessage + ")")
if ($sig.Status -ne "Valid") {
    Write-Warning "Подпись не валидна. Если сертификат не в доверенных — добавь его:"
    Write-Warning "  certmgr.msc -> Доверенные корневые центры сертификации -> Ввод -> ... -> Обзор -> выбери trn-signing.pfx"
    Write-Warning "  certmgr.msc -> Доверенные издатели -> Ввод -> ... -> выбери trn-signing.pfx"
}