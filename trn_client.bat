@echo off
REM ============================================================
REM  TRN VPN client - launcher.
REM  Двойной клик: trn.exe сам запросит права администратора (UAC)
REM  и откроет окно VPN-сессии. Весь трафик системы пойдёт через
REM  сеть TRN (внешний IP = IP exit-узла).
REM  Отключение - закрой окно TRN или нажми Ctrl+C в нём.
REM ============================================================
setlocal
cd /d "%~dp0"
title TRN VPN launcher

REM --- trn.exe на месте? ---
if not exist "%~dp0trn.exe" (
    echo [ОШИБКА] trn.exe не найден рядом с этим файлом.
    echo Собери его командой:  go build -o trn.exe .\cmd\node
    echo.
    pause
    exit /b 1
)

REM --- VPN уже работает? (адаптер TRN существует) ---
powershell -NoProfile -Command "if (Get-NetAdapter -Name 'TRN' -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }" >nul 2>&1
if not errorlevel 1 (
    echo VPN-сессия TRN уже запущена.
    echo Чтобы отключиться, закрой окно TRN или нажми Ctrl+C в нём.
    echo.
    pause
    exit /b 0
)

REM --- Запуск: trn.exe сам запросит права администратора (UAC) ---
echo Запускаю TRN VPN...
echo Сейчас появится окно подтверждения UAC - нажми "Да".
echo VPN-сессия откроется в отдельном окне "TRN".
echo.
"%~dp0trn.exe" --vpn
if errorlevel 1 (
    echo.
    echo [ОШИБКА] Не удалось запустить VPN. Если UAC был отменён - повтори попытку.
    pause
)
endlocal