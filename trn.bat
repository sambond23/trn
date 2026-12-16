@echo off
REM Запуск сети TRN: по умолчанию три узла (кворум для ролей).
REM Можно указать число узлов:  trn.bat 5
setlocal
set N=%1
if "%N%"=="" set N=3
for /L %%i in (1,1,%N%) do start "TRN node %%i" "%~dp0trn.exe"
echo Запущено узлов: %N% (окна можно закрывать по отдельности — сеть самовосстанавливается)
endlocal