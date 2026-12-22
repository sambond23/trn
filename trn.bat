@echo off
REM Запуск сети TRN: один процесс поднимает 3 узла (entry/mid/exit)
REM в одном окне. Один узел (например, на сервере): trn.exe --single
setlocal
title TRN nodes
"%~dp0trn.exe"
endlocal