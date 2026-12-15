@echo off
setlocal EnableExtensions
title FibraPlus NOC - Painel de Investigacao Local (Porta 8090)

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"

if not exist "%ROOT%\.venv\Scripts\python.exe" (
    echo [ERRO] Ambiente virtual nao encontrado em "%ROOT%\.venv\Scripts\python.exe".
    pause
    exit /b 1
)

netstat -ano | findstr /R /C:":8090 .*LISTENING" /C:":8090 .*ESCUTANDO" >nul 2>&1
if not errorlevel 1 (
    echo [INFO] O Painel NOC ja esta em execucao na porta 8090!
    echo Abrindo http://127.0.0.1:8090 no navegador...
    start http://127.0.0.1:8090
    timeout /t 3 >nul
    exit /b 0
)

echo Iniciando Painel Local de Investigacao NOC ^(http://127.0.0.1:8090^)...
echo Este servico roda isolado da porta 8089 ^(Webhook / Ngrok^).
echo.

start "" cmd /c "timeout /t 2 /nobreak > nul && start http://127.0.0.1:8090"
.\.venv\Scripts\python.exe -m uvicorn server.painel:app --host 127.0.0.1 --port 8090
