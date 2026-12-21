@echo off
setlocal EnableExtensions
title Inicializador NOC FibraPlus - Telegram / Webhook

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"

if not exist "%ROOT%\.venv\Scripts\python.exe" (
    echo [ERRO] Ambiente virtual nao encontrado em "%ROOT%\.venv\Scripts\python.exe".
    pause
    exit /b 1
)

set "NGROK_CMD=ngrok"
where ngrok >nul 2>&1
if errorlevel 1 (
    if exist "C:\ngrok\ngrok.exe" (
        set "NGROK_CMD=C:\ngrok\ngrok.exe"
    ) else (
        echo [ERRO] ngrok.exe nao encontrado no PATH nem em C:\ngrok\ngrok.exe.
        pause
        exit /b 1
    )
)

rem --- Verifica se algum servico do NOC (8089 / ngrok / poller) ja esta rodando ---
set "JA_ATIVO=0"
netstat -ano | findstr /R /C:":8089 .*LISTENING" /C:":8089 .*ESCUTANDO" >nul 2>&1
if not errorlevel 1 (
    echo [AVISO] A porta 8089 ^(Webhook^) ja esta em uso!
    set "JA_ATIVO=1"
)
tasklist /FI "IMAGENAME eq ngrok.exe" 2>nul | find /I "ngrok.exe" >nul
if not errorlevel 1 (
    echo [AVISO] Ja existe um processo ngrok.exe em execucao ^(evita ERR_NGROK_334^)!
    set "JA_ATIVO=1"
)
powershell -NoProfile -Command "if (Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Where-Object { $_.CommandLine -like '*poller_zabbix.py*' }) { exit 0 } else { exit 1 }" >nul 2>&1
if not errorlevel 1 (
    echo [AVISO] Ja existe uma instancia do poller_zabbix.py em execucao!
    set "JA_ATIVO=1"
)

if "%JA_ATIVO%"=="1" (
    echo.
    echo Para evitar erros de porta ocupada ^(WinError 10048^) ou tunel duplicado ^(ERR_NGROK_334^):
    choice /C RC /N /M "Pressione [R] para Reiniciar tudo limpo ou [C] para Cancelar: "
    if errorlevel 2 (
        echo Operacao cancelada. Os servicos atuais permanecem ativos.
        timeout /t 3 >nul
        exit /b 0
    )
    echo.
    echo Encerrando instancias anteriores do Webhook, Ngrok e Poller...
    taskkill /F /IM ngrok.exe >nul 2>&1
    powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Where-Object { $_.CommandLine -like '*server.webhook:app*' -or $_.CommandLine -like '*poller_zabbix.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" >nul 2>&1
    timeout /t 2 /nobreak >nul
)

echo.
echo Iniciando os 3 servicos do NOC FibraPlus (porta 8089)...

where wt >nul 2>&1
if errorlevel 1 (
    echo [INFO] Terminal do Windows ^(wt.exe^) nao encontrado; abrindo em 3 janelas separadas...
    goto :abrir_janelas_separadas
)

echo Abrindo 3 abas em uma unica janela do Terminal do Windows ^(wt.exe^)...
start "" wt -w noc-fibraplus ^
    new-tab --title "1. Webhook (8089)" --suppressApplicationTitle -d "%ROOT%" cmd /k ".\.venv\Scripts\python.exe -m uvicorn server.webhook:app --host 127.0.0.1 --port 8089" ; ^
    new-tab --title "2. Ngrok (8089)" --suppressApplicationTitle -d "%ROOT%" cmd /k "timeout /t 3 /nobreak > nul && %NGROK_CMD% http 8089" ; ^
    new-tab --title "3. Poller Zabbix" --suppressApplicationTitle -d "%ROOT%" cmd /k "timeout /t 5 /nobreak > nul && .\.venv\Scripts\python.exe scripts\poller_zabbix.py --permitir-envio-real --aguardar-webhook 60" 2>nul
if not errorlevel 1 (
    echo.
    echo Os 3 servicos foram abertos em abas na mesma janela do Terminal!
    timeout /t 4 >nul
    exit /b 0
)

echo.
echo [AVISO] O Terminal do Windows ^(wt.exe^) existe no PATH, mas falhou ao iniciar.
echo         Abrindo automaticamente em 3 janelas separadas do Prompt...
echo.

:abrir_janelas_separadas
start "1. NOC - Servidor Webhook (Porta 8089)" /D "%ROOT%" cmd /k ".\.venv\Scripts\python.exe -m uvicorn server.webhook:app --host 127.0.0.1 --port 8089"
timeout /t 4 /nobreak > nul

start "2. NOC - Tunel Ngrok (Porta 8089)" /D "%ROOT%" cmd /k "%NGROK_CMD% http 8089"
timeout /t 4 /nobreak > nul

start "3. NOC - Poller Zabbix (Envio Real)" /D "%ROOT%" cmd /k ".\.venv\Scripts\python.exe scripts\poller_zabbix.py --permitir-envio-real --aguardar-webhook 60"

echo.
echo Todos os 3 servicos foram iniciados em 3 janelas separadas!
timeout /t 4 >nul
