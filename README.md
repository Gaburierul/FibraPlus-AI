# FibraPlus AI NOC

Sistema automatizado de monitoramento, correlação e investigação de incidentes do NOC da **FibraPlus / VIAMS (ASN 61622)**. Integra **Zabbix 7.x**, **IXC Provedor**, **Ravicor v7.2** e **SmartOLT** em modo estritamente somente leitura (LGPD), com alertas HTML no Telegram e um Painel Web corporativo com controle de acesso por perfil.

## Funcionalidades Principais

- **IA Principal NVIDIA NIM + Fallback Automático Gemini:**
  - **Webhook / Telegram (`server/webhook.py`):** usa **NVIDIA NIM** (`nvidia/nemotron-3.5-lightning-30b-a3b`) como provedor principal para gerar hipóteses técnicas validadas por guardrails determinísticos, acionando o **Google Gemini** (`gemini-3.5-flash-lite`) automaticamente **somente em caso de erro ou indisponibilidade** da NVIDIA. Se ambos falharem, o resumo determinístico continua sendo enviado normalmente.
  - **Painel Web (`server/painel.py`):** opera nativamente com modelos NVIDIA NIM (Rápido e Profundo com raciocínio) e mantém **Gemini 4 Hydrogen / Neon** como recurso bônus exclusivo para o perfil **Administrador**.
- **Controle de Acesso e Gestão de Usuários (User vs. Admin — validado no backend):**
  - Autenticação por cookie `HttpOnly` assinado (`HMAC-SHA256`) com proteção contra força bruta (`429` após 10 falhas/5 min), banco persistente em `logs/painel_usuarios.sqlite3` (hashes salgados `PBKDF2-HMAC-SHA256`) e **revogação instantânea de sessão** ao desativar usuário, mudar perfil ou redefinir senha.
  - **Gestão direta na interface:** administradores gerenciam todas as contas pela aba **Sistema → Usuários & Perfis** (criar novos usuários, alternar perfil Suporte/Admin, ativar/desativar, redefinir senha e excluir). As variáveis `NOC_ADMIN_*` e `NOC_USER_*` do `.env` servem apenas para semear as duas contas iniciais na primeira inicialização. Todo usuário também pode trocar a própria senha no rodapé da barra lateral.
  - **Perfil `user` (Operacional / Suporte):** opera exclusivamente com modelos NVIDIA NIM (nunca invoca nem faz fallback para Hydrogen/Neon), vê apenas as próprias conversas, acessa consultas operacionais (Infra Ativa, Alertas ao Vivo, Cliente IXC + SmartOLT + BRAS, PON/OLT com nomes amigáveis SmartOLT e filtro PON/GPON, SmartOLT Quedas/ONUs, Sites Externos/Downdetector e Ravicor OLTs/BRAS/DNS).
  - **Perfil `admin` (Administrador):** acesso completo, incluindo **Usuários & Perfis**, **Hydrogen e Neon**, **Base Topológica VIAMS** (`docs/topologia/conhecimento_viams_fibraplus.md`), **Ravicor Flow / Anti-DDoS**, **IPs públicos em RBL**, **Filtros Dinâmicos do Telegram** (`config/filtros_alertas.json` com hot-reload), **Relatórios de Plantão** (`.md` e PDF), **Consumo/Custos de IA (R\$)** e **Saúde/Logs do servidor**.
- **Alertas Telegram com IDs `#ALT_XXXX` e Enriquecimento Unificado:**
  - Correlação temporal em janela configurável (`DEBOUNCE_SILENCIO_S=45`), persistência em SQLite (`logs/noc_alertas.sqlite3`), reply automático na normalização individual de cada incidente, formatação HTML escaneável e espelho em tempo real na aba *Alertas ao Vivo*.
  - Enriquecimento automático de quedas com **IXC Provedor** e **SmartOLT** (LOS vs. DyingGasp/energia, CTOs afetadas, sinal RX e status da OLT).
- **Painel Web Corporativo (Porta 8090):**
  - Identidade visual **FP FibraPlus**, modo claro/escuro, 6 paletas de cores acessíveis, 20 ferramentas somente leitura para o agente e consultas rápidas de 0 tokens separadas por serviço (`NOC`, `FTTH`, `Ravicor`, `Sistema`).

## Instalação Rápida

1. Requer **Python 3.10+**. Crie o ambiente virtual e instale as dependências:
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # Linux:
   # source .venv/bin/activate
   pip install -r requirements.txt
   ```
2. Copie `.env.example` para `.env` e preencha as credenciais reais localmente (nunca envie `.env` para o Git):
   - **Integrações:** `ZABBIX_*`, `IXC_*`, `RAVICOR_*`, `SMARTOLT_*`
   - **IA:** `NOC_AI_PROVIDER=nvidia`, `NOC_CHAT_PROVIDER=nvidia`, `NOC_AI_FALLBACK_GEMINI=true`, `NVIDIA_API_KEY`, `GEMINI_API_KEY`
   - **Webhook / Telegram:** `RAVI_WEBHOOK_TOKEN`, `ZABBIX_WEBHOOK_TOKEN` (distintos), `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `MODO_TESTE=false`, `NOC_AI_AUTO_SEND=true`
   - **Autenticação do Painel:** `NOC_AUTH_ENABLED=true`, `NOC_ADMIN_USER`, `NOC_ADMIN_PASSWORD`, `NOC_USER_USER`, `NOC_USER_PASSWORD`, `NOC_SESSION_SECRET` (gere com `python -c "import secrets; print(secrets.token_hex(32))"`)
3. (Opcional, exclusivo Admin) Copie o documento confidencial da topologia VIAMS para `docs/topologia/conhecimento_viams_fibraplus.md` (pasta já ignorada pelo `.gitignore`).

## Validação Pré-Deploy (Somente Leitura)

Antes de subir ou após qualquer ajuste no servidor, execute o validador (não envia mensagens reais ao Telegram e não dispara heartbeat no SmartOLT):

```bash
python scripts/validar_producao.py
# Modo offline (sem rede — checa .env, RBAC, filtros, topologia e integridade SQLite):
python scripts/validar_producao.py --sem-rede
```

## Subida em Produção no Servidor da Fibra Plus

O sistema roda em **3 processos independentes** (sem dependências externas de banco; toda persistência fica em `logs/*.sqlite3` com WAL + `busy_timeout` e rotação automática de logs):

| Serviço | Porta | Comando de produção | Observação |
| :--- | :---: | :--- | :--- |
| **1. Webhook (Alertas Telegram)** | `8089` | `uvicorn server.webhook:app --host 127.0.0.1 --port 8089` | Recebe `/zabbix/webhook` e `/ravi/webhook` (expor somente se o Ravi vier de fora via proxy HTTPS/túnel). |
| **2. Poller Zabbix** | — | `python scripts/poller_zabbix.py --permitir-envio-real --aguardar-webhook 60` | Consulta `event.get` continuamente, mantém cursor em `logs/zabbix_poller.sqlite3` e encerra limpo em `SIGTERM`. |
| **3. Painel Web NOC** | `8090` | `uvicorn server.painel:app --host 0.0.0.0 --port 8090` | Use `--host 127.0.0.1` atrás de Nginx/Caddy com HTTPS (`NOC_COOKIE_SECURE=true`) ou `--host 0.0.0.0` em rede interna restrita. |

### Checklist de Segurança para Produção
- Altere `NOC_ADMIN_PASSWORD` e `NOC_USER_PASSWORD` no `.env` do servidor (não mantenha a senha inicial `fibraplus` em produção).
- Defina `NOC_SESSION_SECRET` com 32+ bytes aleatórios no `.env`.
- Gere `RAVI_WEBHOOK_TOKEN` e `ZABBIX_WEBHOOK_TOKEN` diferentes entre si.
- Se publicar o Painel via HTTPS (Nginx/Caddy/Traefik), ative `NOC_COOKIE_SECURE=true`.
- Faça backup periódico de `.env`, `config/filtros_alertas.json` e `logs/*.sqlite3`.

### Atalhos Locais (Windows)
- `.\iniciar_noc_telegram.bat` — inicia Webhook (`8089`), túnel Ngrok e Poller Zabbix com verificação de duplicidade.
- `.\iniciar_painel_noc.bat` — inicia o Painel Web em `http://127.0.0.1:8090`.

## Scripts Operacionais e Testes

```bash
# Consultor CLI unificado (problemas ativos, histórico, plantão, IXC)
python scripts/consultar.py
python scripts/consultar.py --plantao noturno --md
python scripts/consultar.py --so-ixc login_ou_serial

# Diagnóstico de conectividade das APIs e provedores de IA
python scripts/validar_producao.py
python scripts/testar_nvidia.py
python scripts/testar_telegram.py --modelos-exemplo

# Suíte de testes unitários e linter
python -m pytest -q
ruff check .
```

## Estrutura do Projeto

- `noc/auth.py`: Autenticação por sessão assinada (`HttpOnly`), rate limiting de login e RBAC (`user` vs. `admin`).
- `noc/llm_provider.py`: Camada unificada **NVIDIA NIM** (JSON + SSE + Function Calling) com fallback automático para **Google Gemini**.
- `noc/analyzer.py`: Análise estruturada de incidentes para o webhook com pseudonimização LGPD e guardrails determinísticos.
- `noc/agente_investigacao.py`: Agente investigativo SSE multi-etapas com controle de modelos e ferramentas por perfil.
- `noc/tools/`: Ferramentas somente leitura modularizadas (`zabbix.py`, `ixc.py`, `ravicor.py`, `smartolt.py`, `unificado.py`, `schemas.py`).
- `noc/correlator.py`, `noc/debounce.py`, `noc/enrich.py`, `noc/filtros_alertas.py`, `noc/alert_store.py`, `noc/telegram_format.py`: Pipeline completo de alertas e persistência `#ALT_XXXX`.
- `noc/topologia.py`: Carregador e buscador local da base topológica VIAMS/FibraPlus (uso exclusivo Admin e Webhook).
- `clients/`: Clientes HTTP somente leitura (`zabbix.py`, `ixc.py`, `ravicor.py`, `smartolt.py`, `telegram.py`, `whatsapp.py`, `mensageiro.py`).
- `server/webhook.py` & `server/painel.py`: Servidores FastAPI isolados (Webhook 8089 / Painel 8090) e frontend estático em `server/static/painel/`.
