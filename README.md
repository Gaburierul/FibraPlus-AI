# AI NOC — Monitoramento, Correlação e Investigação de Incidentes

Sistema automatizado de correlação de alertas, envio de notificações estruturadas no Telegram e Painel Web de investigação assistida por IA para provedores de internet (ISPs) e equipes de NOC.

Integra **Zabbix 7.x**, **IXC Provedor**, **Ravicor v7.2** e **SmartOLT** em modo estritamente **somente leitura** (alinhado à LGPD), com controle de acesso por perfil (`user` vs. `admin`) validado no backend e identidade visual configurável via `.env`.

---

## Principais Recursos

- **Pipeline de Alertas no Telegram (`server/webhook.py` + `scripts/poller_zabbix.py`):**
  - Recebe eventos do Zabbix (via poller contínuo ou webhook) e do Ravicor em filas independentes com debounce configurável (`DEBOUNCE_SILENCIO_S=45`).
  - Rastreamento persistente em SQLite (`logs/noc_alertas.sqlite3`) com códigos sequenciais `#ALT_XXXX`, *reply* automático na normalização individual e escala visual de severidade (`🔴`/`🟠`/`🟡`/`🔵`/`🟢`).
  - Enriquecimento determinístico com topologia local (N-1/SPOF), alcance ICMP, SmartOLT (LOS vs. Power fail / CTOs) e IXC Provedor (falha técnica vs. bloqueio administrativo e O.S. aberta).
  - Filtros dinâmicos com *hot-reload* em `config/filtros_alertas.json` e espelho em tempo real na aba **Alertas ao Vivo** do painel.
- **Painel Web de Investigação (`server/painel.py`):**
  - IA investigativa com execução contínua em segundo plano (reconexão automática ao trocar de aba/tela), isolamento estrito por conversa e 20 ferramentas somente leitura.
  - **Anexos seguros no chat:** upload, *drag-and-drop* e `Ctrl+V` de imagens (`PNG`/`JPEG`/`WebP` re-encodadas sem EXIF) e arquivos (`.txt`, `.log`, `.cfg`, `.csv`, `.json`, `.pdf`, `.xlsx`) com validação por *magic bytes*, cota global de disco (`NOC_ANEXOS_MAX_DISCO_MB`) e mascaramento automático de credenciais de roteadores e CPF antes do envio à IA.
  - **Produtividade e organização:** pastas personalizadas com cores e *drag-and-drop*, renomeação livre, fixação (*Pin*), classificação automática de tags (`Backbone`, `FTTH`, `Cliente`, `Borda`, `Externo`), playbooks com `/`, paleta de comandos (`Ctrl+K`), edição/regeneração do último turno, exportação `.md`/PDF/CSV e resumo limpo para O.S.
  - Consultas rápidas diretas de **0 tokens** organizadas por serviço (`NOC`, `FTTH`, `Ravicor`, `Sistema`) com botão **Investigar** por linha, mini-gráficos SVG inline (latência/perda, consumo 14d e disponibilidade 24h de ONU) e relatórios de passagem de plantão (`.md` e PDF).
  - Interface responsiva (monitores, notebooks, tablets e celulares), tema claro/escuro, 6 paletas de cores e marca configurável por ambiente (`NOC_BRAND_NAME`, `NOC_BRAND_MONOGRAM`, `NOC_ASN`).
- **Camada de IA (NVIDIA NIM + Fallback opcional Gemini):**
  - **Webhook / Telegram:** usa NVIDIA NIM como provedor principal para gerar hipóteses curtas sob travas anti-alucinação, com fallback automático para Google Gemini em caso de indisponibilidade e fallback determinístico caso ambos falhem.
  - **Painel Web:** opera com IA unificada na NVIDIA NIM; modelos pagos opcionais ficam restritos exclusivamente ao perfil `admin`.
- **Segurança e Controle de Acesso (RBAC):**
  - Sessões assinadas (`HMAC-SHA256`) em cookie `HttpOnly` + `SameSite=Lax`, senhas em SQLite com `PBKDF2-HMAC-SHA256` (200.000 iterações), proteção contra força bruta (`429`), validação CSRF (`Origin`/`Referer`/`Sec-Fetch-Site`), headers de segurança HTTP (incluindo CSP estrita) e revogação instantânea de sessão.
  - Gestão de usuários (**Sistema → Usuários**) e **Trilha de Auditoria** administrativa em SQLite (`logs/painel_auditoria.sqlite3`, **Sistema → Auditoria**) registrando logins, falhas de autenticação, alterações de filtros, anexos e uso de modelos pagos.

---

## Pré-requisitos

- **Python 3.11+**
- Acesso de rede (somente leitura) às APIs que deseja habilitar (Zabbix obrigatório; IXC, Ravicor e SmartOLT opcionais).
- Bot do Telegram (`TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`).
- Chave da **NVIDIA NIM** (`NVIDIA_API_KEY`, gratuita/tier de desenvolvedor em `https://build.nvidia.com/`) e/ou **Google Gemini** (`GEMINI_API_KEY`).

---

## Instalação

```bash
# 1. Crie e ative o ambiente virtual
python -m venv .venv

# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1

# Linux / macOS:
source .venv/bin/activate

# 2. Instale as dependências
pip install -r requirements.txt
```

---

## Configuração (`.env`)

Copie o modelo e preencha apenas localmente (o arquivo `.env` está no `.gitignore` e nunca deve ser versionado):

```bash
# Linux / macOS
cp .env.example .env

# Windows (PowerShell)
Copy-Item .env.example .env
```

### Variáveis essenciais

| Grupo | Variáveis | Descrição |
| :--- | :--- | :--- |
| **Identidade (Opcional)** | `NOC_BRAND_NAME`, `NOC_BRAND_SUBTITLE`, `NOC_BRAND_MONOGRAM`, `NOC_ASN` | Personaliza nome, subtítulo, sigla da marca/favicon e ASN exibidos no painel e relatórios. |
| **Zabbix (Obrigatório)** | `ZABBIX_URL`, `ZABBIX_TOKEN` | Endpoint JSON-RPC e token somente leitura do Zabbix 7.x. |
| **IXC / Ravicor / SmartOLT** | `IXC_*`, `RAVICOR_*`, `SMARTOLT_*` | Integrações opcionais de enriquecimento e diagnóstico (somente leitura). |
| **Provedores de IA** | `NOC_AI_PROVIDER`, `NOC_CHAT_PROVIDER`, `NVIDIA_API_KEY`, `GEMINI_API_KEY`, `NOC_AI_FALLBACK_GEMINI` | Configure `nvidia` como principal e ative o fallback para `gemini` se desejar redundância. |
| **Webhook & Telegram** | `RAVI_WEBHOOK_TOKEN`, `ZABBIX_WEBHOOK_TOKEN`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `MODO_TESTE`, `NOC_AI_AUTO_SEND` | Use dois tokens distintos e aleatórios. Deixe `MODO_TESTE=true` durante homologação e mude para `false` em produção. |
| **Autenticação do Painel** | `NOC_AUTH_ENABLED`, `NOC_ADMIN_USER`, `NOC_ADMIN_PASSWORD`, `NOC_USER_USER`, `NOC_USER_PASSWORD`, `NOC_SESSION_SECRET`, `NOC_COOKIE_SECURE` | Define as contas iniciais (mín. 8 caracteres) e o segredo de assinatura de sessão. |

> **Dica para gerar segredos fortes:**
> ```bash
> python -c "import secrets; print(secrets.token_hex(32))"
> ```
> Se `NOC_ADMIN_PASSWORD` ficar vazia na primeira inicialização, uma senha forte aleatória será gerada automaticamente em `logs/.initial_admin_password` (permissão `0600`).

### Base Topológica Local (Opcional, exclusivo Admin)

Caso possua um documento Markdown estruturado com inventário, enlaces OSPF, capacidades BGP, serviços PPPoE/OLT e regras de correlação da sua rede, salve-o em `docs/topologia/topologia_rede.md` (ou aponte `NOC_TOPOLOGY_FILE` no `.env`). A pasta `docs/topologia/` é ignorada pelo Git para manter IPs internos e arquitetura fora do repositório.

---

## Validação Pré-Deploy

Antes de colocar em produção (ou após alterar o `.env`), execute o validador somente leitura (não dispara alertas no Telegram e não envia *heartbeat* no SmartOLT):

```bash
# Validação completa (configuração, SQLite e conectividade das APIs)
python scripts/validar_producao.py

# Validação offline (sem chamadas de rede)
python scripts/validar_producao.py --sem-rede
```

---

## Execução em Produção

O sistema opera com **3 processos independentes** e persistência local em SQLite (`logs/*.sqlite3`, modo WAL + rotação automática de logs):

| Serviço | Porta padrão | Comando de produção | Observação |
| :--- | :---: | :--- | :--- |
| **1. Webhook (Alertas Telegram)** | `8089` | `uvicorn server.webhook:app --host 127.0.0.1 --port 8089` | Recebe `/zabbix/webhook` e `/ravi/webhook`. Exponha externamente apenas via proxy reverso HTTPS se receber webhooks externos. |
| **2. Poller Zabbix** | — | `python scripts/poller_zabbix.py --permitir-envio-real --aguardar-webhook 60` | Consulta `event.get` continuamente, persiste cursor em `logs/zabbix_poller.sqlite3` e encerra de forma limpa em `SIGTERM`. |
| **3. Painel Web NOC** | `8090` | `uvicorn server.painel:app --host 127.0.0.1 --port 8090 --workers 1` | Atrás de Nginx/Caddy/Traefik com HTTPS, adicione `--proxy-headers --forwarded-allow-ips=127.0.0.1` e `NOC_COOKIE_SECURE=true`. |

### Atalhos Locais (Windows)

- `.\iniciar_noc_telegram.bat` — inicia Webhook (`8089`), túnel opcional e Poller Zabbix com verificação de duplicidade.
- `.\iniciar_painel_noc.bat` — inicia o Painel Web em `http://127.0.0.1:8090`.

### Checklist de Segurança para Deploy em Produção

Antes de subir o sistema em servidor corporativo, garanta estas práticas de infraestrutura e operação:

- **Credenciais e sessões fortes:**
  - Defina senhas fortes (8+ caracteres) para `NOC_ADMIN_PASSWORD` e `NOC_USER_PASSWORD` no `.env` e remova `logs/.initial_admin_password` após o primeiro acesso.
  - Configure `NOC_SESSION_SECRET` com 32+ bytes aleatórios (`python -c "import secrets; print(secrets.token_hex(32))"`).
  - Utilize tokens distintos e aleatórios (32+ caracteres) para `RAVI_WEBHOOK_TOKEN` e `ZABBIX_WEBHOOK_TOKEN`.
- **HTTPS e isolamento de rede (obrigatório):**
  - Nunca exponha a porta do Painel (`8090`) diretamente à internet nem trafegue login/cookies em HTTP puro na rede. Publique atrás de proxy reverso **HTTPS** (Nginx, Caddy ou Traefik) com `NOC_COOKIE_SECURE=true` e acesso restrito à rede interna ou VPN.
  - Para a porta do Webhook (`8089`), evite túneis de terceiros em produção: se precisar receber eventos externos (ex.: Ravicor), utilize proxy reverso **HTTPS** próprio e restrinja o acesso no firewall apenas aos IPs de origem autorizados (especialmente quando o emissor enviar o token via query string `?token=`).
- **Permissões no sistema operacional e backups:**
  - Restrinja o acesso em disco aos arquivos sensíveis apenas ao usuário do serviço (ex.: `chmod 600 .env`, `chmod 700 logs docs/topologia`).
  - Inclua `.env`, `config/filtros_alertas.json` e `logs/*.sqlite3` na rotina de backup criptografado do servidor.
- **Manutenção de dependências (CVEs):**
  - Execute periodicamente `pip-audit --local` no ambiente virtual e mantenha as dependências de `requirements.txt` atualizadas.
- **Postura somente leitura e IA:**
  - Todas as integrações operam estritamente em modo somente leitura (sem comandos de escrita em equipamentos), com RBAC validado no backend e travas determinísticas anti-alucinação no webhook para mitigar riscos de *prompt injection* indireta vinda de textos de alertas externos.

---

## Utilitários CLI e Testes

```bash
# Consultas operacionais via terminal (ativos, histórico, plantão e IXC)
python scripts/consultar.py
python scripts/consultar.py --plantao noturno --md
python scripts/consultar.py --so-ixc login_ou_serial

# Diagnóstico de IA e envio de modelos de exemplo no Telegram
python scripts/testar_nvidia.py
python scripts/testar_telegram.py --modelos-exemplo

# Suíte de testes, análise estática e auditoria de CVEs (requer requirements-dev.txt)
pip install -r requirements-dev.txt
python -m pytest -q
ruff check .
ruff check --select S noc clients server scripts
pip-audit --local
```

---

## Arquitetura do Projeto

- `noc/auth.py` & `noc/auditoria.py` — Sessões assinadas (`HMAC-SHA256`), `UserStore` em SQLite (`PBKDF2-HMAC-SHA256`), rate limiting, controle RBAC (`user` vs. `admin`) e trilha de auditoria administrativa.
- `noc/anexos.py` — Validação segura de anexos por *magic bytes*, re-encoding de imagens (`Pillow`), extração local (`pypdf`/`openpyxl`), mascaramento de segredos de rede/LGPD e cota global de disco.
- `noc/branding.py` — Identidade visual, ASN e caminho da base topológica configuráveis via `.env`.
- `noc/llm_provider.py` — Camada unificada NVIDIA NIM (JSON + SSE + Function Calling) com fallback opcional para Google Gemini.
- `noc/analyzer.py` — Análise de incidentes no webhook com pseudonimização LGPD e guardrails anti-alucinação.
- `noc/agente_investigacao.py` & `noc/chat_jobs.py` — Agente investigativo SSE multi-etapas com execução em segundo plano e isolamento por conversa.
- `noc/tools/` — Ferramentas somente leitura modularizadas (`zabbix.py`, `ixc.py`, `ravicor.py`, `smartolt.py`, `unificado.py`, `schemas.py`).
- `noc/correlator.py`, `noc/debounce.py`, `noc/enrich.py`, `noc/filtros_alertas.py`, `noc/alert_store.py`, `noc/telegram_format.py`, `noc/topologia.py` — Pipeline completo de correlação, filtros com hot-reload, persistência `#ALT_XXXX` e formatação HTML.
- `clients/` — Clientes HTTP somente leitura (`zabbix.py`, `ixc.py`, `ravicor.py`, `smartolt.py`, `telegram.py`, `mensageiro.py`).
- `server/webhook.py` & `server/painel.py` — Servidores FastAPI isolados (portas `8089` e `8090`) e interface estática em `server/static/painel/`.
