# FibraPlus AI NOC

Este é o cérebro automatizado do NOC da FibraPlus. O sistema lê alertas caóticos disparados pelo Zabbix (no formato enviado ao WhatsApp), realiza a correlação lógica dos eventos no tempo e utiliza a Inteligência Artificial (Google Gemini) para gerar um diagnóstico consolidado e limpo da causa raiz.

## 🚀 Funcionalidades

- **Parser Resiliente:** Processa mensagens de texto brutas originadas de grupos de WhatsApp, limpando prefixos de cópia (ex: data/telefone) e extraindo metadados críticos.
- **Correlação Lógica (Debounce):** Agrupa alertas que ocorrem dentro de uma mesma janela de tempo (ex: 10 minutos). Se uma fibra rompe e causa a queda de BGP, OSPF e PPPoE em cascata, tudo vira um único "Incidente".
- **Sistema de Fallback:** Funciona perfeitamente mesmo se a IA estiver fora do ar. A lógica matemática do script agrupa os alertas, identifica oscilações (Flapping 🟠) e quedas (ATIVO 🔴), garantindo que a operação nunca pare.
- **Integração Zabbix, IXC, Ravicor & SmartOLT:** Recebe eventos do Zabbix via JSON-RPC/poller e alertas do webhook do Ravi, enriquece os alertas do Telegram com diagnóstico IXC + SmartOLT (ONUs cruzadas por serial, CTO/ODB, pior RX, quedas ativas de PON e status de bateria/energia da OLT), e realiza consultas somente leitura (LGPD) em todas as 4 APIs.
- **Painel Web Local de Investigação (Porta 8090):** Interface corporativa local (com tema claro/escuro e histórico em SQLite) para investigar incidentes em linguagem natural usando **Gemini 4 Hydrogen** (padrão rápido) ou **Gemini 4 Neon** (raciocínio profundo) com ferramentas somente leitura e atalhos rápidos sem consumo de IA.
- **Diagnóstico assistido por IA:** Usa a Interactions API do Gemini com saída estruturada para propor uma hipótese. A severidade e os fatos da mensagem são montados pelo código a partir dos alertas; a hipótese é marcada como não confirmada.

## ⚙️ Instalação

1. Clone este repositório.
2. Certifique-se de ter o Python instalado (3.10 ou superior).
3. Ative o ambiente virtual e instale as dependências:
   ```bash
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
4. Copie `.env.example` para `.env` na raiz e preencha os valores localmente. Nunca publique o `.env`:
   ```env
   ZABBIX_URL=https://zabbix.example.com/api_jsonrpc.php
   ZABBIX_TOKEN=seu_token_aqui
   RAVICOR_URL=https://ravi.example.com/api/api.php
   RAVICOR_TOKEN=seu_token_aqui
   SMARTOLT_SUBDOMAIN=suaempresa
   SMARTOLT_API_KEY=sua_chave_x_token_aqui
   IXC_BASE_URL=https://ixc.example.com.br/webservice/v1
   IXC_USER_ID=seu_id_usuario_api
   IXC_API_HASH=seu_token_hash_aqui
   IXC_TIMEOUT_S=8
   GEMINI_API_KEY=sua_chave_gemini_aqui
   NOC_AI_MODEL=gemini-3.5-flash-lite
   NOC_AI_THINKING=minimal
   NOC_AI_REDACT_DATA=true
   NOC_CHAT_MODEL=gemini-4-hydrogen
   NOC_CHAT_MODEL_DEEP=gemini-4-neon
   NOC_PAINEL_PORT=8090
   GEMINI_TIMEOUT_S=45
   ZABBIX_TIMEOUT_S=15
   RAVICOR_TIMEOUT_S=15
   MESSAGING_TIMEOUT_S=20
   # Compatibilidade temporária; prefira tokens distintos por origem.
   WEBHOOK_TOKEN=
   RAVI_WEBHOOK_TOKEN=token_aleatorio_exclusivo_do_ravi
   ZABBIX_WEBHOOK_TOKEN=token_aleatorio_exclusivo_do_zabbix
   NOC_WEBHOOK_MAX_BODY_BYTES=1048576
   MODO_TESTE=true
   NOC_USAR_IA=true
   NOC_AI_AUTO_SEND=false
   NOC_AI_IN_TEST_MODE=false
   NOC_WEBHOOK_URL=http://127.0.0.1:8089/zabbix/webhook
   NOC_ZABBIX_POLL_INTERVAL_S=30
   NOC_ZABBIX_INITIAL_LOOKBACK_MIN=5
   NOC_ZABBIX_SEVERIDADE_MINIMA=2
   NOC_MENSAGEIRO=telegram
   TELEGRAM_BOT_TOKEN=seu_token_do_bot
   TELEGRAM_CHAT_ID=id_do_chat
   ```

   Mantenha o modo de teste até validar o fluxo. Em modo de teste, o Gemini fica desativado por padrão (`NOC_AI_IN_TEST_MODE=false`), evitando consumo de cota. Em modo real (`MODO_TESTE=false`), o webhook envia o resumo determinístico. A hipótese breve do Gemini só entra no envio automático quando `NOC_AI_AUTO_SEND=true`.

## 🧠 Como Usar (Testando a IA localmente)

Os arquivos em `samples/alertas` são cenários sintéticos. Não adicione exports de alertas reais, números de telefone, endereços IP internos ou nomes de clientes ao repositório público.

Para analisar um log de texto com alertas do Zabbix (Prova de Conceito):

```bash
# Rodar com a IA do Gemini
python scripts/ai_noc_analyzer.py --arquivo samples/alertas/07_entrada_user.txt

# Rodar APENAS a correlação lógica (Modo Offline / Sem IA)
python scripts/ai_noc_analyzer.py --arquivo samples/alertas/07_entrada_user.txt --offline
```

Para escolher o esforço de raciocínio, use `--thinking low|medium|high` (ou `minimal` nos modelos que aceitam esse nível). O padrão é `NOC_AI_THINKING`; as requisições Gemini têm timeout configurado por `GEMINI_TIMEOUT_S`.

O Gemini usa `gemini-3.5-flash-lite` por padrão e `NOC_AI_THINKING=minimal`; `low`, `medium` e `high` podem ser escolhidos quando a análise exigir mais raciocínio. A resposta da IA é limitada a 1.024 tokens e cada análise faz no máximo uma chamada; em falhas da API, o sistema usa o resumo determinístico sem insistir em novas chamadas. As chamadas de envio ao Telegram e Evolution usam timeout configurável por `MESSAGING_TIMEOUT_S`. No Telegram, falhas de conexão (`ConnectionError`) e HTTP 429 são repetidas com backoff, enquanto timeouts de leitura HTTP não são repetidos automaticamente (pois a API pode ter aceitado a mensagem antes da leitura expirar).

Alertas do Ravi usam a severidade explícita que vier no payload (0 a 5 ou rótulo reconhecido). Quando ela não é fornecida, o sistema marca a severidade como desconhecida e evita elevar um evento a crítico apenas por mencionar OLT, rota ou link. Campos ausentes de IP, horário, equipamento ou descrição ficam registrados como avisos para limitar conclusões da IA. A classificação de tags topológicas do Zabbix continua definida em `docs/regras_tags_zabbix.md`.

Em modo real, a documentação interativa do FastAPI fica desativada. O endpoint `/health` retorna somente o estado necessário para o poller validar se o webhook está em modo de teste. Os corpos dos webhooks têm limite configurável por `NOC_WEBHOOK_MAX_BODY_BYTES` (padrão de 1 MiB; faixa aceita de 1 KiB a 10 MiB).

Antes da chamada ao Gemini, `NOC_AI_REDACT_DATA=true` (padrão) substitui equipamento, site, IP e identificadores de interface por rótulos temporários, além de mascarar IPs, e-mails e telefones reconhecidos no texto. Descrições livres ainda podem conter nomes que não pareçam identificadores; revise os campos do alerta e não envie informação confidencial a uma API sem confirmar o regime de privacidade da conta. Quando a IA cita um rótulo pseudonimizado válido, a mensagem interna traduz o sinal citado de volta ao valor do alerta.

Use `RAVI_WEBHOOK_TOKEN` e `ZABBIX_WEBHOOK_TOKEN` diferentes. O Ravi pode continuar enviando o token pela query string se não aceitar cabeçalho; nesse caso, o segredo pode aparecer em URLs registradas pelo cliente ou pelo túnel. Durante a migração, o servidor aceita os tokens por origem e o antigo `WEBHOOK_TOKEN`. Gere dois valores novos localmente com `python -c "import secrets; print(secrets.token_urlsafe(32))"`, salve-os no `.env` e configure o Ravi como `https://<dominio-do-tunel>/ravi/webhook?token=<RAVI_WEBHOOK_TOKEN>`. Reinicie webhook e poller; o poller passa a usar `ZABBIX_WEBHOOK_TOKEN`. Depois de atualizar e testar o Ravi, remova `WEBHOOK_TOKEN` do `.env` e reinicie o servidor para invalidar o segredo antigo.

Para exibir horário nos alertas do Ravi, inclua no payload a data e hora do evento (`data`/`timestamp`, `event_date` + `event_time` ou a data no texto da mensagem). Para mostrar duração, envie `event_duration`/`duration` ou os horários de início e resolução. O sistema não estima duração quando esses dados não chegam.

O relatório de ativos não envia mensagem por padrão e não chama Gemini implicitamente. `python scripts/relatorio_ativos.py --horas 1 --enviar` consulta o Zabbix, gera o resumo determinístico e envia a mensagem. Acrescente `--usar-ia` para autorizar uma chamada Gemini e acrescentar uma hipótese breve e não confirmada. `--offline` continua disponível como alias explícito. `NOC_AI_AUTO_SEND` controla apenas a hipótese de IA nos envios automáticos do webhook.

## 🖥️ Painel Web Local de Investigação (Porta 8090)

Para investigar incidentes interativamente no navegador (isolado da porta `8089` do webhook/Ngrok):

```powershell
# Opção 1: atalho que inicia o servidor local e abre o navegador
.\iniciar_painel_noc.bat

# Opção 2: comando direto
.\.venv\Scripts\python.exe -m uvicorn server.painel:app --host 127.0.0.1 --port 8090
```

Acesse **`http://127.0.0.1:8090`**:
- **Chat investigativo (SSE):** alterna entre **Hydrogen** (`gemini-4-hydrogen`, padrão rápido) e **Neon** (`gemini-4-neon`, investigações complexas) sobre um catálogo fechado de 19 ferramentas somente leitura (Zabbix eventos/métricas/séries/PON-OLT, IXC diagnóstico/`radacct`/fibra/O.S., Ravicor v7.2 OLTs/Flow Anti-DDoS/BRAS PPPoE/Sensores/IP Docs RBL/DNS/Serviços, SmartOLT OLTs/quedas PON/sinais/ONUs/histórico com cache e proteção de cota, `noc_diagnosticar_cliente` unificado e logs do NOC), com histórico salvo em `logs/painel_chat.sqlite3`.
- **Consultas rápidas e Relatórios de Plantão (Sem IA):** atalhos de 1 clique para *Infra ativa*, *Saúde do NOC*, *Consulta IXC + radacct*, *PON / OLT*, *Flow / Anti-DDoS*, *Ravicor NOC* (OLTs, Sinal Baixo, BRAS, RBL, DNS e Alertas), *SmartOLT* (Quedas & OLTs, Sinal Crítico, ONUs Offline, Não Configuradas e Busca de ONU com indicador de cota/cache) e *Relatórios de Plantão* (Diurno 08h–18h / Noturno 18h–08h com visualização, geração sob demanda, download `.md` e exportação para PDF), sem gastar tokens da API Gemini.
- **Segurança:** roda exclusivamente em `127.0.0.1:8090` (não exposto pelo túnel Ngrok da porta `8089`) e nunca expõe dados pessoais/financeiros do IXC.

## 🛠️ Scripts Operacionais, Consultas e Testes

Para realizar qualquer busca (equipamento, cliente, cidade, protocolo, plantão ou período), use o consultor unificado `scripts/consultar.py` em vez de criar scripts temporários:

```powershell
# Problemas ativos agora (ou filtrando por equipamento/termo):
.\.venv\Scripts\python.exe scripts\consultar.py
.\.venv\Scripts\python.exe scripts\consultar.py EXEMPLO-PE01
.\.venv\Scripts\python.exe scripts\consultar.py ospf --horas 12

# Relatório de plantão (noturno 18:00→07:59 ou diurno 08:00→17:59) com exportação Markdown:
.\.venv\Scripts\python.exe scripts\consultar.py --plantao noturno --md
.\.venv\Scripts\python.exe scripts\consultar.py --plantao diurno --data 2026-10-26 --md

# Correlacionar janela e enviar ao grupo (sem IA por padrão; adicione --usar-ia se desejar):
.\.venv\Scripts\python.exe scripts\consultar.py --horas 1 --analisar --enviar

# Diagnóstico direto de cliente/login/MAC/serial no IXC Provedor (somente leitura):
.\.venv\Scripts\python.exe scripts\consultar.py --so-ixc login_do_cliente
.\.venv\Scripts\python.exe scripts\consultar.py --escopo clientes --horas 2 --ixc

# Diagnóstico consolidado do NOC (webhook, logs, Zabbix e IXC):
.\.venv\Scripts\python.exe scripts\verificar_noc.py --zabbix --ixc

# Monitor contínuo de infraestrutura (ignora quedas isoladas de ONU de cliente):
.\.venv\Scripts\python.exe scripts\monitor_infra_continuo.py

# Testar envio e descobrir grupos no Telegram / Evolution API:
.\.venv\Scripts\python.exe scripts\testar_telegram.py
.\.venv\Scripts\python.exe scripts\descobrir_grupo_telegram.py
.\.venv\Scripts\python.exe scripts\listar_grupos_evolution.py

# Executar suíte de testes unitários e linter:
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check . --exclude .venv --select F,E9
```

## Integração do Zabbix sem Media Type

O Zabbix 7.x pode ser consultado pela API JSON-RPC usando um token com permissão de leitura para os eventos e hosts. Para esse caminho não é necessário criar Action ou Media Type no Zabbix: o processo local consulta `event.get`, mantém um cursor SQLite em `logs/zabbix_poller.sqlite3` e encaminha problemas e recuperações para `/zabbix/webhook`. O Ravi recebe em `/ravi/webhook`; cada origem tem sua própria fila/debounce para que alertas limitados do Ravi não sejam misturados automaticamente com os eventos detalhados do Zabbix. Correlação entre origens só deve ser adicionada com identificadores compartilhados confiáveis. A ponte usa SQLite e não chama Gemini nem envia mensagens diretamente.

Inicie o webhook em um terminal:

```powershell
$env:PYTHONIOENCODING="utf-8"
.venv\Scripts\python.exe -m uvicorn server.webhook:app --host 127.0.0.1 --port 8089
```

Em outro terminal, faça uma consulta única segura (o processo exige `MODO_TESTE=true` por padrão):

```powershell
$env:PYTHONIOENCODING="utf-8"
.venv\Scripts\python.exe scripts\poller_zabbix.py --uma-vez
```

Para manter a consulta ativa, retire `--uma-vez`:

```powershell
.venv\Scripts\python.exe scripts\poller_zabbix.py
```

O intervalo padrão é 30 segundos, com severidade mínima 2 e uma janela inicial de cinco minutos. Na primeira execução, eventos anteriores a essa janela não são reenviados; ocorrências ativas antigas podem ser consultadas pelo relatório de ativos. Ajuste com `NOC_ZABBIX_POLL_INTERVAL_S`, `NOC_ZABBIX_SEVERIDADE_MINIMA` e `NOC_ZABBIX_INITIAL_LOOKBACK_MIN`. Para apontar a outro endpoint, configure `NOC_WEBHOOK_URL`. O cursor e os problemas abertos ficam no SQLite local; execute apenas uma instância do poller por arquivo e faça backup desse arquivo se quiser preservar o estado ao migrar a ponte.

Se o webhook estiver em `MODO_TESTE=false`, a ponte se recusa a iniciar sem a opção explícita `--permitir-envio-real`. Esse modo pode enviar alertas ao mensageiro definido. Se uma chamada HTTP for aceita pelo servidor, mas a confirmação se perder antes de o cursor ser salvo, a próxima consulta pode repetir esse evento; o agrupador elimina duplicatas apenas enquanto o alerta permanece no mesmo lote.

O comando de `uvicorn` mantém o webhook disponível somente enquanto o processo roda. Para alertas Ravi recebidos de fora, o túnel `ssh -R 80:localhost:8089 nokey@localhost.run` também precisa permanecer conectado. A ponte Zabbix precisa permanecer ativa e ter acesso de rede à API Zabbix. Desligar o computador encerra esses processos; disponibilidade contínua exige hospedar o webhook e o poller em um servidor sempre ligado e garantir acesso seguro desse servidor à API Zabbix.

O script `zabbix/webhook_fibraplus_ia.js` permanece como alternativa caso um administrador possa cadastrar um tipo de mídia Webhook e uma Action. A tela de Actions e o catálogo de integrações não substituem a permissão de administração de Media Types.

## 🏗️ Estrutura do Projeto

* `noc/parser.py`: Limpa a string do WhatsApp e extrai os alertas individuais.
* `noc/correlator.py`: Junta eventos de uma mesma janela de tempo em `Incidentes`.
* `noc/analyzer.py`: Encapsula o Pydantic + Interações da API do Gemini para saída estruturada.
* `noc/consulta.py`: Motor genérico de consulta, filtragem e agrupamento de eventos/problemas do Zabbix.
* `clients/`: Conectores para Zabbix, Ravicor, Telegram e WhatsApp (Evolution API), além do despachante unificado `mensageiro.py`.
* `server/webhook.py`: Servidor FastAPI que recebe webhooks do Zabbix e do Ravi com filas de debounce isoladas.
* `scripts/`: Ferramentas de operação, polling (`poller_zabbix.py`), consulta unificada (`consultar.py`) e diagnóstico (`verificar_noc.py`).
* `samples/`: Casos de testes sintéticos para validação do modelo.

## 📝 Regras de Negócio
A classificação de Severidade da IA respeita topologia. Tags nativas do Zabbix (`backbone`, `edge`) ditam o peso do alerta de `1` (Crítico) a `3` (Informativo), ignorando a severidade puramente técnica da trigger. Ver detalhes em `docs/regras_tags_zabbix.md`.

