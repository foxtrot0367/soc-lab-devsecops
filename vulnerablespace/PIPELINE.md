# Pipeline del laboratorio

Objetivo: máquina vulnerable → log → script SOC → alerta → mesa de ayuda → métricas.
Todo en `/Users/yusefgonzalez/proyectos/devsecops/`, academico.

## Estado de un vistazo

| # | Pieza | Estado |
|---|---|---|
| 1 | Máquina vulnerable (`vulnapp.py`) | ✅ hecha |
| 2 | Log de cada ataque a archivo | ❌ no existe |
| 3 | Script SOC que captura el log | ❌ no existe (3 opciones evaluadas, falta elegir) |
| 4 | Alerta en vivo al TUI (`/alert`) | ✅ hecha |
| 5 | Ticket en la mesa de ayuda (`/intake/webhook`) | ✅ hecha y probada end-to-end |
| 6 | TUI (`cli/`) | ✅ existe, auth removida a pedido; falta confirmar en servidor |
| 7 | Métricas | ❌ no empezado |

## Mapa de conexión (una vez completo)

```
vulnapp.py (ataque)
   │  escribe JSON          [PENDIENTE: 2]
   ▼
/tmp/vulnapp_attacks.log
   │  cron lee lineas nuevas [PENDIENTE: 3]
   ▼
script SOC  ──────────────┬──────────────┐
                           ▼              ▼
                  POST /intake/webhook   POST 127.0.0.1:8099/alert
                  (mesa de ayuda, ✅)     (TUI, ✅)
                           │
                           ▼
                  job daily_report / ELK → metricas [PENDIENTE: 7]
```

## Detalle por pieza

### 1. Máquina vulnerable — `vulnerablespace/vulnapp.py` ✅
SQLi, XSS, LFI/path traversal, command injection, pickle RCE, open redirect, sesión sin firmar, CSRF, credenciales débiles.
Fachada: `/` sirve `rrhh.html` (Talento Vivo); las rutas vulnerables viven detrás, estilo "Portal de empleados" con el mismo look. `/login` es pantalla separada (SSO-style).

### 2. Log de ataques ❌ — pendiente
Ninguna ruta escribe a disco hoy, solo responde en la página. Falta: cada ruta vulnerable (`/login`, `/search`, `/file`, `/ping`, `/profile`, `/export`, `/go`) debe appendear una línea JSON a `/tmp/vulnapp_attacks.log` con `{timestamp, route, payload, ip}`.

### 3. Script SOC (captura del log) ❌ — pendiente, falta elegir
- **A (recomendada):** cron cada 1 min, lee líneas nuevas del log (offset guardado), por cada una dispara el paso 4+5.
- B: daemon en loop corto (2-5s) — alerta casi instantánea, ya no es "cron" literal.
- C: `vulnapp.py` llama directo al webhook sin log — pierde trazabilidad.

### 4. Alerta en vivo — `soc-tickets/cli/alert_listener.py` ✅
Webhook stdlib en `127.0.0.1:8099/alert`, autenticado con `X-Webhook-Secret` (mismo `SECRET_KEY` del backend). Conectado a `cli/app.py`: al recibir alerta hace `notify()` + escribe en el panel "Alertas en vivo" (`RichLog` rojo) + refresca la tabla de tickets.
Pendiente real: que el script del paso 3 le mande el POST (hoy solo lo dispara el curl manual de prueba).

### 5. Mesa de ayuda — `soc-tickets` API, `POST /intake/webhook` ✅
Probado end-to-end contra el servidor correcto (`api.main:fh_app`, no `api.main:api`).
Auth: header `X-Webhook-Secret` = `SECRET_KEY` del `.env` (local y prod tienen valores **distintos**; el de prod se saca por SSH: `grep ^SECRET_KEY= /opt/soc-tickets/.env`).
Payload — enums en mayúscula exacta:
- `severity`: `CRITICAL|HIGH|MEDIUM|LOW|INFO`
- `category`: `SECURITY_BREACH|MALWARE|PHISHING|UNAUTHORIZED_ACCESS|DATA_EXFILTRATION|DDOS|VULNERABILITY|INSIDER_THREAT|COMPLIANCE|NETWORK_ANOMALY|ENDPOINT|OTHER`

### 6. TUI — `soc-tickets/cli/` ✅ con una cola suelta
Existe desde antes de esta sesión (no se creó de cero). También está en el servidor (`/opt/soc-tickets/cli`, llegó por rsync) pero sin `.venv` propio ahí.
Auth: removida a pedido explícito del usuario — ya no hace login al arrancar. El backend (`/api/tickets/*`, `/api/metrics/flags`) sigue exigiendo JWT, así que esas llamadas devuelven 401 mientras no se decida otra cosa; aceptado porque entrar al servidor ya exige SSH.
Para correrlo en el servidor sin instalar nada: `docker exec -it <contenedor-api> python -m cli.app` (usa el `/opt/venv` que ya trae `textual`+`httpx`).
Cola suelta: falta confirmar que carga ahí (falta que el usuario corra `docker ps` y pegue el nombre del contenedor).

### 7. Métricas ❌ — no empezado
Falta definir qué métricas (conteo de ataques por tipo, tiempo ataque→ticket, tickets por severidad) y dónde se muestran. `soc-tickets` ya tiene un job `daily_report` (`backend/jobs.py`) que indexa en ELK — candidato natural para colgar esto en vez de inventar algo nuevo.

## Orden sugerido para cerrar lo pendiente
1. Elegir A/B/C para el script SOC.
2. Agregar el logging JSON a `vulnapp.py`.
3. Escribir el script de captura (cron o daemon) que dispara los dos POST.
4. Confirmar TUI corriendo en el servidor.
5. Definir y conectar métricas (reusar `daily_report`/ELK vs. algo nuevo).
