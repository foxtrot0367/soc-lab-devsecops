# Alertas Sentry → Resend (Issue #30)

Servicio pequeño que recibe webhooks de Sentry, valida la firma HMAC y envía un correo HTML
(tema oscuro, color por severidad) al equipo responsable usando la API de Resend.
Incluye umbral mínimo de severidad y *cooldown* por issue para evitar spam.

## 1. Resend
1. Crea cuenta en https://resend.com y verifica tu dominio (registros DNS SPF/DKIM).
2. Crea una API key con permiso **Sending access**.

## 2. Dominio + HTTPS (Caddy, automático)
1. En tu DNS crea un registro **A**: `alertas.tudominio.com` → `159.65.222.206`.
2. Copia el proyecto y despliega con un solo comando:
```bash
# Desde tu PC
scp -r sentry-resend-alerts root@159.65.222.206:/opt/

# En el servidor
cd /opt/sentry-resend-alerts
cp .env.example .env && nano .env        # completa los valores
./deploy.sh alertas.tudominio.com
```
`deploy.sh` verifica que el DNS apunte al droplet, levanta el contenedor, añade el bloque
a `/opt/caddy/Caddyfile` (con copia de respaldo), recarga Caddy y prueba `https://alertas.tudominio.com/health`.
Caddy obtiene y renueva el certificado Let's Encrypt solo; los puertos 80 y 443 deben estar abiertos.

Si tu Caddyfile está en otra ruta: `CADDYFILE=/ruta/Caddyfile ./deploy.sh alertas.tudominio.com`.

## 3. Sentry
1. **Settings → Developer Settings → New Internal Integration**.
2. Webhook URL: `https://alertas.tudominio.com/webhook/sentry`.
3. Activa **Alert Rule Action**, permisos *Issue & Event: Read* y suscríbete a `issue` / `error`.
4. Copia el **Client Secret** a `SENTRY_CLIENT_SECRET` en `.env` y reinicia (`docker compose up -d`).
5. En **Alerts → Create Alert Rule**, añade la acción *Send a notification via <tu integración>*
   con los umbrales críticos que quieras (p. ej. nivel error/fatal, frecuencia > N eventos).

## 4. Probar
```bash
curl -X POST https://alertas.tudominio.com/test -H "X-Test-Token: $TEST_TOKEN"
curl https://alertas.tudominio.com/health
```

## SIEM
Si tu SIEM (Wazuh, Elastic, etc.) puede enviar webhooks, también puedes apuntarlo a un
endpoint similar; este relay está pensado para Sentry, pero `parse_event` en `app.py`
es el único punto a extender para otros formatos.

## Notas
- Secretos solo en `.env` (no lo subas a Git; añádelo a `.gitignore`).
- El cooldown es en memoria: se reinicia al reiniciar el contenedor.
