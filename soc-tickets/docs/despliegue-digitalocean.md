# Despliegue en DigitalOcean (Docker)

Un Droplet con Docker Compose (API + PostgreSQL) y Caddy delante para HTTPS automático.
Tiempo estimado: 30 a 40 minutos la primera vez.

```
Internet ─► Caddy (80/443, HTTPS) ─► 127.0.0.1:8001 ─► contenedor api ─► contenedor postgres
```

La API solo escucha en loopback y PostgreSQL no publica puertos: lo único expuesto es Caddy.

## 0. Antes de empezar

- Una cuenta de DigitalOcean y un dominio (o subdominio) cuyo DNS puedas editar, por ejemplo `ayuda.tudominio.com`.
- Acceso al repositorio `darwinyusef/devsecops` desde el servidor (es privado: ver paso 5).

## 1. Crear el Droplet

1. Panel de DigitalOcean → **Create → Droplets**.
2. Imagen: **Ubuntu 24.04 LTS**.
3. Plan: **Basic, 2 GB RAM / 1 vCPU** (suficiente para API + Postgres; con 1 GB la compilación de la imagen puede quedarse sin memoria).
4. Región: la más cercana a tus usuarios.
5. Autenticación: **SSH key** (no contraseña). Sube tu clave pública.
6. Activa **Backups** (semanal) si quieres un respaldo del disco además del dump del paso 12.
7. Crea el Droplet y anota su IP pública.

## 2. Apuntar el dominio

En el DNS de tu dominio crea un registro **A**: `ayuda.tudominio.com → IP del Droplet`.
Comprueba que propaga antes del paso 9: `dig +short ayuda.tudominio.com`.

## 3. Preparar el servidor

```bash
ssh root@IP_DEL_DROPLET

# Usuario sin privilegios para operar
adduser --disabled-password --gecos "" deploy
usermod -aG sudo deploy
mkdir -p /home/deploy/.ssh && cp ~/.ssh/authorized_keys /home/deploy/.ssh/
chown -R deploy:deploy /home/deploy/.ssh
echo "deploy ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/deploy

# Actualizar y firewall (solo SSH, HTTP y HTTPS)
apt update && apt -y upgrade
ufw allow OpenSSH && ufw allow 80/tcp && ufw allow 443/tcp
ufw --force enable
```

Desde otra terminal verifica que entras con `ssh deploy@IP_DEL_DROPLET`; después puedes cerrar la sesión de root.

## 4. Instalar Docker, Git y Caddy

```bash
ssh deploy@IP_DEL_DROPLET

# Docker + Compose
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker deploy
exit    # vuelve a entrar para que aplique el grupo
```

```bash
ssh deploy@IP_DEL_DROPLET
sudo apt -y install git caddy
docker compose version    # debe responder sin sudo
```

## 5. Clonar el repositorio

El repositorio es privado. Opción recomendada: **deploy key** de solo lectura.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/deploy_soc -N "" -C "droplet-soc"
cat ~/.ssh/deploy_soc.pub
```

En GitHub: repositorio → **Settings → Deploy keys → Add deploy key**, pega la clave pública (sin permiso de escritura).

```bash
cat >> ~/.ssh/config <<'EOF'
Host github.com
  IdentityFile ~/.ssh/deploy_soc
  IdentitiesOnly yes
EOF

git clone git@github.com:darwinyusef/devsecops.git
cd devsecops/soc-tickets
```

Todos los comandos siguientes se ejecutan desde `devsecops/soc-tickets`.

## 6. Crear el `.env` de producción

No copies el `.env` de tu máquina: genera secretos nuevos en el servidor.

```bash
cp .env.example .env
chmod 600 .env

# Genera y escribe los secretos
sed -i "s|^SECRET_KEY=.*|SECRET_KEY=$(openssl rand -hex 32)|"               .env
sed -i "s|^JWT_SECRET=.*|JWT_SECRET=$(openssl rand -hex 32)|"               .env
sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" .env
sed -i "s|^SYSTEM_TOKEN=.*|SYSTEM_TOKEN=$(openssl rand -hex 32)|"           .env

nano .env
```

Revisa a mano estas líneas:

| Variable | Valor |
|---|---|
| `OPENAI_API_KEY` | tu clave real (sin ella no hay clasificación por IA) |
| `COOKIE_SECURE` | `true` |
| `TRUSTED_PROXIES` | `["172.18.0.1"]` (se confirma en el paso 8) |
| `DEBUG` | `false` |
| `DATABASE_URL` | déjala como está: el compose la sobrescribe para apuntar al contenedor |

Guarda una copia de `SECRET_KEY`, `JWT_SECRET` y `POSTGRES_PASSWORD` en tu gestor de contraseñas. Si pierdes `JWT_SECRET` solo se cierran las sesiones, pero `POSTGRES_PASSWORD` no se puede cambiar después sin tocar el volumen.

## 7. Levantar los contenedores

```bash
docker compose -f docker/docker-compose.prod.yml --env-file .env up -d --build
docker compose -f docker/docker-compose.prod.yml ps
```

Debe mostrar `postgres` y `api` en estado `healthy`. La primera construcción tarda unos minutos. Las migraciones se aplican solas al arrancar (`alembic upgrade head`).

```bash
curl -s http://127.0.0.1:8001/api/metrics/health
# {"status":"ok","sentry":"no_dsn"}
```

Si algo falla: `docker compose -f docker/docker-compose.prod.yml logs --tail 100 api`.

## 8. Confirmar la IP del proxy

Caddy corre en el host y llega al contenedor a través del puente de Docker. Esa IP es la que debe ir en `TRUSTED_PROXIES`:

```bash
docker network inspect soc-tickets_soc_net -f '{{(index .IPAM.Config 0).Gateway}}'
```

(El nombre de la red es `<carpeta>_soc_net`; si no coincide, `docker network ls`.) Si el resultado no es `172.18.0.1`, corrige `TRUSTED_PROXIES` en `.env` y reinicia:

```bash
docker compose -f docker/docker-compose.prod.yml --env-file .env up -d
```

## 9. HTTPS con Caddy

```bash
sudo tee /etc/caddy/Caddyfile >/dev/null <<'EOF'
ayuda.tudominio.com {
    encode gzip
    reverse_proxy 127.0.0.1:8001
}
EOF
sudo systemctl reload caddy
```

Caddy pide y renueva el certificado Let's Encrypt solo (necesita que el DNS del paso 2 ya apunte al Droplet y que los puertos 80/443 estén abiertos).

Prueba: `curl -I https://ayuda.tudominio.com/login` → `HTTP/2 200`.

## 10. Crear los usuarios iniciales

```bash
# Administrador (la contraseña se pide por teclado)
docker compose -f docker/docker-compose.prod.yml exec api \
  python scripts/create_user.py --username admin --email admin@tudominio.com \
  --full-name "Administrador" --role ADMIN

# Usuario sistema: necesario para usar SYSTEM_TOKEN
docker compose -f docker/docker-compose.prod.yml exec api \
  python scripts/create_user.py --username sistema --email sistema@tudominio.com \
  --full-name "Sistema" --role AGENT
```

Para `sistema` usa una contraseña larga y aleatoria que no vayas a usar: entra solo con el token.

## 11. Probar de punta a punta

```bash
# Login web
#   https://ayuda.tudominio.com/login  (con admin)

# Crear un ticket con el SYSTEM_TOKEN
curl -i -X POST https://ayuda.tudominio.com/api/tickets/ \
  -H "Authorization: Bearer $(grep '^SYSTEM_TOKEN=' .env | cut -d= -f2-)" \
  -H "Content-Type: application/json" \
  -d '{"title":"Prueba de despliegue","description":"creado por curl","severity":"LOW"}'

# Crear un ticket por webhook
curl -i -X POST https://ayuda.tudominio.com/api/intake/webhook \
  -H "X-Webhook-Secret: $(grep '^SECRET_KEY=' .env | cut -d= -f2-)" \
  -H "Content-Type: application/json" \
  -d '{"title":"Prueba webhook","description":"d"}'
```

Ambos deben responder `201`. Un `GET /api/tickets/` con el `SYSTEM_TOKEN` debe dar `401`: el token solo crea tickets.

## 12. Copias de seguridad

Dump diario de PostgreSQL, conservando 14 días:

```bash
mkdir -p ~/backups
crontab -e
```

```
0 3 * * * cd ~/devsecops/soc-tickets && . ./.env && docker compose -f docker/docker-compose.prod.yml exec -T postgres pg_dump -U "${POSTGRES_USER:-soc}" "${POSTGRES_DB:-soc_tickets}" | gzip > ~/backups/soc-$(date +\%F).sql.gz && find ~/backups -name 'soc-*.sql.gz' -mtime +14 -delete
```

Los adjuntos viven en el volumen `soc_attachments`. Para copiarlos:

```bash
docker run --rm -v soc-tickets_soc_attachments:/data -v ~/backups:/out alpine \
  tar czf /out/adjuntos-$(date +%F).tar.gz -C /data .
```

Copia `~/backups` fuera del Droplet (Spaces de DigitalOcean o tu equipo) de vez en cuando; un respaldo en el mismo servidor no protege si el servidor se pierde.

Restaurar:

```bash
gunzip -c ~/backups/soc-AAAA-MM-DD.sql.gz | docker compose -f docker/docker-compose.prod.yml exec -T postgres \
  psql -U soc -d soc_tickets
```

## 13. Actualizar a una versión nueva

```bash
cd ~/devsecops/soc-tickets
git pull
docker compose -f docker/docker-compose.prod.yml --env-file .env up -d --build
docker compose -f docker/docker-compose.prod.yml ps
```

Las migraciones nuevas se aplican solas al arrancar. Haz un dump (paso 12) antes de actualizar.

Rollback: `git checkout <commit anterior>` y repetir el `up -d --build`. Si la versión nueva añadió una migración, restaura el dump previo, porque las migraciones no se revierten solas.

## Operación diaria

| Qué | Comando |
|---|---|
| Logs de la API | `docker compose -f docker/docker-compose.prod.yml logs -f --tail 100 api` |
| Estado | `docker compose -f docker/docker-compose.prod.yml ps` |
| Reiniciar la API | `docker compose -f docker/docker-compose.prod.yml restart api` |
| Rotar `SYSTEM_TOKEN` | cambiar la línea en `.env` y `up -d` |
| Rotar `JWT_SECRET` | cambiar en `.env` y `up -d` (cierra todas las sesiones) |

## Problemas frecuentes

- **La API no arranca y dice `JWT_SECRET debe definirse…`:** falta o es corto en `.env` (mínimo 32 caracteres).
- **`POSTGRES_PASSWORD` is missing:** el compose lo exige; ejecuta con `--env-file .env` desde `soc-tickets`.
- **Login web entra y vuelve al login:** `COOKIE_SECURE=true` y abres por HTTP. Usa siempre la URL `https://`.
- **Caddy no emite el certificado:** el DNS aún no apunta al Droplet o el firewall bloquea 80/443. Mira `sudo journalctl -u caddy -n 50`.
- **La IP de los tickets sale siempre como 172.x:** `TRUSTED_PROXIES` no contiene la IP del puente (paso 8).
- **El `SYSTEM_TOKEN` da 401:** el usuario `sistema` no existe o está inactivo (paso 10).
- **Falta memoria al construir:** añade swap (`sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile`) o usa un Droplet de 2 GB.
