#!/usr/bin/env bash
# Intentos fallidos de SSH en la ventana reciente y estado de fail2ban.
WINDOW=${WINDOW:-15}                      # minutos
WARN_N=${WARN_N:-20}; FAIL_N=${FAIL_N:-100}

log=$(journalctl _SYSTEMD_UNIT=ssh.service --since "${WINDOW} min ago" --no-pager 2>/dev/null)
[ -n "$log" ] || log=$(journalctl -u sshd --since "${WINDOW} min ago" --no-pager 2>/dev/null)

fails=$(grep -cE 'Failed password|Invalid user|authentication failure' <<<"$log")
top=$(grep -E 'Failed password|Invalid user' <<<"$log" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | head -3 | awk '{printf "%s(%s) ", $2, $1}')
if   [ "$fails" -ge "$FAIL_N" ]; then lvl=FAIL
elif [ "$fails" -ge "$WARN_N" ]; then lvl=WARN
else lvl=OK; fi
echo "[$lvl] ${fails} intentos SSH fallidos en ${WINDOW} min. Top IPs: ${top:-ninguna}"

if systemctl is-active --quiet fail2ban; then
  echo "[OK] fail2ban activo"
else
  echo "[WARN] fail2ban inactivo: nada bloquea fuerza bruta contra SSH ni el WAF"
fi
