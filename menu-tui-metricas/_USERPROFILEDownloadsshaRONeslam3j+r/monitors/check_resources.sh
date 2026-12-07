#!/usr/bin/env bash
# Disco, inodos, RAM, swap y carga. WARN en el primer umbral, FAIL en el segundo.
DISK_WARN=${DISK_WARN:-85}; DISK_FAIL=${DISK_FAIL:-95}
MEM_WARN=${MEM_WARN:-10};  MEM_FAIL=${MEM_FAIL:-5}      # % de RAM disponible
SWAP_WARN=${SWAP_WARN:-80}                               # % de swap usado

level() { # valor warn fail  (mayor es peor)
  if [ "$1" -ge "$3" ]; then echo FAIL; elif [ "$1" -ge "$2" ]; then echo WARN; else echo OK; fi
}

disk=$(df --output=pcent / | tail -1 | tr -dc 0-9)
echo "[$(level "$disk" "$DISK_WARN" "$DISK_FAIL")] Disco / al ${disk}% (avisa ${DISK_WARN}%, crítico ${DISK_FAIL}%)"

inodes=$(df --output=ipcent / | tail -1 | tr -dc 0-9)
echo "[$(level "$inodes" 90 97)] Inodos / al ${inodes}%"

read -r mem_total mem_avail < <(awk '/MemTotal/{t=$2}/MemAvailable/{a=$2}END{print t, a}' /proc/meminfo)
mem_free_pct=$((mem_avail * 100 / mem_total))
if   [ "$mem_free_pct" -le "$MEM_FAIL" ]; then lvl=FAIL
elif [ "$mem_free_pct" -le "$MEM_WARN" ]; then lvl=WARN
else lvl=OK; fi
echo "[$lvl] RAM disponible ${mem_free_pct}% ($((mem_avail / 1024)) MiB de $((mem_total / 1024)) MiB)"

read -r swap_total swap_free < <(awk '/SwapTotal/{t=$2}/SwapFree/{f=$2}END{print t, f}' /proc/meminfo)
if [ "$swap_total" -gt 0 ]; then
  swap_used=$(((swap_total - swap_free) * 100 / swap_total))
  [ "$swap_used" -ge "$SWAP_WARN" ] && lvl=WARN || lvl=OK
  echo "[$lvl] Swap usado ${swap_used}%"
fi

cpus=$(nproc)
load=$(cut -d' ' -f1 /proc/loadavg)
load_int=${load%.*}
[ "$load_int" -ge $((cpus * 2)) ] && lvl=WARN || lvl=OK
echo "[$lvl] Carga 1 min ${load} con ${cpus} CPU"
