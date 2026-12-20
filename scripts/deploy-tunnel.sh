#!/bin/bash
set -e
cd /root
TS=$(date +%s)
# Зависшие sftp-server от оборвавшихся scp держат новый бинарник на запись —
# тогда systemd получает ETXTBSY («Text file busy») при execve. Убиваем их.
pkill -f sftp-server 2>/dev/null || true
sleep 0.3
if [ -f trn ] && [ ! -f trn.bak ]; then cp trn trn.bak; fi
mv -f trn.new trn
chmod +x trn
for f in trn-seed.yaml trn-node2.yaml trn-node3.yaml; do
  if ! grep -q '^tunnel_exit:' "$f"; then
    printf '\ntunnel_exit: true\ntunnel_tun: "trn0"\ntunnel_cidr: "10.200.0.1/24"\ntunnel_ext: "ens3"\n' >> "$f"
  fi
  # Миграция старой подсети 10.0.0.0/24: она конфликтует с физическим
  # шлюзом провайдера (default via 10.0.0.1 dev ens3) и ломает сеть хоста.
  sed -i 's#tunnel_cidr: "10\.0\.0\.1/24"#tunnel_cidr: "10.200.0.1/24"#' "$f"
done
# Порядок важен: сначала освобождаем порты, затем поднимаем seed (gRPC
# :50051), и только потом node2/node3 — иначе node2 может занять :50051
# как bootstrap-порт, и seed не сможет забиндиться.
systemctl stop trn-node3 trn-node2 trn
sleep 2
# Чистим правила шлюза от прошлых запусков (старая и новая подсети, trn0).
for spec in "-i trn0" "-o trn0"; do
  while iptables -C FORWARD $spec -j ACCEPT 2>/dev/null; do iptables -D FORWARD $spec -j ACCEPT; done
  while iptables -C FORWARD $spec -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; do iptables -D FORWARD $spec -m state --state RELATED,ESTABLISHED -j ACCEPT; done
done
for cidr in 10.0.0.0/24 10.200.0.0/24; do
  while iptables -t nat -C POSTROUTING -s "$cidr" -o ens3 -j MASQUERADE 2>/dev/null; do
    iptables -t nat -D POSTROUTING -s "$cidr" -o ens3 -j MASQUERADE
  done
done
systemctl start trn
sleep 2
systemctl start trn-node2
sleep 1
systemctl start trn-node3
sleep 3
echo "--- active ---"
systemctl is-active trn trn-node2 trn-node3 || true
echo "--- ports ---"
ss -ltnup | grep -e 50051 -e 50052 -e 50053 || true
echo "--- configs ---"
tail -n 6 trn-seed.yaml trn-node2.yaml trn-node3.yaml
