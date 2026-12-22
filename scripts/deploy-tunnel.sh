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
# Единая служба trn: один процесс поднимает 3 узла (entry/mid/exit).
# Конфиг trn-seed.yaml — общий для всех трёх; фиксированные порты
# 50051/4433 первый узел, 2-й и 3-й автоматически сдвигаются на 50052/4434
# и 50053/4435 (как у прежних трёх служб).
if ! grep -q '^tunnel_exit:' trn-seed.yaml; then
  printf '\ntunnel_exit: true\ntunnel_tun: "trn0"\ntunnel_cidr: "10.200.0.1/24"\ntunnel_ext: "ens3"\n' >> trn-seed.yaml
fi
# Миграция старой подсети 10.0.0.0/24: она конфликтует с физическим
# шлюзом провайдера (default via 10.0.0.1 dev ens3) и ломает сеть хоста.
sed -i 's#tunnel_cidr: "10\.0\.0\.1/24"#tunnel_cidr: "10.200.0.1/24"#' trn-seed.yaml
# Раньше сеть на сервере поднимали три отдельные службы (trn, trn-node2,
# trn-node3). Теперь все три узла запускает один процесс trn — убираем
# лишние юниты, чтобы они не занимали порты 50052/50053/4434/4435.
systemctl disable --now trn-node2 trn-node3 2>/dev/null || true
systemctl stop trn trn-node3 trn-node2 2>/dev/null || true
rm -f /etc/systemd/system/trn-node2.service /etc/systemd/system/trn-node3.service
systemctl daemon-reload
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
sleep 6
echo "--- active ---"
systemctl is-active trn || true
systemctl is-active trn-node2 trn-node3 2>/dev/null || true
echo "--- processes ---"
pgrep -a trn || true
echo "--- ports ---"
ss -ltnup | grep -E ':(50051|50052|50053|4433|4434|4435)\b' || true
echo "--- config ---"
cat trn-seed.yaml
