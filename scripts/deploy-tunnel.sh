#!/bin/bash
set -e
cd /root
TS=$(date +%s)
if [ -f trn ] && [ ! -f trn.bak ]; then cp trn trn.bak; fi
mv -f trn.new trn
chmod +x trn
for f in trn-seed.yaml trn-node2.yaml trn-node3.yaml; do
  if ! grep -q '^tunnel_exit:' "$f"; then
    printf '\ntunnel_exit: true\ntunnel_tun: "trn0"\ntunnel_cidr: "10.0.0.1/24"\ntunnel_ext: "ens3"\n' >> "$f"
  fi
done
# Порядок важен: сначала освобождаем порты, затем поднимаем seed (gRPC
# :50051), и только потом node2/node3 — иначе node2 может занять :50051
# как bootstrap-порт, и seed не сможет забиндиться.
systemctl stop trn-node3 trn-node2 trn
sleep 2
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
