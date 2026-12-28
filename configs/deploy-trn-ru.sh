#!/bin/bash
# Деплой TRN на RU-сервер 45.141.103.210: 3 узла (entry/mid/exit).
# Запуск: bash /root/deploy-trn-ru.sh

set -e

echo "=== TRN RU deploy: entry + mid + exit ==="

# 0. Замена бинаря: если есть trn.new (свежая загрузка) — используем его
if [ -f /root/trn.new ]; then
    echo "[INFO] Found /root/trn.new, replacing /root/trn"
    mv /root/trn.new /root/trn
fi

# 1. Проверка бинаря
if [ ! -f /root/trn ]; then
    echo "ERROR: /root/trn not found. Upload the binary first."
    exit 1
fi
chmod +x /root/trn
echo "[OK] /root/trn ready ($(stat -c%s /root/trn) bytes)"
file /root/trn | head -1

# 2. Остановка старых процессов TRN (если есть)
pkill -f '/root/trn --config' 2>/dev/null || true
sleep 2

# 3. Создание systemd-юнитов для 3 узлов
cat > /etc/systemd/system/trn-entry.service <<'EOF'
[Unit]
Description=TRN entry node (RU, 45.141.103.210:4433)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/root
ExecStart=/root/trn --config=/root/trn-entry-ru.yaml
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/trn-mid.service <<'EOF'
[Unit]
Description=TRN mid node (RU, 45.141.103.210:4434)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/root
ExecStart=/root/trn --config=/root/trn-mid-ru.yaml
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/trn-exit.service <<'EOF'
[Unit]
Description=TRN exit node (RU, 45.141.103.210:4435)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/root
ExecStart=/root/trn --config=/root/trn-exit-ru.yaml
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

# 4. Конфиги (если не загружены — создаём)
if [ ! -f /root/trn-entry-ru.yaml ]; then
    cat > /root/trn-entry-ru.yaml <<'EOF'
seed_domain: "2.26.197.80:50051"
grpc_listen: ":50051"
listen: ":4433"
public_addr: "45.141.103.210"
country: "RU"
city: "Russia"
initial_role: "entry"
exit_addr: ""
bridge_port: 0
EOF
fi

if [ ! -f /root/trn-mid-ru.yaml ]; then
    cat > /root/trn-mid-ru.yaml <<'EOF'
seed_domain: "2.26.197.80:50051"
grpc_listen: ":50052"
listen: ":4434"
public_addr: "45.141.103.210"
country: "RU"
city: "Russia"
initial_role: "mid"
exit_addr: ""
bridge_port: 0
EOF
fi

if [ ! -f /root/trn-exit-ru.yaml ]; then
    cat > /root/trn-exit-ru.yaml <<'EOF'
seed_domain: "2.26.197.80:50051"
grpc_listen: ":50053"
listen: ":4435"
public_addr: "45.141.103.210"
country: "RU"
city: "Russia"
initial_role: "exit"
exit_addr: ""
bridge_port: 0
EOF
fi

echo "[OK] configs ready"

# 5. Включение и запуск сервисов
systemctl daemon-reload
systemctl enable trn-entry trn-mid trn-exit
systemctl start trn-entry trn-mid trn-exit
sleep 5

# 6. Проверка статуса
echo ""
echo "=== Status ==="
systemctl status trn-entry trn-mid trn-exit --no-pager | grep -E 'Active:|trn-'
echo ""
echo "=== Ports ==="
ss -tulpn | grep -E '4433|4434|4435|50051|50052|50053' || true
echo ""
echo "=== Done ==="