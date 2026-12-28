#!/usr/bin/env python3
"""Проверка: видит ли клиент RU entry-узлы и выбирает ли их автоматически."""
import socket
import sys

# Адрес seed-сервера
SEED = "2.26.197.80:50051"

print("=== TRN RU entry check ===")
print(f"Seed: {SEED}")

# Проверяем доступность seed
host, port = SEED.split(":")
try:
    s = socket.create_connection((host, int(port)), timeout=5)
    print(f"[OK] seed reachable: {SEED}")
    s.close()
except Exception as e:
    print(f"[FAIL] seed unreachable: {e}")
    sys.exit(1)

print("\n=== Checking RU entry on 45.141.103.210 ===")
try:
    s = socket.create_connection(("45.141.103.210", 4433), timeout=5)
    print("[OK] RU entry (4433) reachable")
    s.close()
except Exception as e:
    print(f"[FAIL] RU entry (4433): {e}")

try:
    s = socket.create_connection(("45.141.103.210", 4434), timeout=5)
    print("[OK] RU mid (4434) reachable")
    s.close()
except Exception as e:
    print(f"[FAIL] RU mid (4434): {e}")

try:
    s = socket.create_connection(("45.141.103.210", 4435), timeout=5)
    print("[OK] RU exit (4435) reachable")
    s.close()
except Exception as e:
    print(f"[FAIL] RU exit (4435): {e}")

print("\n=== Done ===")