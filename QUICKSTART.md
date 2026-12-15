# TRN — инструкция по запуску

Полное руководство: сборка, демо из трёх узлов на одной машине,
одиночные узлы на серверах, клиент и устранение неполадок.

---

## 1. Требования

| Компонент | Версия | Зачем |
|---|---|---|
| Go | 1.21+ (проект собран на 1.26) | сборка |
| Windows / Linux / macOS | — | кроссплатформенно |
| protoc + плагины | только при правке `proto/` | генерация gRPC-кода |

Для Обычного запуска protoc не нужен — сгенерированный код уже в репозитории.

## 2. Сборка

```bash
# Linux/macOS
make build          # bin/trn-node + bin/trn-client
# или вручную:
go build -o bin/trn-node   ./cmd/node
go build -o bin/trn-client ./cmd/client
```

```cmd
:: Windows
go build -o trn-node.exe   .\cmd\node
go build -o trn-client.exe .\cmd\client
```

## 3. Как устроена сеть (кратко)

- **Роли**: `entry` (приём клиентского трафика) → `mid` (транзит) → `exit`
  (отправка данных на целевой сервер `exit_addr`). Распределяются
  автоматически по ID (позиция mod 3) через 15 секунд после старта.
- **Аннонсер («первый узел»)** — точка входа сети; детерминированно
  выбирается как минимальный ID среди активных узлов. При падении
  роль переходит следующему узлу за ≤30 секунд.
- **Реестр** — подписанный список всех узлов; синхронизируется gossip'ом
  между всеми узлами. Узел помнит только `seed_domain` — как найти сеть.
- **Seed** — точка первого контакта. Форматы `seed_domain`:
  - домен: A/AAAA-записи = адреса узлов (порт — `seed_port`, деф. 50051);
  - список `host:port` через запятую (для локальной разработки и
    известных пиров);
  - голый IP (получает `seed_port`).
- **Безопасность**: TLS для gRPC с пиннингом отпечатков сертификатов,
  подписанная регистрация узлов, ротация ключей (по умолчанию 24ч).

---

## 4. Сценарий A — три узла на одной машине (демо)

Проверено: все три узла + клиент работают на одной Windows-машине.

### Шаг 1. Соберите бинарники (раздел 2)

### Шаг 2. Поднимите целевой сервер (эхо на порту 9911)

Узел с ролью exit отправляет данные на `exit_addr` (в конфигах —
`127.0.0.1:9911`). Для демо подойдёт эхо-сервер. PowerShell (в отдельном
окне, оставьте открытым):

```powershell
$l=[System.Net.Sockets.TcpListener]new('127.0.0.1',9911);$l.Start();Write-Host "echo on 9911"
while($true){$c=$l.AcceptTcpClient();$st=$c.GetStream();$b=New-Object byte[] 65536;$n=$st.Read($b,0,65536);if($n -gt 0){$r=[System.Text.Encoding]::UTF8.GetBytes("ECHO:"+[System.Text.Encoding]::UTF8.GetString($b,0,$n));$st.Write($r,0,$r.Length)};$c.Close()}
```

(На Linux: `nc -lk 9911` или любой TCP-эхо.)

### Шаг 3. Запустите три узла (в трёх окнах, по порядку)

Конфиги: `configs/node.yaml`, `configs/node1.yaml`, `configs/node2.yaml`
(порты 4433–4435 / 50051–50053, seed — все три адреса через запятую).

```cmd
:: окно 1
trn-node.exe --config=configs\node.yaml
:: окно 2
trn-node.exe --config=configs\node1.yaml
:: окно 3
trn-node.exe --config=configs\node2.yaml
```

Порядок не строго обязателен (узел, стартовавший раньше, подождёт и
подключится позже), но запуск по порядку avoids лишних ретраев.

### Шаг 4. Проверка

В логах каждого узла должно появиться:

```
[Node <id>] joined network via seed 127.0.0.1:500xx     (не у seed-узла)
[Node <id>] assigned role entry|mid|exit (position N of 3)
[Node <min_id>] I am the announcer: network entry point is 127.0.0.1:44xx
[Gossip] merged from ...                                (реестр синхронизирован)
```

### Шаг 5. Клиент

```cmd
:: одноразовая отправка (удобно для проверки)
trn-client.exe --config=configs\client.yaml --message "привет трн" --wait 10s

:: интерактивный режим
trn-client.exe --config=configs\client.yaml
```

Ожидаемый вывод:

```
[Client] loaded 3 nodes from 127.0.0.1:50051 (3 accepted)
[Client] network entry point (announcer): node <id> at 127.0.0.1:44xx
Built route: entry=... mid=... exit=...
[Client] handshake complete, session ... established
[TRN] response (N bytes): ECHO:привет трн
```

### Что можно проверить дальше

- **Убить узел-аннонсер** (закрыть окно): за ≤30с другой узел напишет
  `I am the announcer`. Реестр сойдётся за ~15–30с (gossip).
- **Убить и перезапустить любой узел**: он войдёт через seed; если
  после этого не хватает роли (entry/mid/exit), узлы автоматически
  перераспределят роли (`role gap detected ... rebalancing roles`).
- **Длинное сообщение** (>1400 байт): фрагментируется по Шамиру
  (2 из 3), соберётся на exit-узле.

---

## 5. Сценарий B — одиночные узлы на серверах

### B1. Узел с публичным IP (первопроходец или обычный узел)

Конфиг: `configs/standalone.yaml`. На сервере:

```bash
./trn-node --config=standalone.yaml
```

Откройте в firewall порты:

```bash
# Linux (ufw)
ufw allow 4433/udp
ufw allow 50051/tcp
```

```cmd
:: Windows (PowerShell от администратора)
New-NetFirewallRule -DisplayName "TRN traffic" -Direction Inbound -Protocol UDP -LocalPort 4433 -Action Allow
New-NetFirewallRule -DisplayName "TRN grpc" -Direction Inbound -Protocol TCP -LocalPort 50051 -Action Allow
```

`public_addr` можно не задавать (IP определится автоматически), если
у сервера публичный IP и нет NAT.

**Чтобы другие узлы могли подключиться**, добавьте адрес этого узла
в seed-зону сети: A-запись домена `seed.trn.network` (или в список
`seed_domain` других узлов).

### B2. Узел за NAT, подключающийся к существующей сети

Конфиг: `configs/standalone-join.yaml`.

1. На роутере пробросьте порты `4433/udp` и `50051/tcp` на этот сервер.
2. Укажите `public_addr: "<внешний-IP>:4433"` — иначе узел анонсирует
   в реестре приватный адрес, и к нему не достучатся.
3. `seed_domain` — домен или адреса существующей сети.
4. Запустите узел; в логе должно появиться `joined network via seed ...`.

### B3. Seed-зона (для владельца сети)

Минимум **две A-записи** (разные IP/серверы) — единственная запись это
точка отказа только для вступления новых узлов; работающая сеть
переживает её (реестр живёт в gossip между узлами).

Для локальных экспериментов без своего DNS:
- без прав администратора — сервис `*.localtest.me` (любой поддомен
  резолвится в 127.0.0.1): `seed_domain: "seed.trn.localtest.me"`;
- с правами администратора — строка `127.0.0.1 seed.trn.local` в
  `C:\Windows\System32\drivers\etc\hosts` (или `/etc/hosts`).

---

## 6. Конфигурация клиента

`configs/client.yaml` (локальная машина):

```yaml
boot_nodes:
  - "127.0.0.1:50051"
  - "127.0.0.1:50052"
  - "127.0.0.1:50053"
exit_country: ""     # пусто = любой доступный exit
```

Для удалённой сети:

```yaml
boot_nodes:
  - "seed.trn.network:50051"   # домен резолвится автоматически
```

Режимы запуска:

```bash
# интерактивно (ввод строк, ответы печатаются)
./trn-client --config=client.yaml

# одна отправка + ожидание ответа (скрипты, тесты, cron)
./trn-client --config=client.yaml --message "текст" --wait 10s
```

Клиент перебирает `boot_nodes` по порядку, пока один не ответит;
реестр обновляется перед каждой новой сессией (ключи узлов ротируются).

---

## 7. Устранение неполадок

| Симптом | Причина / решение |
|---|---|
| `seed resolve ... failed: no such host` | seed-домен не резолвится. Для локалки: hosts-запись или список `host:port` (см. B3) |
| `connection refused` при старте узла | соседние узлы ещё не запущены — узел повторит попытку каждые 10с, это не ошибка |
| `address already in use` | порт занят: поменяйте `listen`/`grpc_listen` (и seed-список у всех узлов) |
| `no exit nodes` у клиента | роли ещё не распределены (ждите ~15–20с после старта всех узлов) или не все узлы в сети |
| `not enough nodes: entries=0 ...` | не хватает узлов с ролью: подождите role guard (до 30с) или проверьте, что живы ≥3 узла |
| `[Exit] target address is not configured, dropping` | узел получил роль exit, но `exit_addr` пуст — задайте адрес |
| `TLS fingerprint mismatch ... (possible MitM)` | узел на адресе сменил сертификат (перезапуск с новым ID). Пин обновится сам, когда новая подписанная запись дойдёт по gossip'у (секунды). Если не обновляется — проверьте, не клонируете ли вы чужой узел на тот же адрес |
| `registration rejected: bad signature or key collision` | кто-то пытается выдать себя за узел с чужим ID — защита сработала. Легитимная ротация ключей принимается подписью старого ключа |
| Клиент долго коннектится, первый boot-node отваливается по таймауту | клиент идёт по списку `boot_nodes` дальше — нормальное поведение; уберите мёртвый адрес из списка |
| Ответ не приходит, в логах exit `no response from <target>` | целевой сервер (`exit_addr`) не ответил/недоступен — проверьте его отдельно (`Test-NetConnection target -Port port`) |

## 8. Полезные файлы

```
configs/node.yaml            узел 1/3 (локальная машина)
configs/node1.yaml           узел 2/3
configs/node2.yaml           узел 3/3
configs/client.yaml          клиент (локальная машина)
configs/standalone.yaml      одиночный узел на сервере с публичным IP
configs/standalone-join.yaml одиночный узел за NAT, вход в чужую сеть
trn_tls_<id>.crt/.key        TLS-идентичность узла (создаётся при старте)
```

Подробности протокола, безопасности и архитектуры — в [README.md](README.md).