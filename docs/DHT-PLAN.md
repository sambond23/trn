# План DHT-модуля для TRN (Kademlia поверх существующего gossip)

> Статус: черновик плана (26.12.2026). Реализация не начата.

## 1. Зачем и что даёт

Сейчас сеть стартует с одного seed-адреса. DHT убирает единственную
точку отказа: узлы хранят записи реестра у себя, находят друг друга
через хеш-таблицу, а bootstrap-список становится «семечками» (5–10
доменов), а не сервером. Сеть живёт сама, даже если все seed-ы мертвы.

## 2. Что уже есть в TRN (используем)

| Компонент | Роль в DHT |
|---|---|
| `Registry` (узел-реестр) | Хранилище записей: ID, ключи, адрес, роль, LastSeen |
| `Gossip` (15 с, случайный пир) | Второй слой синка — DHT не заменяет, а дополняет |
| `Punch` (UDP hole punching) | NAT traversal для узлов за CGNAT |
| `Multicast discovery` | «Бесплатные» соседи в LAN |
| `SessionStore`, rate limiter |样板 для защиты от отравления |

## 3. Основные сущности

```
DHTNode (в каждом узле TRN):
  NodeID   uint32        // уже есть (nodeID)
  Addr     string        // udp-адрес (уже в реестре)
  Bucket   [K]Bucket     // routing table: K=20 ближайших по XOR-дистанции
  Records  map[uint32]*Record  // кэш найденных узлов (TTL)

Record (запись об узле):
  NodeID, Address, PublicKey, TlsFP, NodeType, LastSeen, Signature
```

**XOR-дистанция:** `d(a,b) = a XOR b`. Узел хранит ближайших соседей
по этой метрике — классика Kademlia.

## 4. Ключевые операции

### 4.1 Lookup (поиск узла по ID)
```
findNode(target):
  1. берём K ближайших из Bucket
  2. шлём FIND_NODE(target) параллельно α=3
  3. получив ответы — добавляем в Bucket, повторяем пока неclosest
  4. кэш результата в Records (TTL 10 мин)
```

### 4.2 Store (запись о себе)
```
publishSelf():
  1. target = self.nodeID
  2. storeNode(target, selfRecord) на K ближайших к target
  3. подпись ed25519 (как в текущем Registry — переиспользуем
     verifyRegistration)
```

### 4.3 Bootstrap (вход в сеть)
```
bootstrap():
  1. резолвим bootstrap-список (TRN_SEED_DOMAIN / вкомпилированные домены)
  2. для каждого: FIND_NODE(свой ID) → наполняем Bucket
  3. publishSelf()
  4. дальше — сами: каждый новый узел добавляет записи другим
```

### 4.4 Republish (поддержание)
```
каждые 5 мин: publishSelf() для записей с LastSeen старше TTL
каждые 30 сек: refresh Bucket (найти 1 случайного пира, STORE свои записи)
```

## 5. Защита от отравления (критично)

| Угроза | Мера |
|---|---|
| Фейковые записи об узлах | Подпись ed25519 (уже есть в Registry) |
| Eclipse-атака (окружить новый узел) | Bootstrap из N доменов + cross-check с gossip |
| Spam STORE | Rate limit: не более 1 STORE/10 с от одного IP (样板 handshakeLimiter) |
| Отравление Bucket | Вытеснение по LRU + проверка подписи перед вставкой |
| Sybil-узлы | Ограничение: 1 узел = 1 ID (подпись), лимит записей на Bucket |

## 6. Интеграция с существующим кодом

```
internal/dht/
  dht.go        // DHTNode: Bucket, Lookup, Store, Refresh
  message.go    // FIND_NODE / STORE / FIND_VALUE (+ protobuf)
  table.go      // routing table, XOR-дистанция, вытеснение
  cache.go      // Records TTL-кэш

// Точки подключения:
internal/node.go:  joinOnce() → bootstrap через DHT (если seed пуст)
internal/client.go: refreshRegistry() → DHT Lookup + gossip (параллельно)
internal/gossip.go: UpdatePeersFromRegistry() → DHT Records как источник пиров
```

**Протокол:** новые сообщения поверх текущего UDP-транспорта
(шифруются сессионным ключом) или отдельный gRPC-метод `DhtQuery`.
Предпочтительно UDP-пакеты — меньше superfície атаки, уже есть punch.

## 7. Этапы реализации (инкрементально)

| Этап | Что | Оценка |
|---|---|---|
| **0. План** | этот документ, обсуждение | — |
| **1. Каркас** | `dht/message.go` (FIND_NODE/STORE), `table.go` (Bucket, XOR), тесты | 1–2 дня |
| **2. Lookup** | `dht.go`: поиск, параллельные запросы α=3, кэш Records | 2–3 дня |
| **3. Bootstrap** | вход через bootstrap-список, publishSelf, refresh | 1–2 дня |
| **4. Интеграция** | node.go/client.go: DHT как источник реестра + gossip | 2–3 дня |
| **5. Защита** | rate limit, подпись, sybil-меры, тесты eclipse | 2–3 дня |
| **6. NAT** | punch-интеграция: DHT Lookup для узла за CGNAT | 1–2 дня |
| **7. Полировка** | метрики, логи, fallback на seed при мёртвом DHT | 1 день |

**Итого:** ~10–15 дней работы, но каждый этап автономен и тестируем
отдельно.

## 8. Что НЕ делаем (осознанно)

- ❌ Полный IPFS/libp2p — слишком тяжело для мобильного TRN;
- ❌ Блокчейн-имена (ENS) — отдельная экосистема, оверкилл;
- ❌ Заменять gossip полностью — DHT и gossip complementarны
  (DHT = «где искать», gossip = «что актуально»);
- ❌ DHT для данных пользователей — только служебные записи об узлах.

## 9. Вопросы к обсуждению

1. **Транспорт:** UDP-пакеты TRN (шифруются сессионным ключом) или
   отдельный gRPC? За UDP — меньше superfície, уже есть punch.
2. **Bootstrap-список:** куда девать домены? Вкомпилировать в публичные
   сборки (как `defaultSeedDomains`, но домены) или только через
   `TRN_SEED_DOMAIN`?
3. **K (размер Bucket):** 20 (классика) или меньше (мобильные ресурсы)?
   Предложение: K=20, α=3.
4. **Совместимость:** старый узел без DHT должен мочь работать с новым?
   Предложение: DHT опционален, узел без него — обычный participant
   (gossip как раньше).