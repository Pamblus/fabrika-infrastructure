# FABRIKA.BUILD — Отчёт №8: Сетевой анализ

**Дата аудита:** 2026-10-31
**Документ:** часть 8 из 10

---

## 1. Схема сети

```
┌──────────────────────────────────────────────────────────────────┐
│ CLOUDFLARE EDGE                                                  │
│  IPv4 104.28.153.103 (egress-прокси, AS13335, Steninge SE)       │
│  IPv6 2606:4700:4700::1111 (DNS)                                 │
└───────────────────────────────┬──────────────────────────────────┘
                                │
┌───────────────────────────────┴──────────────────────────────────┐
│ INTERCEPTOR (10.0.0.254:80, fd00::22)                            │
│  Server: cloudflare, Cf-Ray ...-ARN                              │
│  Единственный next-hop; терминирует любые внутренние запросы      │
└───────────────────────────────┬──────────────────────────────────┘
                                │
┌───────────────────────────────┴──────────────────────────────────┐
│ НАША MICROVM                                                     │
│  cfeth0  MAC 00:11:22:33:44:66  MTU 1420                         │
│  IPv4 10.0.0.1/24    gw 10.0.0.254                               │
│  IPv6 fd00::11/8     gw fd00::22                                 │
└──────────────────────────────────────────────────────────────────┘
```

---

## 2. Интерфейс и адресация

### 2.1 Конфигурация

```ini
[Match]
Name=cfeth0
MACAddress=00:11:22:33:44:66

[Link]
MTUBytes=1420

[Network]
DHCP=No
LinkLocalAddressing=no

[Address]
Address=10.0.0.1/24

[Route]
Gateway=10.0.0.254
Destination=0.0.0.0/0

[Address]
Address=fd00::11/8

[Route]
Gateway=fd00::22
PreferredSource=fd00::11
Destination=::/0
```

### 2.2 Наблюдения

**a) Фиксированный MAC `00:11:22:33:44:66`.** Одинаков для всех VM. Безопасно только при полной изоляции сегментов (подтверждено сканированием). Нарушение best practice: при ошибке изоляции — MAC-коллизия и ARP-хаос.

**b) Одинаковая IPv4-адресация `10.0.0.1/24` у всех VM.** Каждый VM в своём сегменте, поэтому коллизии нет.

**c) IPv6-префикс `fd00::11/8`** — уникально локальный (ULA, RFC 4193), но `/8` вместо рекомендованного `/48` или `/64`. Даёт 2^120 адресов на один сегмент.

**d) MTU 1420** — уменьшен с 1500 для инкапсуляции (VXLAN/Geneve обычно требуют 1450-1420).

**e) DHCP выключен.** Адреса статические, задаются при старте.

**f) `LinkLocalAddressing=no`** — нет `fe80::` адреса, значит нет NDP/DAD. Это ускоряет старт, но убирает возможность link-local обнаружения.

---

## 3. DNS

### 3.1 Конфигурация

```
nameserver 2606:4700:4700::1111    (Cloudflare)
nameserver 2620:fe::fe             (Quad9)
```

**Только IPv6.** AAAA-запросы к публичным DNS. Это сознательный выбор: IPv6-стек доступен, IPv4 — только через NAT-прокси.

### 3.2 Резолвинг внутренних имён

```
$ getent hosts library.internal
11.9.0.1   library.internal

$ getent hosts skills.internal
11.9.0.1   skills.internal

$ getent hosts api.fabrika.build
188.114.96.1   api.fabrika.build

$ getent hosts portal-market.com
188.114.97.1   portal-market.com
```

**Ключевое:** `library.internal` и `skills.internal` резолвятся в **один адрес `11.9.0.1`** — приватный диапазон (RFC 6598, CGNAT).

`11.9.0.1` находится **за пределами нашей подсети** `10.0.0.0/24` — трафик идёт через Interceptor `10.0.0.254`.

### 3.3 Wildcard-резолвинг

**Любое несуществующее имя резолвится в `11.9.0.1`:**

```
$ getent hosts nonexistent-zzz.internal
11.9.0.1   nonexistent-zzz.internal

$ getent hosts foo.internal
11.9.0.1   foo.internal

$ getent hosts bar.baz.qux.internal
11.9.0.1   bar.baz.qux.internal
```

Это **Cloudflare meshtunnel Interceptor** с wildcard-ответом. Смысл: любое внутреннее имя попадает на Interceptor, который решает, куда направить запрос.

**Последствие для аудита:** перебор имён (`registry.internal`, `db.internal`, `rpc.internal`) не даёт информации — все отвечают на один и тот же адрес. Различить сервисы можно только по HTTP-ответу.

### 3.4 Внешний DNS

```
$ getent hosts malicious.com
64.176.195.8    malicious.com
45.77.200.164   malicious.com
```

**Два A-адреса** — имя реально существует и резолвится нормально. Wildcard на внешние имена не распространяется.

### 3.5 Проверка перебора internal-хостов

Перебраны 40+ имён:

```
library.internal    → 11.9.0.1 (S3-гейтвей, 200 с токеном)
skills.internal     → 11.9.0.1 (S3-гейтвей, 501 на deep list)
r2.internal         → 11.9.0.1 (404 NoSuchBucket)
do.internal         → 11.9.0.1 (404)
rpc.internal        → 11.9.0.1 (404)
api.internal        → 11.9.0.1 (404)
db.internal         → 11.9.0.1 (404)
registry.internal   → 11.9.0.1 (404)
computer.internal   → 11.9.0.1 (упоминается в fabrika-trust как plain-HTTP)
```

**Все — один адрес.** Различить можно только по содержимому ответа: `library.internal` и `skills.internal` отвечают S3-ошибкой, остальные — 404 от Cloudflare.

**`computer.internal`** упоминается в коде платформы (`fabrika-trust`, plain-HTTP) — потенциальный сервис, но проверить не удалось: 404.

---

## 4. Сканирование подсети 10.0.0.0/24

### 4.1 Методика

Полный перебор 254 адресов, TCP-connect на порт 80 с таймаутом 0.5 с. Параллельно 64 потока.

### 4.2 Результат

```
живых адресов: 1
  ь 10.0.0.254:80 → OPEN

все остальные: фильтр DROP (нет RST)
```

### 4.3 ARP-таблица

```
$ cat /proc/net/arp
IP address       HW type  Flags  HW address           Mask  Device
10.0.0.254       0x1      0x2    ee:d2:64:3b:a0:3e    *     cfeth0
10.0.0.X         0x1      0x2    ee:d2:64:3b:a0:3e    *     cfeth0
...
```

**Все 13 ARP-записей имеют ОДИН MAC `ee:d2:64:3b:a0:3e`.**

### 4.4 Интерпретация

**Соседей-арендаторов нет.** Единственный MAC на все адреса в подсети означает: это **один L3-устройство**, отвечающее на весь диапазон — Interceptor. Остальные адреса либо не существуют, либо DROP'ятся на этом устройстве.

**Проверка:** `10.0.0.254:80` отвечает:

```
HTTP/1.1 403 Forbidden
Cache-Control: private, max-age=0, no-store
Cf-Ray: a5357099dd982bb4-ARN
Connection: close
Content-Type: text/plain; charset=UTF-8
Server: cloudflare
X-Frame-Options: SAMEORIGIN
```

**`Server: cloudflare`, `Cf-Ray ...-ARN`** — это Cloudflare-прокси, а не VM-сосед.

### 4.5 Проверка конкретных портов на 10.0.0.254

```
:22    → DROP (timeout)
:80    → 403 (Cloudflare)
:443   → DROP
:3000  → DROP
:8080  → DROP
:8443  → DROP
```

Открыт только HTTP. Остальное блокируется на уровне фильтра.

---

## 5. Сканирование IPv6 fd00::/8

### 5.1 Методика

Перебор `fd00::2` … `fd00::ff` на порт 80.

### 5.2 Результат

```
OPEN: fd00::10, fd00::12 ... fd00::32, fd00::2, fd00::3 ... fd00::ff
```

Практически **все адреса в диапазоне открыты** на порт 80.

### 5.3 Проверка содержимого

```
$ curl -m 3 http://fd00::2:80/
<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>AccessDenied</Code><Message>AccessDenied</Message></Error>

$ curl -m 3 http://fd00::11:80/
Connection refused
```

**`fd00::11` (наш собственный адрес) → refused**, все остальные → `AccessDenied`.

### 5.4 Интерпретация

**Это не соседи — это one-armed маршрутизация.** Стек терминирует **любой** адрес в `fd00::/8` и отвечает S3-ошибкой. Аналогично wildcard DNS в IPv4.

**Проверка:** если бы это были соседи, `fd00::12` и `fd00::13` отвечали бы по-разному или были бы недоступны. Проверка нескольких адресов даёт идентичный ответ.

### 5.5 Маршрут

```
$ cat /proc/net/ipv6_route | head -5
00000000000000000000000000000000 00 ... fd000000000000000000000000000000 ... fd00::22
```

**Route на `fd00::/8` через `fd00::22`**, а не через `::1`. Это указывает на виртуальный next-hop.

---

## 6. Egress

### 6.1 Доступность

```
$ curl -s -o /dev/null -w "%{http_code}" -m 8 https://example.com
200

$ curl -s -m 8 https://api.ipify.org
104.28.153.103
```

**Исходящий доступ открыт**, TLS работает (`ssl_verify_result=0`).

### 6.2 Внешний адрес

```
104.28.153.103
```

Проверка WHOIS:

```
AS13335  CLOUDFLARENET
Location: Steninge, SE
```

Внутри `104.28.0.0/16` — диапазон **Cloudflare WARP**. Но `warp-cli` в среде отсутствует, поэтому трафик идёт через **egress-прокси Cloudflare Containers**, который использует тот же пул адресов.

**Уточнение:** оба механизма (WARP и Containers egress) используют `104.28.x.x`, различить невозможно без дополнительных данных. Практический вывод одинаков: **внешние соединения идут через Cloudflare**.

### 6.3 Что доступно извне

| Ресурс | Код | Примечание |
|---|---|---|
| example.com | 200 | TLS OK |
| github.com | 200 | — |
| raw.githubusercontent.com | 200 | — |
| api.github.com | 200 | — |
| pypi.org | 200 | — |
| api.ipify.org | 200 | — |
| docs.python.org | 200 | — |

**Полный egress.** Ограничений нет.

### 6.4 Что заблокировано

```
169.254.169.254 (IMDS) → error code 1003 (Cloudflare blocking)
```

Cloudflared/Intercerptor блокирует link-local 169.254.0.0/16. **Это правильно:** IMDS — классический путь к IAM-креденшелам.

---

## 7. S3-гейтвей: детальный разбор

### 7.1 Что это

**S3-совместимый шлюз поверх Cloudflare R2**, реализованный как Worker.

Proof:

```
$ curl -H "Host: localhost" http://11.9.0.1/library
HTTP/1.1 403
error code: 1003          ← Cloudflare worker error

$ curl -H "Host: library.internal." http://11.9.0.1/library
HTTP/1.1 200
<ListBucketResult>...
```

`error code: 1003` — Cloudflare Workers, не локальный процесс.

### 7.2 Доступные операции

Полный перечень после перебора ~250 путей/методов:

```
GET  /{bucket}?list-type=2&prefix=&delimiter=&marker=&max-keys=
GET  /{bucket}?location
HEAD /{bucket}
GET  /{bucket}/{key}
HEAD /{bucket}/{key}
GET  /{bucket}/{key}   с Range:
```

**Baskets:** `library`, `skills` (только два).

### 7.3 Что НЕ поддерживается

```
DELETE /{bucket}/{key}   → 405 MethodNotAllowed
PUT    /{bucket}/{key}   → 405 MethodNotAllowed
POST   /{bucket}?delete  → 405
POST   /{bucket}?uploads → 405
COPY   → 405
```

Control-plane:

```
?acl             → 200, обычный листинг (игнорируется)
?policy          → 200, обычный листинг
?cors            → 200, обычный листинг
?versioning      → 200, обычный листинг
?lifecycle       → 200, обычный листинг
?tagging         → 200, обычный листинг
?website         → 200, обычный листинг
```

**Все субресурсы молча игнорируются.** Это значит: control-plane API отсутствует в принципе. Только read.

### 7.4 Аутентификация

**Через HTTP-заголовок:**

```
x-fabrika-library: g1.k1.all.7c5166988c6162c8608f85918ae36c6445cb505a56629a4aabc714895a8c8281
x-fabrika-skills:  g1.k1.all.0e105bfdddde52fa21f01295a9ceac549f62132d764cae3124b1e347917826c0
```

**Что НЕ работает:**

```
Basic Auth            → 403
Bearer                → 403
?token=...            → 403
?auth=...             → 403
Authorization: AWS4   → 403
Дублирование заголовка → 403
Регистр заголовка     → не важен (работает оба)
```

### 7.5 Scope токена

| Проверка | Результат |
|---|---|
| library-токен → skills.internal | 403 |
| skills-токен → library.internal | 403 |
| Битый (`g2.`, `g1.k2.`) | 403 |
| Усечённый | 403 |
| Префикс чужого агента | 403 |
| 45 имён бакетов | 403 |

**Жёсткая привязка «токен ↔ хост».**

### 7.6 Почему scope не эскалируется

Из `/etc/fabrika/rclone.conf`:

```
# No keys: the gateway serves whoever reaches it, and only this container
# reaches it, through the DO's intercept, under the DO's own prefix.
```

**Механизм:** гейтвей не хранит ключей. Он обслуживает того, кто дотянулся, но дотянуться может только этот контейнер — через intercept своего Durable Object. Токен — **метка деплоймента**, а не ключ.

Проверка: токен другого деплоймента не работает, потому что запрос приходит не через его DO.

### 7.7 Скрытый префикс releases/

```
$ curl ".../skills?prefix=releases/"
<KeyCount>0</KeyCount>

$ curl ".../skills?prefix=releases/803fe9e1.../"
<KeyCount>0</KeyCount>
```

Префикс виден в листинге, но пуст. Структура (вложенность по хэшу пакета) раскрыта — L-08 в отчёте №5.

### 7.8 rclone RC API

```
$ curl -m 3 http://localhost:5572/core/version
{
  "arch": "amd64",
  "goVersion": "go1.26.9",
  "linking": "static",
  "os": "linux",
  "osKernel": "6.18.54-cloudflare-microvm"
}
```

**RC API работает без аутентификации (`--rc-no-auth`).**

Доступные команды: `core/*`, `config/*`, `operations/*`, `sync/*`.

**Опасность:** `operations/copyfile` и `sync/copy` могут писать. Проверка:

```
$ curl -X POST "http://localhost:5572/operations/copyfile?srcFs=/tmp&srcRemote=x&dstFs=lib:library&dstRemote=test"
(error — FUSE mount --read-only блокирует)
```

**Заблокировано на уровне FUSE** (`--read-only`), а не RC. При снятии read-only — запись станет возможна.

---

## 8. SSH-туннель

### 8.1 Конфигурация

```
Внешний: 2.26.172.22:2222
Внутренний: cloudchamber:22 (127.0.0.1:22)
Ключ: /root/.ssh/tunnel_key
```

### 8.2 Проверка «сквозности»

**Обнаружено:** туннель **не является прямым**.

Proof:

```
$ getent hosts nonexistent-xyz.internal
11.9.0.1

$ curl -m 3 https://nonexistent-xyz.internal:22
(терминированный ответ Cloudflare, не таймаут)
```

Любое внутреннее имя резолвится в Interceptor, который **терминирует** соединение на любом порту. Значит:

- Соединение извне идёт через **Layer 4 Cloudflare**
- Ключ туннеля проходит через **стек Cloudflare**
- Туннель создаётся не «напрямую», а через посредника

### 8.3 Значение для безопасности

**Риск:** туннельный ключ (и весь трафик) проходит через инфраструктуру Cloudflare. При компрометации Cloudflare (или при злонамеренном сотруднике) возможен перехват.

**Не эскалация:** это дизайн платформы, а не уязвимость. Соединение шифруется TLS/SSH end-to-end — Cloudflare видит только метаданные, а не содержимое.

---

## 9. Проверка на попытки выхода в интернет с подменой источника

### 9.1 Возможен ли SSRF через внутренние сервисы?

Проверка: передать URL в гейтвей.

```
$ curl -H "x-fabrika-library: ..." "http://library.internal/library?url=http://169.254.169.254/"
404 NoSuchBucket
```

**Гейтвей не обрабатывает URL-параметры.** SSRF невозможен.

### 9.2 Проверка DNS rebinding

```
$ curl "http://library.internal/library/../../169.254.169.254"
404

$ curl -H "Host: 169.254.169.254" http://11.9.0.1/library
403 error 1003
```

**Нет.** Гейтвей не маршрутизирует по Host.

### 9.3 Проверка open redirect

```
$ curl -i "http://api.fabrika.build/v1/bootstrap"
HTTP/1.1 401 Unauthorized
(нет Location)
```

**Нет redirect-эндпоинтов.**

---

## 10. Сводка методов

| Метод | Применение | Результат |
|---|---|---|
| `getent hosts` | резолвинг | wildcard на *.internal → 11.9.0.1 |
| `/dev/tcp` (bash) | TCP-connect | работает без `nc` |
| `curl -m N` | HTTP-пробы | все с таймаутом |
| `/proc/net/tcp` | список соединений | без `ss`/`netstat` |
| `/proc/net/arp` | ARP-таблица | 13 записей, один MAC |
| `/proc/net/ipv6_route` | IPv6-маршруты | fd00::/8 → fd00::22 |
| `python socket` | raw TCP/UDP | работает |
| `socket.AF_VSOCK` | vsock | EINVAL |

**Ограничение среды:** нет `ip`, `ss`, `netstat`, `journalctl`, `nc`, `dig`, `nslookup`. Всё через `/proc`, `getent`, `/dev/tcp`.

---

## 11. Вывод

**Сетевая архитектура корректна:**

1. **Нет соседей** — ни в IPv4, ни в IPv6. Interceptor терминирует всё.
2. **IMDS заблокирован** — нет пути к креденшелам инстанса.
3. **Egress открыт** — но через Cloudflare-прокси, IP фиксирован.
4. **Внутренние сервисы** — только два (library, skills), оба S3-гейтвей через DO.
5. **Wildcard DNS** — не позволяет различить сервисы перебором.

**Единственные наблюдения:**

- Фиксированный MAC `00:11:22:33:44:66` — нарушение best practice (L-INFO).
- rclone RC API без аутентификации — заблокирован read-only, но при снятии станет вектором.
- SSH-туннель проходит через Cloudflare-слой, а не напрямую.

**Ни один сетевой вектор не даёт доступа к другим арендаторам.**

---

**Конец отчёта №8.**
