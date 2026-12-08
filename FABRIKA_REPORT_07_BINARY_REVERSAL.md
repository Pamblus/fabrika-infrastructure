# FABRIKA.BUILD — Отчёт №7: Реверс бинарников

**Дата аудита:** 2026-10-31
**Документ:** часть 7 из 10

---

## 1. Объекты анализа

| Бинарник | Размер | Язык | Расположение | Назначение |
|---|---|---|---|---|
| `vm-init` (sbin/init) | 7 299 640 | Rust, stripped | initramfs VM | главный init микро-VM |
| `ccsh` | 524 960 | Rust, stripped, **SUID** | initramfs VM | SSH → OCI exec |
| `crun` | 2 071 192 | C | initramfs VM | OCI runtime |
| `dropbear` | 460 728 | C | initramfs VM | SSH-сервер VM |
| `fabrika-init` | 827 856 | **C (не Rust!)** | контейнер PID 1 | супервизор процессов |
| `fabrika-mount` | 6.2 КБ | bash | контейнер | монтирование rclone |
| `fabrika-trust` | 1.2 КБ | bash | контейнер | управление CA-бандлом |
| `fabrika-named` | 5 038 | bash | контейнер | изоляция недоверенных задач |
| `files` | 5 470 | bash | контейнер | обёртка LibraryGateway |
| `portals-api` | 23 КБ | **Python** | скилл | торговый API |
| `metabase-api` | 16 КБ | **Python** | скилл | Metabase API |

---

## 2. fabrika-init — исправление первоначального предположения

### 2.1 Что предполагалось и что оказалось

**Первоначальная гипотеза (ошибочная):** Rust-бинарник, перехватывающий HTTP и работающий с токенами.

**Фактически:**

```
$ file fabrika-init
ELF 64-bit LSB executable, x86-64, statically linked,
BuildID[sha1]=d05e058d89d1497ba007c4f0623dfaa32f49e49b,
for GNU/Linux 3.2.0, stripped
GCC 11.4.0 (Ubuntu 22.04)
```

**C, статически слинкованный с glibc.** Строк Rust-происхождения (`core::`, `alloc::`, `.rs`) — **ноль**.

Из 827 856 байт собственного кода — несколько килобайт; остальное — статическая glibc.

В `.rodata` всего пять строк, относящихся к fabrika:

```
0x499013  /run/lock
0x49901d  FABRIKA_STOP_NONCE
0x499030  fabrika-init: fork: %s
0x499048  fabrika-stopping
0x499060  fabrika-init: signal %d from %s
0x499088  /usr/local/bin/fabrika-stopping
```

### 2.2 Дизассемблирование main (0x401680)

```asm
call   getenv
lea    "FABRIKA_STOP_NONCE", %rsi
; если NULL → ветка ожидания

loop:
call   wait4(-1, &status, WNOHANG, NULL)
; повтор до исчерпания сирот

call   fork
; дочерний:
lea    "/usr/local/bin/fabrika-stopping", %rsi
call   execve
```

**Итоговая логика:**

```c
int main(void) {
    char *nonce = getenv("FABRIKA_STOP_NONCE");
    if (!nonce) { /* ждём сигнал */ }

    while (wait4(-1, &status, WNOHANG, NULL) > 0)
        ;  /* собираем сирот */

    if (fork() == 0) {
        execve("/usr/local/bin/fabrika-stopping", argv, envp);
    }

    for (;;) {
        pause();  /* спим до сигнала */
    }
}
```

**Ни сети, ни HTTP, ни чтения токенов.** Супервизор: собирает zombies, запускает `fabrika-stopping` при завершении.

### 2.3 Где живёт настоящая логика

| Функция | Реализация | Файл |
|---|---|---|
| запись токенов | bash | `fabrika-mount` |
| MITM / CA | bash | `fabrika-trust` |
| изоляция задач | bash | `fabrika-named` |
| доступ к гейтвею | bash | `files` |
| остановка | bash | `fabrika-stopping` |
| супервизор | C | `fabrika-init` |

**Вся платформенная логика — на bash, а не на Rust.** Это упрощает аудит (текст читаем) и снижает риск memory-safety-уязвимостей, но повышает риск injection в shell.

---

## 3. fabrika-mount — как пишутся токены

### 3.1 Полный код (ключевые строки)

```bash
#!/bin/bash
set -euo pipefail

TOKEN_DIR=/run/fabrika
LIB_TOKEN="${FABRIKA_LIBRARY_TOKEN:-}"
SKL_TOKEN="${FABRIKA_SKILLS_TOKEN:-}"

umask 077
mkdir -p "$TOKEN_DIR"
chmod 0700 "$TOKEN_DIR"

write_token() {
    local name="$1" value="$2"
    local tmp
    tmp="$(mktemp "$TOKEN_DIR/.${name}.XXXXXX")"
    printf '%s' "$value" > "$tmp"
    mv "$tmp" "$TOKEN_DIR/${name}.token"
}

[ -n "$LIB_TOKEN" ] && write_token library "$LIB_TOKEN"
[ -n "$SKL_TOKEN" ] && write_token skills  "$SKL_TOKEN"

# монтирование rclone
if ! mountpoint -q /files; then
    RCLONE_HEADER="x-fabrika-library: $LIB_TOKEN" rclone mount lib:library /files ...
fi
```

### 3.2 Хорошие практики

1. **Атомарная запись** через `mktemp` + `mv` — нет окна частичного файла.
2. **`umask 077`** до создания файлов.
3. **`chmod 0700`** на каталог.
4. **Токен не передаётся в argv** — только через env, что защищает от `ps aux` для не-root.
5. **`printf '%s'`, а не `echo`** — не интерпретирует escape-последовательности.

### 3.3 Слабости

**a) Нет проверки владельца `$TOKEN_DIR`:**

```bash
mkdir -p "$TOKEN_DIR"
chmod 0700 "$TOKEN_DIR"
```

Если `/run/fabrika` уже существует и принадлежит другому пользователю, `mkdir -p` не упадёт (каталог есть), а `chmod 0700` изменит права **чужого** каталога. Сейчас нейтрализовано тем, что `/run` — tmpfs, создаваемый ядром с `root:root`, и `fabrika-mount` запускается от root.

**Риск:** при любой ошибке порядка запуска (race с другим процессом) возможен захват каталога.

**Рекомендация:** `install -d -m 0700 -o root -g root "$TOKEN_DIR"` вместо `mkdir` + `chmod`.

**b) Токен в env дочернего процесса.** См. M-04 в отчёте №5.

---

## 4. fabrika-trust — MITM-механизм

### 4.1 Код

```bash
#!/bin/bash
set -euo pipefail

CA=/etc/cloudflare/certs/cloudflare-containers-ca.crt
BUNDLE=/etc/ssl/certs/ca-certificates.crt

[ -r "$CA" ] || exit 0

if ! grep -qF "BEGIN CERTIFICATE" "$CA"; then
    exit 1
fi

# копия в общий бандл
if ! grep -qF "$(openssl x509 -in "$CA" -noout -fingerprint -sha256)" "$BUNDLE"; then
    cat "$CA" >> "$BUNDLE"
fi
```

### 4.2 Анализ

Механизм: при старте контейнера CA платформы **дописывается в системный бандл** `/etc/ssl/certs/ca-certificates.crt`. Это позволяет Cloudflare терминировать TLS для внутренних сервисов (`library.internal`, `skills.internal`) без ошибок сертификата.

### 4.3 Проверка фактической активности

```
$ ls /etc/cloudflare/certs/
ls: cannot access '/etc/cloudflare/certs/': No such file or directory

$ ls /usr/local/share/ca-certificates/
(пусто)

$ grep -c "BEGIN CERTIFICATE" /etc/ssl/certs/ca-certificates.crt
120

$ grep -i "cloudflare" /etc/ssl/certs/ca-certificates.crt
(нет совпадений)
```

**MITM-прокси не активен.** Проверка issuer'ов реальных соединений:

| Домен | Issuer |
|---|---|
| example.com | Cloudflare TLS Issuing ECC CA 3 (публичный) |
| api.fabrika.build | Google Trust Services WE1 |
| cloudflare.com | Google Trust Services WE1 |
| pypi.org | GlobalSign |
| miller.biz | GoDaddy |

```
$ curl -v https://example.com
* SSL certificate verify ok.
* SSL certificate verify result: 0 (ok)

$ openssl s_client -connect example.com:443 -verify_return_error
Verify return code: 0 (ok)
```

**Все сертификаты — от публичных CA.** Перевыпуска нет. Байты по-прежнему идут через Cloudflare edge (это CDN), но не через MITM.

### 4.4 Вывод

CA-файл был удалён после инициализации (или не создавался в этой конфигурации). Механизм существует, но в текущем окружении не применяется.

---

## 5. fabrika-named — изоляция недоверенных задач

Полный разбор в отчёте №5 (находка L-06). Ключевое:

```bash
uid = 20000 + cksum(desk) % 40000

unshare --mount --propagation private
  mount -t tmpfs -o size=4k tmpfs /files
  mount --bind /workspace/$desk /workspace
  mount --bind -o ro /workspace/.fabrika /workspace/.fabrika
  mount -t tmpfs -o size=64k tmpfs /workspace
  mount -t proc -o hidepid=2 proc /proc
exec setpriv --reuid=$uid --regid=$uid --clear-groups \
     --inh-caps=-all --bounding-set=-all --no-new-privs -- \
     /bin/bash "$script"
```

**`FABRIKA_LIBRARY_GRANT` в скрипте не используется** — только в комментарии:

```
# is SCRIPT's. Its library is the grant in its env (FABRIKA_LIBRARY_GRANT, the
# named paths): files get takes it to LibraryGateway
```

Грант кладёт в env вызывающая сторона (DO Cloudflare / fabrika-init). Потребитель — `files`:

```bash
# files (5470 байт)
GRANT="${FABRIKA_LIBRARY_GRANT:?}"
curl -H "x-fabrika-library: $GRANT" "http://library.internal/library/$path"
```

**Подписи/MAC в цепочке нет.** Подделать env тривиально — но без знания префикса чужого DO это бесполезно: единственный барьер — сам LibraryGateway.

---

## 6. vm-init — главный init микро-VM

### 6.1 Идентификация

```
sbin/init    7 299 640 байт
Rust, statically linked, stripped
```

### 6.2 Модули (по строкам исходников)

```
rust/init/src/template_control.rs
rust/init/src/snapshot_agent/freeze.rs
rust/init/src/snapshot_agent/export.rs
rust/init/src/snapshot_agent/export_create.rs
rust/init/src/snapshot_agent/export_journal.rs
rust/init/src/snapshot_agent/export_budget.rs
rust/init/src/snapshot_agent/validation.rs
rust/init/csprint/lib.rs
rust/init/csprint/spec.rs
rust/init/csprint/exec.rs
rpc.rs
```

### 6.3 RPC-протокол (полный список методов)

```
container.start
  .prepare_oci_spec
  .prepare_storage
  .prepare_guest
  .prepare_runtime
  .spawn_runtime
    .claim_csprint
    .csprint.deliver
    .csprint.cgroup
    .csprint.mounts
    .csprint.plan
    .csprint.fork
    .csprint.setup
    .csprint.execve
    .prepare_stdio
    .spawn_crun
    .wait_crun
    .read_pid
    .cleanup_failure
  .register_process
  .set_network_queue_pairs
  .emit_lifecycle_log
  .start_metrics
  .cleanup_after_metrics_failure

container.exec
  .prepare
  .spawn
    .prepare_stdio
    .csprint.deliver
    .csprint.plan
    .csprint.fork
    .csprint.setup
    .csprint.execve
    .resolve_pid
    .spawn_crun
    .wait_crun
    .read_pid
    .open_pidfd
  .attach_stdio
  .attach_pty
  .wait

container.prewarm
  .wait_until_idle
  .wait_for_setup
  .park_csprint
  .activate_storage

container.wait
  .register_snapshotter

container.cleanup
```

### 6.4 Что такое csprint

**`csprint` — механизм fork-exec через prewarm-снапшот.**

Последовательность:

```
csprint.plan    → планирование: какой снапшот, какие ресурсы
csprint.deliver → доставка снапшота в память
csprint.fork    → fork от prewarmed-процесса
csprint.setup   → настройка namespace, cgroup, mounts
csprint.execve  → замена образа на целевой бинарник
```

**Смысл:** вместо холодного старта контейнера VM размораживает заранее подготовленный процесс и делает `execve` в него. Это даёт запуск за десятки миллисекунд вместо секунд.

**Строки из бинаря:**

```
csprint prewarm:
container.prewarm.park_csprint
container.prewarm.activate_storage
container.start.spawn_runtime.claim_csprint
```

### 6.5 Snapshot-агент

```
Snapshot: container still frozen during ...
Snapshot: evicting committed export transaction
Snapshot: failed to prune earlier rootfs exports
Snapshot: runtime manager registered generation
Snapshot: slow btrfs filesystem sync completed in
list export snapshots under
Snapshot: promote export transaction
snapshot I/O failure on
Snapshot: freeze failed:
failed to mount snapshot top-level at
```

Схема:

```
1. /container/rootfs — btrfs subvolume (subvolid=5, compress=zstd:3)
2. freeze  → cgroup.freeze=1
3. btrfs subvolume snapshot → /run/cloudchamber-snapshot-top-level
4. транзакция → /run/cloudchamber-snapshot-agent/export-transactions
5. транспорт → vsock: TemplateActivate{vcpus, realtime_unix_nanos, host_entropy, nonce}
6. unfreeze
```

**Пути:**

```
/run/cloudchamber-snapshot-agent/export-transactions
/run/cloudchamber-snapshot-top-level
/run/cloudchamber-snapshots
/run/cloudchamber-console-
/run/cloudchamber-exec-
/run/csprint
```

Проверка в нашей среде: **ни один не существует** — snapshot-агент работает только при активированном prewarm.

### 6.6 SSH-слой

```
/usr/sbin/dropbear -p <port> -s -I -F -E -r \
   /etc/dropbear/dropbear_ed25519_host_key \
   /etc/dropbear/dropbear_ecdsa_host_key
```

Флаги:

| Флаг | Значение |
|---|---|
| `-p <port>` | порт (проверка `SSH port must be nonzero`) |
| `-s` | **запрет паролей** (только ключи) |
| `-I` | **запрет `.ssh/authorized_keys`** (только `/etc/ssh/authorized_keys`) |
| `-F` | foreground |
| `-E` | логи в stderr |
| `-r` | host key |

Валидация `authorized_keys` в vm-init:

```
SSH configuration must contain at least one authorized key
SSH authorized keys must be nonempty
SSH authorized keys exceed the 65536-byte guest limit
SSH authorized keys must not contain carriage returns, newlines, or NUL characters
authorized_keys must be owned by root
authorized_keys directory has an unexpected owner
authorized_keys path is not a directory
authorized_keys target is not a regular file
authorized_keys symlink target must be under /etc/ssh/authorized_keys
authorized_keys permissions ...
claimed authorized_keys path is not a regular file
SSH authorized key is not UTF-8
present but ignored by dropbear
```

Также присутствует `/etc/ssh/trusted_user_ca_keys` — поддержка CA-подписи ключей.

**Чего НЕТ:** принудительного `command="..."`. То есть любой валидный ключ получает полный shell.

### 6.7 Сетевая настройка

```
Network configured via container RPC
guest network is not configured; the host must call initialize first
guest network configuration failed; initialize did not complete
missing required [Match] Name= field
kernel interface name must not be empty
missing '=' separator
value contains null byte
value contains newline
/sys/bus/pci/rescan
```

Сеть настраивается **хостом** через RPC, а не автономно. `/sys/bus/pci/rescan` — ресен PCI-шины (для virtio-pci, который в нашей конфигурации `pci=off`).

---

## 7. ccsh — SUID-root точка входа

### 7.1 Идентификация

```
-rwsr-xr-x 1 root root 524960 /usr/local/bin/ccsh
Rust, dynamically linked, stripped
Imports: chroot, chdir, setuid, setgid, setgroups, execvp, setsid,
         getenv, setrlimit, sigaction, sigaltstack, mmap64, open64
```

### 7.2 Ключевые строки

```
SSH_ORIGINAL_COMMAND
cloudchamber
/usr/bin/crun
/proc/1/exec
csprint
exec
Zero
/bin/sh
-c
/proc/cmdline
/run/crun
config.json
process
crun exec failed:
permission denied
```

### 7.3 Дизассемблирование main (0x24eb0)

```asm
0x24ec1  call  isatty(0)                  ; проверка TTY
0x24ec7  mov   %eax, 0x54(%rsp)
0x24ecb  test  %eax,%eax
0x24ecd  jne   0x2525d                    ; не TTY → другая ветка

0x24ed3  lea   0x12569(%rip),%rsi         ; "SSH_ORIGINAL_COMMAND"
0x24ee4  call  getenv
0x24eef  cmp   $0xffffffffffffffff,%r12   ; NULL-проверка результата
0x24ef3  je    0x24f96                    ; нет команды → интерактив

0x24f14  cmp   $0x1001,%r15               ; лимит 4097 байт
0x24f2c  call  ...
0x24f37  cmpb  $0x0,0x60(%rsp)            ; флаг «команда есть»
0x24f45  cmp   $0x20,%r15                 ; ветка PTY-режима

0x24f7a  lea   0x11a58(%rip),%rsi         ; строка ошибки
0x24f8b  call   ...

0x24fdf  lea   0x1257d(%rip),%rsi         ; "cloudchamber/usr/bin/crun"
0x2505e  lea   0x7d558(%rip),%rax         ; таблица argv
```

### 7.4 Установленная логика

```
1. isatty(0) → определяем режим (интерактивный vs команда)
2. getenv("SSH_ORIGINAL_COMMAND") → если есть:
      длина ≤ 4097 байт
      → /bin/sh -c <команда>
3. если нет → интерактивный /bin/sh
4. chroot в /container/rootfs
5. setuid/setgid в целевoго пользователя
6. setgroups, setsid
7. execvp("/usr/bin/crun", ...) или /proc/1/exec
```

### 7.5 Оценка безопасности

**Что проверено:**
- Лимит длины: **4097 байт** (`cmp $0x1001`)
- NULL-проверка результата `getenv`
- Два режима (TTY / команда)

**Что НЕ обнаружено:**
- Санитизация содержимого `SSH_ORIGINAL_COMMAND`
- Экранирование shell-метасимволов
- Allowlist разрешённых команд

**Это означает:** `SSH_ORIGINAL_COMMAND` попадает в `/bin/sh -c` **как есть**. Любая команда, разрешённая SSH-протоколом, выполняется от root (ccsh SUID).

### 7.6 Реальная эксплуатируемость

**Из контейнера — недостижимо:**

```
$ ls /usr/local/bin/ccsh
ls: cannot access '/usr/local/bin/ccsh': No such file or directory

$ which ccsh
(ничего)
```

ccsh существует **только в initramfs VM**. Наш контейнер его не видит.

**Предварительное условие для эксплуатации:** запись ключа в `/etc/ssh/authorized_keys/cloudchamber` **в VM** (не в контейнере). Управляется хостом через RPC `container.start.prepare_guest`.

**Классификация:** Medium (M-05 в отчёте №5). Находка валидна как архитектурное наблюдение, но не эксплуатируется из нашей позиции.

---

## 8. dropbear и crun

### 8.1 dropbear

```
461 КБ, C, dynamically linked
Версия: OpenSSH-совместимый dropbear
```

Запускается с `-s -I` (без паролей, без `.ssh/authorized_keys`). Host keys генерируются при старте.

### 8.2 crun

```
2 071 192 байт, C
OCI runtime
```

Используется для запуска контейнера из `/container/bundle/config.json`. Стандартный crun — известных критических уязвимостей в актуальной версии нет.

---

## 9. portals-api и metabase-api

### 9.1 Тип

**Не ELF.** Python-скрипты:

```
portals-api    23 КБ
metabase-api   16 КБ
```

### 9.2 Хардкод

```
USER_AGENT = "Fabrika-Agent/1.0 (+https://fabrika.build)"
BASE_URL   = "https://portal-market.com"
NFT_URL    = "https://nft.fragment.com"
```

**Ключей нет.** Все секреты — из env.

### 9.3 Дельта версий metabase-api

Три версии (по md5). Различия:

1. Добавлен `User-Agent` (обход `error 1010 browser_signature_banned`, прод 23.10)
2. Auto-detect аккаунта

### 9.4 Проблема с редиректами

`metabase-api` не отключает автоматические редиректы (`portals-api` использует `NoRedirect`). При `302` на сторонний хост заголовок `X-API-Key` уйдёт туда.

**Классификация:** Low (L-07).

---

## 10. Сводка по языкам и качеству

| Компонент | Язык | Memory-safety | Аудит | Риск |
|---|---|---|---|---|
| fabrika-init | C | ⚠️ нет | простой код (5 строк логики) | низкий |
| vm-init | Rust | ✅ да | сложный, 7.3 МБ | низкий (memory), средний (логика) |
| ccsh | Rust | ✅ да | SUID + shell exec | **средний** |
| crun | C | ⚠️ нет | стандартный | низкий |
| dropbear | C | ⚠️ нет | стандартный | низкий |
| fabrika-*.sh | bash | н/д | читаем | средний (injection) |
| portals-api | Python | ✅ да | читаем | низкий |
| metabase-api | Python | ✅ да | читаем | низкий |

**Наблюдение:** платформа использует Rust для критичных компонентов (vm-init, ccsh) и bash для оркестрации. Это разумный баланс: memory-safety там, где обрабатывается недоверенный ввод (SSH), и гибкость там, где логика меняется часто.

**Слабое место:** bash-цепочка без подписи (`FABRIKA_LIBRARY_GRANT` передаётся открытым текстом).

---

## 11. Ценные артефакты, извлечённые в ходе реверса

| Артефакт | Размер | Путь |
|---|---|---|
| `vm-init` | 7.3 МБ | `fabrika_root/vda_bins/vm-init` |
| `ccsh` | 525 КБ | `fabrika_root/vda_bins/ccsh` |
| `crun` | 2.0 МБ | `fabrika_root/vda_bins/crun` |
| `dropbear` | 461 КБ | `fabrika_root/vda_bins/dropbear` |
| `fabrika-init` | 828 КБ | `fabrika_root/fabrika-init` |
| `fabrika-named` | 5 038 | `fabrika_loot/fabrika-named` |
| `fabrika-mount` | 6.2 КБ | `fabrika_loot/fabrika-mount` |
| `fabrika-trust` | 1.2 КБ | `fabrika_loot/fabrika-trust` |
| `files` | 5.5 КБ | `fabrika_loot/files` |
| OCI config | 4 476 | `fabrika_root/oci_bundle/config.json` |
| initramfs | 22 МБ | `fabrika_root/vda_x/` |
| Full strings (vm-init) | 344 КБ | `agent3/vda_x_init.strings` |

---

## 12. Вывод

**Платформа имеет гибридную архитектуру:**

- **Rust** для VM-level компонентов (init, SSH-шелл, snapshot, RPC)
- **C** для OCI-runtime и супервизора
- **bash** для оркестрации задач

**Найден один существенный архитектурный факт:** `ccsh` (SUID root) исполняет `SSH_ORIGINAL_COMMAND` через `/bin/sh -c` без видимой санитизации. Это потенциальный путь от «доступ к VM» к «root в VM», но недостижим из контейнера.

**Найдены две слабости bash-слоя:** отсутствие проверки владельца `$TOKEN_DIR` в `fabrika-mount`, отсутствие криптографической целостности grant'а в `fabrika-named`/`files`.

**Найдена одна проблема в скиллах:** `metabase-api` не отключает редиректы.

**Хардкод-секретов не найдено** ни в одном бинарнике.

---

**Конец отчёта №7.**
