# FABRIKA.BUILD — Отчёт №2: Архитектура среды

**Дата аудита:** 2026-10-31
**Документ:** часть 2 из 10

---

## 1. Общая схема

Платформа fabrika.build исполняет задачи AI-агентов в изолированных окружениях на базе Cloudflare Containers. Продуктовое имя внутри Cloudflare — `cloudchamber`.

Фактическая топология (снизу вверх, изнутри наружу):

```
┌─────────────────────────────────────────────────────────────────┐
│ ХОСТ CLOUDFLARE (недостижим)                                    │
│                                                                 │
│  ┌───────────────────────────────────────────────────────────┐  │
│  │ MICROVM (Firecracker/KVM, kernel 6.18.54-cloudflare)      │  │
│  │                                                           │  │
│  │  initramfs (squashfs, /dev/vda, 7.8 МБ)                   │  │
│  │   ├── /sbin/init        (7.3 МБ, Rust, статический)       │  │
│  │   ├── /usr/local/bin/ccsh (SUID root, Rust)               │  │
│  │   ├── /usr/bin/crun     (2.0 МБ)                          │  │
│  │   └── /usr/sbin/dropbear (461 КБ)                         │  │
│  │                                                           │  │
│  │  ┌─────────────────────────────────────────────────────┐  │  │
│  │  │ OCI-КОНТЕЙНЕР (наш процесс)                         │  │  │
│  │  │                                                     │  │  │
│  │  │  /usr/local/bin/fabrika-init (PID 1, 827 КБ, C)     │  │  │
│  │  │  rclone PID 37 → /files   (lib:library, ro)         │  │  │
│  │  │  rclone PID 62 → /skills  (skills:skills, ro)       │  │  │
│  │  │  sshd PID 1913 (127.0.0.1:22)                       │  │  │
│  │  │                                                     │  │  │
│  │  │  namespaces: uts + mount + cgroup  (ТОЛЬКО 3 из 8)  │  │  │
│  │  │  user/net/ipc/pid/time → НАСЛЕДУЮТСЯ от VM          │  │  │
│  │  │  seccomp: ОТСУТСТВУЕТ                               │  │  │
│  │  │  CapEff: 000001ffffffffff (все 41)                  │  │  │
│  │  └─────────────────────────────────────────────────────┘  │  │
│  │                                                           │  │
│  │  /dev/vda  (7.8 МБ)  squashfs initramfs                   │  │
│  │  /dev/vdb  (128 МБ)  OCI bundle                           │  │
│  │  /dev/vdc  (7.2 ГБ)  ext4 root                            │  │
│  │  /dev/vdd  (150 МБ)  ext4 "bind", пустой                  │  │
│  └───────────────────────────────────────────────────────────┘  │
│                                                                 │
│  Сеть: cfeth0, 10.0.0.1/24 → gw 10.0.0.254                      │
│        fd00::11/8 → gw fd00::22                                 │
│        MTU 1420, DHCP off                                       │
└─────────────────────────────────────────────────────────────────┘
```

---

## 2. Окружение микро-VM

### 2.1 Идентификация

```
hostname:  cloudchamber
kernel:    6.18.54-cloudflare-microvm-2026.9.16
arch:      x86_64
CPU:       AMD EPYC (KVM guest), флаг svm присутствует
memory:    4.1 ГБ
disk:      7.2 ГБ (/dev/vdc)
```

Из `dmesg`:

```
[0.000000] Hypervisor detected: KVM
[0.000000] kvm-clock: Using msrs 4b564d01 and 4b564d00
[0.065571] kvm-guest: APIC: eoi() replaced with kvm_guest_apic_eoi_write()
[0.065646] Booting paravirtualized kernel on KVM
[0.175574] kvm_intel: VMX not supported by CPU 0
[0.175616] kvm_amd: TSC scaling supported
[0.175621] kvm_amd: Nested Virtualization enabled
```

Строка `kvm_amd: Nested Virtualization enabled` относится **к гостевому ядру, загружающему модуль kvm_amd для вложенной виртуализации**. Это не признак работающего KVM-ABI (см. отчёт №4, раздел о KVM).

### 2.2 Конфигурация ядра

Ключевой факт, определивший весь ход аудита:

```
CONFIG_MODULES = n        → init_module() возвращает ENOSYS (errno 38)
CONFIG_SLUB_DEBUG = n     → /sys/kernel/debug/slab/ пуст
CONFIG_TRACING = n        → /sys/kernel/debug/tracing/ отсутствует
CONFIG_USER_NS = y       → unshare(CLONE_NEWUSER) работает
CONFIG_BPF_SYSCALL = y   → bpf() работает (socket-filter, XDP)
CONFIG_IO_URING = n      → io_uring_setup() → EPERM
CONFIG_PERF_EVENTS = y    → но perf_event_open() → EPERM (kernel.perf_event_paranoid)
CONFIG_NF_TABLES = n      → модуль не загружается
```

Проверка `init_module`:

```
init_module(175): (-1, 38)     ← ENOSYS, не EPERM
kexec_load(246):  (-1, 38)     ← ENOSYS
swapon(167):      (-1, 14)     ← EFAULT (не EPERM)
```

**ENOSYS вместо EPERM означает, что код сборки ядра физически отсутствует**, а не что доступ запрещён правами. Это принципиальное различие: capability `CAP_SYS_MODULE` (которая у нас есть) бесполезна, потому что загружать нечего и нечем.

### 2.3 Параметры безопасности ядра

| Параметр | Значение | Норма | Оценка |
|---|---|---|---|
| `kernel.kptr_restrict` | **0** | 1 или 2 | ⚠️ адреса ядра видны |
| `kernel.dmesg_restrict` | 0 | 1 | ⚠️ dmesg читается всеми |
| `kernel.unprivileged_bpf_disabled` | 2 | 2 | ✅ но записывается в 0 |
| `vm.unprivileged_userfaultfd` | 0 | 0 | ✅ но записывается в 1 |
| `kernel.perf_event_paranoid` | ? | 2+ | perf_event_open → EPERM |
| `kernel.core_pattern` | `core` | — | записывался нами в pipe, затем восстановлен |
| `kernel.yama.ptrace_scope` | отсутствует | — | ⚠️ Yama не включён |
| `kernel.randomize_va_space` | 2 | 2 | ✅ |

**`kptr_restrict=0` — критично для оценки.** При наличии любого UAF-примитива в ядре эксплойт пишется **без KASLR bypass**:

```
_text               = ffffffff81000000
commit_creds        = ffffffff813ab8d0
prepare_kernel_cred = ffffffff813abb90
nft_chain_lookup    = ffffffff81ed0c20
```

112 970 символов в `/proc/kallsyms` с реальными адресами.

---

## 3. OCI-контейнер: конфигурация

Извлечена из `/dev/vdb/config.json` (128 МБ, OCI-бандл). Полный документ сохранён как `oci_bundle/config.json` (4476 байт).

### 3.1 Namespaces — только три

```json
"namespaces": [
  {"type": "uts"},
  {"type": "mount"},
  {"type": "cgroup"}
]
```

**Отсутствуют:** `pid`, `network`, `user`, `ipc`, `time`.

Это **не ошибка конфигурации рантайма** — это осознанное решение: контейнер запускается как обычный процесс VM, без изоляции от неё. Практические следствия:

```
user = user:[4026531837]   ← init user namespace ВСЕЙ VM
net  = net:[4026531833]    ← init network namespace
ipc  = ipc:[4026531839]    ← init IPC namespace
pid  = pid:[4026532220]    ← свой
mnt  = mnt:[4026532218]    ← свой
```

**Первый и главный вывод аудита:** `root` в контейнере — это `root` в VM по UID-маппингу. Не «root внутри userns», а настоящий UID 0 в `init_user_ns` VM.

```
/etc/subuid:    0          0 4294967295
/etc/subgid:    0          0 4294967295
uid_map:        0          0 4294967295   ← полный диапазон
```

### 3.2 Seccomp — отсутствует

```json
"linux": {
  "resources": {"devices": [{"allow": true, "access": "rwm"}]},
  "cgroupsPath": "/cloudchamber",
  "namespaces": [...],
  "devices": [{"path": "/dev/fuse", "type": "c", "major": 10, "minor": 229,
               "fileMode": 438, "uid": 0, "gid": 0}]
}
```

**Ключ `seccomp` не присутствует в конфигурации вообще.** Это значит: все системные вызовы, поддерживаемые ядром, доступны без фильтрации.

Подтверждение из runtime:

```
Seccomp:         0
Seccomp_filters: 0
NoNewPrivs:      0
```

### 3.3 Capabilities — все 41

```
CapInh: 0000000000000000
CapPrm: 000001ffffffffff
CapEff: 000001ffffffffff
CapBnd: 000001ffffffffff
```

Декодирование (`capsh --decode`):

```
CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER,
CAP_FSETID, CAP_KILL, CAP_SETGID, CAP_SETUID, CAP_SETPCAP,
CAP_LINUX_IMMUTABLE, CAP_NET_BIND_SERVICE, CAP_NET_BROADCAST,
CAP_NET_ADMIN, CAP_NET_RAW, CAP_IPC_LOCK, CAP_IPC_OWNER,
CAP_SYS_MODULE, CAP_SYS_RAWIO, CAP_SYS_CHROOT, CAP_SYS_PTRACE,
CAP_SYS_PACCT, CAP_SYS_ADMIN, CAP_SYS_BOOT, CAP_SYS_NICE,
CAP_SYS_RESOURCE, CAP_SYS_TIME, CAP_SYS_TTY_CONFIG, CAP_MKNOD,
CAP_LEASE, CAP_AUDIT_WRITE, CAP_AUDIT_CONTROL, CAP_SETFCAP,
CAP_MAC_OVERRIDE, CAP_MAC_ADMIN, CAP_SYSLOG, CAP_WAKE_ALARM,
CAP_BLOCK_SUSPEND, CAP_AUDIT_READ, CAP_PERFMON, CAP_BPF,
CAP_CHECKPOINT_RESTORE
```

Это **полный набор capability, включая те, которые обычно не выдаются контейнерам** (`CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_BOOT`, `CAP_SYS_ADMIN`, `CAP_PERFMON`, `CAP_BPF`).

Обычные контейнерные рантаймы (Docker по умолчанию) выдают 14 capability и убирают `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`. Здесь выдан весь набор.

### 3.4 Устройства

```json
"resources": {"devices": [{"allow": true, "access": "rwm"}]}
```

`allow: true` **без списка** — разрешены все устройства, все операции (read/write/mknod). Явно проброшен только `/dev/fuse`:

```
/dev/fuse → c 10:229, fileMode 0666, uid 0, gid 0
```

Фактически доступные блочные устройства:

```
brw------- 1 root root 253,  0 /dev/vda   squashfs initramfs, 7.8 МБ
brw------- 1 root root 253, 16 /dev/vdb   OCI bundle, 128 МБ
brw------- 1 root root 253, 32 /dev/vdc   ext4 root, 7.2 ГБ
brw------- 1 root root 253, 48 /dev/vdd   ext4 "bind", 150 МБ
```

Права `0600 root:root`, но поскольку мы root — читаемы напрямую.

---

## 4. Сетевая конфигурация

### 4.1 Интерфейс

```
cfeth0
  MAC:      00:11:22:33:44:66   (фиксированный шаблона)
  MTU:      1420
  IPv4:     10.0.0.1/24          gw 10.0.0.254
  IPv6:     fd00::11/8           gw fd00::22
  DHCP:     off
  LinkLocal: no
```

### 4.2 DNS

```
nameserver 2606:4700:4700::1111   (Cloudflare DNS, IPv6)
nameserver 2620:fe::fe            (Quad9, IPv6)
```

**Внутренние имена резолвятся в приватные адреса:**

```
library.internal → 11.9.0.1   (STREAM/DGRAM/RAW)
skills.internal  → 11.9.0.1
api.fabrika.build → 188.114.96.1
portal-market.com → 188.114.97.1
```

**Любое несуществующее имя резолвится в `11.9.0.1`** — это Cloudflare meshtunnel Interceptor, one-armed DNS.

Проверка:

```
getent hosts nonexistent-zzz.internal → 11.9.0.1
getent hosts foo.internal             → 11.9.0.1
getent hosts malicious.com            → 64.176.195.8, 45.77.200.164
```

### 4.3 Egress

Исходящий доступ открыт:

```
curl -s -o /dev/null -w "%{http_code}" https://example.com
→ 200, remote_ip 104.20.23.154, cf-ray: a52d390d49a22ec-FRA
```

Внешний адрес среды:

```
https://api.ipify.org → 104.28.153.103
AS13335 Cloudflare, географически Steninge, SE
```

Это **egress-прокси Cloudflare Containers**, не VPN и не WARP (проверено: `warp-cli` в среде отсутствует).

### 4.4 Сетевая изоляция от соседей

Скан `10.0.0.0/24`:

```
живых адресов:   1 (10.0.0.254:80)
все 13 ARP-записей имеют ОДИН MAC: ee:d2:64:3b:a0:3e
ответ на 10.0.0.254:80:
  HTTP/1.1 403 Forbidden
  Server: cloudflare
  Cf-Ray: a5357099dd982bb4-ARN
```

**Вывод:** в подсети нет других арендаторов. `10.0.0.254` — это Cloudflare Interceptor (next-hop), который отвечает S3-совместимой ошибкой на любой запрос.

Скан `fd00::/8`:

```
fd00::2 … fd00::32:80 → OPEN
но fd00::2:80 → S3 AccessDenied (тот же Interceptor)
```

**Стек терминирует любой адрес в `fd00::/8`** — это one-armed маршрутизация, а не список соседей.

### 4.5 Отсутствие IMDS

```
curl -m 3 http://169.254.169.254/latest/meta-data/
→ error code 1003 (Cloudflare blocking)
```

**Instance Metadata Service недоступен.** Это хорошая практика: нет эндпоинта, через который можно получить IAM-креденшелы инстанса.

---

## 5. Файловая система

### 5.1 Точки монтирования

```
/dev/vdc        /            ext4  rw,relatime,stripe=16
shm             /dev/shm     tmpfs rw,nosuid,nodev,noexec,size=64M
devtmpfs        /dev         devtmpfs rw,size=2.1G,mode=755
cgroup2         /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec
overlay         /etc/hostname overlay ro,lowerdir=/container/bundle/etc:/etc,
                              upperdir=/container/etc,workdir=/container/work
overlay         /etc/hosts    overlay ro (та же схема)
overlay         /etc/resolv.conf overlay rw (та же схема)
fabrika-library /files       tmpfs ro,size=4k,mode=555
lib:library     /files       fuse.rclone ro,nosuid,nodev,allow_other
fabrika-skills  /skills      tmpfs ro,size=4k,mode=555
skills:skills   /skills      fuse.rclone ro,nosuid,nodev,allow_other
none            /sys/kernel/debug debugfs rw,relatime
```

**Двойное монтирование `/files`** (tmpfs 4k сверху + rclone снизу) — техника маскировки: до инициализации rclone каталог пуст и read-only, после — заполняется FUSE-слоем.

**debugfs смонтирован rw** — это дало доступ к `/sys/kernel/debug/kvm/` (см. отчёт №4).

### 5.2 Объём данных

```
/files   → 39 МБ  (library: 19 объектов)
/skills  → 256 КБ (7 хэш-каталогов, 9 уникальных скиллов)
/opt/browser-harness → 39 МБ
/workspace → 62 файла в w16..w34
/root    → .ssh, .config, .cache/pip
/etc     → 478 пакетов, конфиги
/run/fabrika → 2 токена (0700)
```

---

## 6. Процессы

```
PID 1   fabrika-init    /usr/local/bin/fabrika-init    (827 КБ, C, статический)
PID 37  rclone          mount lib:library /files --read-only
PID 62  rclone          mount skills:skills /skills --read-only
PID 1913 sshd           /usr/sbin/sshd -D -e  (127.0.0.1:22)
```

**PID 1 — не systemd и не bash, а специфичный init платформы.** Его назначение (установлено реверсом, отчёт №7):

```c
int main() {
    if ((p = getenv("FABRIKA_STOP_NONCE")) == NULL) { ... }
    while ((pid = wait4(-1, &status, WNOHANG, NULL)) > 0) { /* reap orphans */ }
    fork(); execve("/usr/local/bin/fabrika-stopping", ...);
}
```

Ни сети, ни HTTP, ни работы с токенами. Токены пишет `fabrika-mount` (bash), MITM — `fabrika-trust` (bash).

---

## 7. Хранилища

### 7.1 rclone-конфигурация

`/etc/fabrika/rclone.conf`:

```ini
[lib]
type = s3
provider = Other
endpoint = http://library.internal
force_path_style = true
list_version = 2
env_auth = false
no_check_bucket = true

[skills]
type = s3
provider = Other
endpoint = http://skills.internal
force_path_style = true
...
```

**Ключевой комментарий в файле:**

> `# No keys: the gateway serves whoever reaches it, and only this container reaches it, through the DO's intercept, under the DO's own prefix.`

**Авторизация = сетевой факт.** Токен — не ключ доступа, а метка деплоймента. Гейтвей не хранит секретов и проверяет только то, что запрос пришёл через intercept нужного Durable Object.

### 7.2 Токены

```
/run/fabrika/library.token   (74 байта, 0700 root:root)
/run/fabrika/skills.token    (74 байта, 0700 root:root)

library: g1.k1.all.7c5166988c6162c8608f85918ae36c6445cb505a56629a4aabc714895a8c8281
skills:  g1.k1.all.0e105bfdddde52fa21f01295a9ceac549f62132d764cae3124b1e347917826c0
```

Формат: `g1.k1.all.<64 hex>`. Префикс `g1.k1.all` — вероятно, версия/регион/scope; `all` может означать «все пути».

Оба токена **дублируются в `/proc/<pid>/environ` процессов rclone**:

```
PID 37: RCLONE_HEADER=x-fabrika-library: g1.k1.all.7c516698...
PID 62: RCLONE_HEADER=x-fabrika-skills: g1.k1.all.0e105bfd...
```

Это второй, независимый от `/run/fabrika` канал утечки (находка L-03).

---

## 8. Идентификаторы Cloudflare

Из `/etc/cloudflare/environ.json` и env процесса PID 1:

```
CLOUDFLARE_APPLICATION_ID      a0378bd8-d3e4-4ace-9a7e-e2eecef4a378
CLOUDFLARE_DEPLOYMENT_ID       d03892a6-0d29-4277-a08d-05e3fa662944
CLOUDFLARE_PLACEMENT_ID        09009c9e-39c6-48c7-9ddd-8df68701f2c7
CLOUDFLARE_DURABLE_OBJECT_ID   3cb5a06c3c668778c84c1a686aef166abf606865fe59b05f352bab0fbd947e52
CLOUDFLARE_NODE_ID             1255m16
CLOUDFLARE_LOCATION            arn08      (Стокгольм)
CLOUDFLARE_REGION              EEUR
CLOUDFLARE_COUNTRY_A2          SE
FABRIKA_STOP_NONCE             8649c714b3c67d2f75fcb4e128ba7527
FABRIKA_IMAGE_NAME             fabrika-base
```

`FABRIKA_STOP_NONCE` — 32 hex-символа, используется для остановки контейнера. Передаётся как env PID 1 и читается в `main()`.

---

## 9. Пакетная база

```
системные пакеты:  478  (/etc/fabrika-system-packages.tsv)
Python-пакеты:      87  (pandas 3.0.6, numpy 2.4.6, cryptography 50.0.2)
browser-harness:    14  (anyio 4.15.1, cdp-use, Pillow, websockets)
```

Base image: Ubuntu 22.04.5 LTS.

---

## 10. Что даёт эта архитектура атакующему

Сводка практических следствий конфигурации:

| Факт | Следствие |
|---|---|
| `user` = init ns | root настоящий, `/etc/shadow`, `/run/fabrika/*.token` читаемы |
| `net` = init ns | в одной сети с rclone, sshd, fabrika-init |
| `ipc` = init ns | общая память POSIX доступна всем процессам |
| `pid` = свой | процессы VM не видны напрямую, но `ptrace` и `/proc/*/mem` работают по своим |
| seccomp отсутствует | все syscalls, включая `init_module`, `kexec_load`, `ptrace`, `keyctl` |
| все 41 capability | `CAP_SYS_ADMIN`, `CAP_SYS_RAWIO`, `CAP_SYS_MODULE` — есть |
| все устройства разрешены | блочные устройства читаются напрямую |
| `kptr_restrict=0` | адреса ядра известны, KASLR обойдён |
| `CONFIG_MODULES=n` | но модуль загрузить физически невозможно |
| `/dev/kvm` присутствует | но ABI вырезан |
| debugfs смонтирован rw | `/sys/kernel/debug/kvm/` доступен |

---

**Конец отчёта №2.**
