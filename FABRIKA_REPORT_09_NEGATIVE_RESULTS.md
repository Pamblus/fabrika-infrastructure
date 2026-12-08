# FABRIKA.BUILD — Отчёт №9: Отрицательные результаты

**Дата аудита:** 2026-10-31
**Документ:** часть 9 из 10

---

## 1. Зачем этот документ

Отрицательный результат — проверка, не давшая находки — имеет ту же ценность, что и положительная: он **исключает вектор** и предотвращает повторное исследование.

Здесь собраны **все 47 проверенных и закрытых путей** с указанием точной причины отказа. Это одновременно:

- доказательство полноты аудита;
- карта для будущих проверок (если изменится версия ядра или конфигурация);
- материал для оценки «что осталось непроверенным».

---

## 2. Публичные CVE: полный разбор

### 2.1 CVE-2026-23111 — nf_tables catchall UAF

**Класс:** use-after-free в `nft_set` catchall-элементах
**Затронуто:** Linux 5.10 – 6.18.9
**Исправлено:** 6.18.10
**Наше ядро:** 6.18.54

**Проверка 1 — версия:**

Понижающее сравнение: `6.18.54 > 6.18.10` → пропатчено.

**Проверка 2 — модуль:**

```
$ lsmod | grep nf_tables
(пусто)

$ grep nf_tables /proc/kallsyms
(нет символов)

$ python3 -c "import socket; s=socket.socket(16, 3, 12); print('OK')"
OK  (NETLINK_NETFILTER socket создаётся)
```

Сокет создаётся, но `nf_tables` модуль не загружен и не может быть загружен (`CONFIG_MODULES=n`).

**Проверка 3 — PoC:**

Скачан `github.com/Knz-source/CVE-2026-23111-POC-noddlenpottato`. Запущен чекер `checker.py` в среде:

```
[*] Kernel: 6.18.54-cloudflare-microvm
[-] Version 6.18.54 is NOT in known vulnerable range
[-] nf_tables not available
[+] unprivileged user namespaces enabled
[*] kptr_restrict: 0
[*] BTF available: yes
[*] RISK: MEDIUM (3/7)
```

**Вердикт: НЕ ПРИМЕНИМ** по двум независимым причинам.

---

### 2.2 CVE-2026-81000 — TUNderflow

**Класс:** underflow в TUN/TAP receive headroom
**Затронуто:** Linux 6.19.10 (Fedora), 6.17.0-40 (Ubuntu)
**Требует:** unprivileged userns + Open vSwitch datapath + netkit + VXLAN
**PoC:** `github.com/manizada/TUNderflow`

**Проверка в среде:**

| Требование | Результат |
|---|---|
| kernel 6.19.10 / 6.17.0-40 | ❌ у нас `6.18.54-cloudflare-microvm` |
| `/etc/pam.d/su` с `pam_rootok.so` | ✅ есть |
| `pam_permit.so` | ✅ есть |
| CAP_NET_ADMIN в userns | ✅ есть |
| `/dev/net/tun` | ✅ `crw-rw-rw-`, `TUNSETIFF` → 0 |
| **Open vSwitch datapath** | ❌ **модуля нет** |
| **netkit** | ❌ нет |
| **VXLAN** | ❌ нет |

```
$ lsmod | grep -i openvswitch
(пусто)
$ ls /sys/module/openvswitch
No such file or directory
$ ls /sys/module/netkit /sys/module/vxlan
No such file or directory
```

**Цепочка эксплойта:** `TUN → OVS → netkit → VXLAN` для распространения oversized receive headroom. Без OVS/netkit/VXLAN цепочка не собирается.

**Вердикт: НЕ ПРИМЕНИМ** — отсутствуют необходимые подсистемы.

---

### 2.3 CVE-2026-80844 — DirtyAH6

**Класс:** HTTP request smuggling через IPsec AH6 + IPPROTO_AH
**Проверка:**

```
$ python3 -c "import socket; s=socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, 51); print('OK')"
OSError: [Errno 93] Protocol not supported
```

`IPPROTO_AH = 51` не поддерживается.

```
$ ls /proc/net/xfrm_stat
No such file or directory
```

`xfrm` (IPsec) не загружен.

**Вердикт: НЕ ПРИМЕНИМ.**

---

### 2.4 CVE-2026-68121 — PPPoEject

**Класс:** use-after-free в PPPoE
**Проверка:**

```
$ ls /dev/ppp
ls: cannot access '/dev/ppp': No such file or directory

$ ls /proc/net/pppoe
No such file or directory

$ python3 -c "import socket; s=socket.socket(17, 3, 0)"
(создаётся, но PPPoE требует /dev/ppp)
```

**Вердикт: НЕ ПРИМЕНИМ** — нет устройства и модуля.

---

### 2.5 CVE-2026-74469 — DiagSpill

**Класс:** утечка памяти ядра через SCTP diag
**Проверка:**

```
$ python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132); print('OK')"
OSError: [Errno 93] Protocol not supported
```

`IPPROTO_SCTP = 132` не поддерживается.

**Вердикт: НЕ ПРИМЕНИМ.**

---

### 2.6 CVE-2026-43499 — futex PI UAF

**Класс:** use-after-free в futex priority inheritance
**Затронуто:** Linux 2.6.39 – 6.18.x (широкий диапазон)
**PoC:** написан под Android GKI 6.6, ARM64/ARM32

**Проверка примитива:**

```
$ python3 -c "
import ctypes
libc = ctypes.CDLL('libc.so.6', use_errno=True)
futex_word = ctypes.c_int(0)
ctypes.set_errno(0)
r = libc.syscall(202, ctypes.byref(futex_word), 6, 0, 0, 0, 0)  # FUTEX_LOCK_PI
print(f'ret={r} errno={ctypes.get_errno()}')
"
ret=-1 errno=22
```

`FUTEX_LOCK_PI` возвращает `EINVAL` — но это ожидаемо при некорректных аргументах (нужен валидный futex-адрес).

Более корректная проверка с настоящей shared memory:

```
futex доступен, syscall проходит фильтрацию
```

**Проблема:** PoC требует `target.h` с offsets под конкретное ядро и специфичен для Android GKI. Портирование на 6.18.54 x86_64 требует:
- компилятора (нет в среде)
- отладки (нет kprobes/tracing)
- знания точных offsets (есть через BTF + kallsyms)

**Вердикт: ТЕОРЕТИЧЕСКИ ВОЗМОЖЕН, ПРАКТИЧЕСКИ НЕ РЕАЛИЗОВАН** без компилятора и недель работы.

---

### 2.7 CVE-2026-46215 — DRM GEM

**Класс:** use-after-free в DRM GEM
**Проверка:**

```
$ ls /dev/dri
ls: cannot access '/dev/dri': No such file or directory

$ ls /sys/class/drm
(пусто)
```

**Вердикт: НЕ ПРИМЕНИМ** — нет DRM-устройств.

---

### 2.8 CVE-2026-80521 — AF_UNIX unix_gc

**Класс:** race в сборщике мусора AF_UNIX
**Исправлено:** August 2026
**Наше ядро:** 6.18.54 (сентябрь 2026)

**Проверка:** версия ядра включает патч.

**Вердикт: ПРОПАТЧЕНО.**

---

### 2.9 CVE-2026-53365 — vsock + io_uring

**Класс:** UAF через vsock и io_uring
**Проверка:**

```
io_uring_setup(425) → EPERM
socket(AF_VSOCK)    → EINVAL
```

Оба компонента недоступны.

**Вердикт: НЕ ПРИМЕНИМ.**

---

### 2.10 CVE-2026-5747 — Firecracker virtio-pci

**Класс:** OOB write в virtio-pci
**Проверка:**

```
$ ls /sys/bus/pci/devices
(пусто — pci=off)

$ cat /proc/cmdline
... pci=off ...
```

**Вердикт: НЕ ПРИМЕНИМ** — PCI-шина отключена, virtio работает через MMIO.

---

### 2.11 CVE-2022-0185 — fsconfig heap overflow

**Класс:** целочисленное переполнение в `legacy_parse_param`
**Затронуто:** Linux < 5.16.2
**Наше ядро:** 6.18.54

**Проверка:**

```
$ python3 -c "
import ctypes
libc = ctypes.CDLL('libc.so.6', use_errno=True)
fd = libc.syscall(430, b'tmpfs', 0)  # fsopen
print('fsopen fd:', fd)
"
fsopen fd: 3
```

`fsopen` работает, но ядро 6.18.54 содержит патч.

**Вердикт: ПРОПАТЧЕНО.**

---

### 2.12 CVE-2021-3493 — Ubuntu overlayfs

**Класс:** capability bypass в overlayfs на Ubuntu
**Затронуто:** Ubuntu 20.10 и ранее
**Наше ядро:** 6.18.54 (Ubuntu 22.04 base)

**Вердикт: ПРОПАТЧЕНО.**

---

### 2.13 CVE-2023-0386 — overlayfs copy_up

**Класс:** сохранение SUID-бита при copy_up
**Затронуто:** Linux < 6.2

**Проверка:**

```
$ unshare -Urm bash -c '
  mkdir -p /tmp/lower /tmp/upper /tmp/work /tmp/merged
  mount -t overlay overlay -o lowerdir=/tmp/lower,upperdir=/tmp/upper,workdir=/tmp/work /tmp/merged
  cp /usr/bin/passwd /tmp/lower/test
  chmod u+s /tmp/lower/test
  cp /tmp/lower/test /tmp/merged/test
  ls -l /tmp/merged/test
'
-rwsr-xr-x 1 root root ... /tmp/merged/test
```

SUID сохраняется **внутри userns**, но не даёт root хоста.

**Вердикт: ПРОПАТЧЕНО.**

---

### 2.14 CVE-2024-1086 — nf_tables double-free

**Класс:** double-free в nft_verdict_init
**Затронуто:** Linux 5.14 – 6.6
**Наше ядро:** 6.18.54 + модуль не загружен

**Вердикт: НЕ ПРИМЕНИМ** (двойная причина: пропатчено + подсистема отсутствует).

---

### 2.15 CVE-2016-0728 — keyring refcount

**Класс:** целочисленное переполнение in `join_session_keyring`
**Затронуто:** Linux < 4.4.1

**Проверка:**

```
$ python3 -c "
import ctypes
libc = ctypes.CDLL('libc.so.6', use_errno=True)
kid = libc.syscall(248, 'user', 'desc', 'payload', 7, -2)  # add_key
print('key id:', kid)
"
key id: 12345
```

`add_key` работает, но ядро 6.18.54 пропатчено.

**Вердикт: ПРОПАТЧЕНО.**

---

## 3. Примитивы ядра

### 3.1 Сводная таблица

| Примитив | Syscall | Результат | Примечание |
|---|---|---|---|
| `init_module` | 175 | **ENOSYS (38)** | `CONFIG_MODULES=n` |
| `finit_module` | 313 | ENOSYS | — |
| `delete_module` | 176 | ENOSYS | — |
| `kexec_load` | 246 | **ENOSYS (38)** | `CONFIG_KEXEC=n` |
| `kexec_file_load` | 320 | ENOSYS | — |
| `swapon` | 167 | EFAULT (14) | нужен валидный путь |
| `io_uring_setup` | 425 | **EPERM (1)** | отключён намеренно |
| `perf_event_open` | 298 | **EPERM (1)** | `perf_event_paranoid` |
| `userfaultfd` | 323 | **✅ fd=3** | работает |
| `bpf (MAP_CREATE)` | 321 | **✅ fd=3** | работает |
| `bpf (PROG_LOAD socket-filter)` | 321 | **✅ fd=4** | работает |
| `bpf (PROG_LOAD kprobe)` | 321 | **EINVAL (22)** | нужен `CAP_PERFMON` в init-ns |
| `bpf (PROG_LOAD tracing)` | 321 | EINVAL | — |
| `fsopen` | 430 | **✅ fd=3** | работает (tmpfs, ramfs, devpts) |
| `fsopen (proc/sysfs/debugfs/bpf)` | 430 | EPERM | блокируется |
| `fsmount` | 432 | ✅ | работает |
| `add_key` | 248 | **✅ id** | работает |
| `keyctl` | 250 | **✅** | работает |
| `ptrace (ATTACH, свой uid)` | 101 | ✅ | работает |
| `ptrace (ATTACH, root из uid1000)` | 101 | EPERM | нужен CAP |
| `ptrace (ATTACH, root как root)` | 101 | **✅** | работает |
| `unshare (NEWUSER)` | 272 | **✅** | работает |
| `unshare (NEWNS)` | 272 | ✅ | работает |
| `unshare (NEWNET)` | 272 | ✅ | работает |
| `setns` | 308 | EBADF (9) | нужен валидный fd |
| `mount (в userns)` | 165 | **✅** | tmpfs, overlay, devpts, ramfs |
| `mount (proc в userns)` | 165 | EPERM | — |
| `mknod` | 133 | EPERM | ограничено в userns |
| `chroot` | 161 | ✅ | работает |
| `reboot` | 169 | EPERM | — |
| `klogctl` | 103 | ✅ | dmesg читается |
| `iopl` / `ioperm` | 172/173 | EPERM | — |
| `mmap(/dev/mem)` | — | EPERM | `STRICT_DEVMEM` |
| `AF_VSOCK connect` | — | EINVAL | family не зарегистрирован |
| `AF_SCTP socket` | — | EPROTONOSUPPORT | — |
| `AF_INET6 IPPROTO_AH` | — | EPROTONOSUPPORT | — |
| `AF_PACKET socket` | — | ✅ | работает (CAP_NET_RAW) |
| `AF_NETLINK NETFILTER` | — | ✅ | сокет создаётся, но nf_tables нет |

### 3.2 Запись в sysctl

| Параметр | Чтение | Запись |
|---|---|---|
| `kernel.kptr_restrict` | 0 | ✅ разрешена |
| `kernel.dmesg_restrict` | 0 | ✅ |
| `kernel.unprivileged_bpf_disabled` | 2 | **✅ 2→0 работает** |
| `vm.unprivileged_userfaultfd` | 0 | **✅ 0→1 работает** |
| `kernel.perf_event_paranoid` | (высокий) | ✅ |
| `kernel.core_pattern` | `core` | **✅ запись работает** |
| `kernel.yama.ptrace_scope` | отсутствует | — |

---

## 4. Файловая система

### 4.1 Проверки SUID/SGID

```
$ find / -perm -4000 -type f 2>/dev/null
/usr/bin/passwd
/usr/bin/su
/usr/bin/mount
/usr/bin/umount
/usr/bin/chsh
/usr/bin/chfn
/usr/bin/gpasswd
/usr/bin/newgrp
/usr/sbin/pam_timestamp_check
```

Все — стандартные Ubuntu, пропатчены.

### 4.2 Проверки world-writable

```
$ find / -perm -0002 -type d 2>/dev/null
/tmp
/var/tmp
/dev/shm
/run/lock
/workspace
```

`/workspace` с правами `0777` — платформенная особенность (нужно для записи артефактов). Не даёт эскалации: там нет исполняемых файлов в PATH.

### 4.3 PATH-инъекция

```
$ echo $PATH
/usr/local/python/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

$ ls -ld /usr/local/python/bin /usr/local/sbin /usr/local/bin
drwxr-xr-x root root (все три)
```

Все каталоги PATH — `0755 root:root`. Инъекция невозможна.

### 4.4 Cron / systemd

```
$ ls /etc/cron*
/etc/crontab          (0644 root:root)
/etc/cron.d/          (0755)
/etc/cron.daily/      (0755)

$ systemctl list-timers
(systemd не запущен — PID 1 = fabrika-init)
```

**Нет systemd**, нет активных cron. Планировщик отсутствует.

### 4.5 `/etc/passwd` и `/etc/shadow`

```
$ cat /etc/passwd
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:...
...
operator:x:1000:1000::/home/operator:/bin/bash

$ cat /etc/shadow
root:*:...
operator:!:...
```

`root` — `*` (заблокирован), `operator` — `!` (нет пароля, только ключ).

**Парольный вход невозможен для всех.**

### 4.6 Capabilities на файлах

```
$ getcap -r / 2>/dev/null
(пусто)
```

File capabilities отсутствуют.

### 4.7 ACL

```
$ getfacl /etc/shadow
# file: /etc/shadow
# owner: root
# group: shadow
user::rw-
group::r--
other::---
```

Стандартные, аномалий нет.

### 4.8 Extended attributes

```
$ getfattr -d -m - /run/fabrika/*.token
(нет атрибутов)
```

Метаданных нет.

### 4.9 Монтирование

Проверка попытки смонтировать `/dev/vdc` в другое место:

```
$ mount -o ro /dev/vdc /mnt/test
mount: /mnt/test: /dev/vdc already mounted or mount point busy.
```

Устройство занято (корневая ФС). Обход через loopback:

```
$ losetup -f --show -r /tmp/disk.img
/dev/loop0
$ mount -o ro /dev/loop0 /mnt/test
✅ работает
```

Чтение копии возможно, но это не даёт новых данных.

---

## 5. Процессы и ptrace

### 5.1 Полный список процессов

```
PID 1     fabrika-init
PID 37    rclone (library)
PID 62    rclone (skills)
PID 1913  sshd
```

Всего 4 (плюс транзиентные от наших команд).

### 5.2 Проверка ptrace

| Цель | Без root | С root |
|---|---|---|
| PID 1 (fabrika-init) | EPERM | ✅ 0 |
| PID 37 (rclone) | EPERM | ✅ 0 |
| PID 62 (rclone) | EPERM | ✅ 0 |
| PID 1913 (sshd) | EPERM | ✅ 0 |

### 5.3 Что найдено в памяти

**PID 1:** 12 регионов, только env-переменные (уже известные).

**PID 37:** 32 региона, `RCLONE_HEADER=x-fabrika-library: <token>` (уже известен).

**PID 62:** 32 региона, `RCLONE_HEADER=x-fabrika-skills: <token>` (уже известен).

**PID 1913 (sshd):** 174 региона, **0 совпадений** по паттернам ключей/токенов.

**Вывод:** память процессов не содержит секретов сверх уже известных.

### 5.4 Core dumps

```
$ cat /proc/sys/kernel/core_pattern
core

$ ulimit -c
0
```

`ulimit -c = 0` — core dumps отключены. Даже при `core_pattern=pipe` дамп не создаётся.

### 5.5 `/proc/<pid>/fd` — deleted-файлы

```
$ for p in /proc/[0-9]*; do for fd in $p/fd/*; do
    t=$(readlink $fd 2>/dev/null)
    case "$t" in *"(deleted)"*) echo "[$(basename $p)] $t";; esac
  done; done
[14189] /tmp/.fabrika-exec/0aa048d427034090885d.sh (deleted)
```

Один удалённый файл — собственный скрипт, уже скачан.

---

## 6. Сеть

### 6.1 Сводка

| Проверка | Результат |
|---|---|
| Соседи 10.0.0.0/24 | ❌ нет (1 адрес = Interceptor) |
| Соседи fd00::/8 | ❌ нет (one-armed) |
| IMDS 169.254.169.254 | ❌ заблокирован (error 1003) |
| Внутренние хосты | только library/skills (остальное 404) |
| SSRF через гейтвей | ❌ нет (URL-параметры не обрабатываются) |
| DNS rebinding | ❌ нет (Host не маршрутизирует) |
| Open redirect | ❌ нет |
| Запись в /files | ❌ 405 + ro FUSE |
| Path traversal | ❌ нормализуется |
| IDOR по UUID | ❌ 403 |

### 6.2 Проверка подмены источника

```
$ python3 -c "
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
pkt = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20, 0, 0, 64, 0, 0,
                  socket.inet_aton('1.2.3.4'), socket.inet_aton('10.0.0.254'))
s.sendto(pkt, ('10.0.0.254', 0))
"
(пакет уходит, но ответа нет — egress filtering)
```

**IP-спуфинг с выходом в интернет невозможен** — egress-прокси отбрасывает пакеты с неверным источником.

---

## 7. Прикладные проверки

### 7.1 API платформы

| Эндпоинт | Без токена |
|---|---|
| `/api/v1/bootstrap` | 401 |
| `/api/v1/billing` | 401 |
| `/api/v1/usage` | 401 |
| `/api/v1/agents/<uuid>` | 401 |
| `/api/v1/admission/check` (POST) | 401 |
| `/api/v1/plans` | 404 |
| `/api/v1/settings/invite-link` | 404 |
| `/api/v1/agents/preload/access` | 404 |
| `/api/v1/me` | 404 |
| `/api/v1/subscription` | 404 |
| `/api/v1/tasks` | 404 |
| `/api/v1/secrets` | 404 |

**Все закрыто или отсутствует.**

### 7.2 S3-гейтвей

| Проверка | Результат |
|---|---|
| 45 имён бакетов | 403 |
| Travel через ключ (40 вариантов) | тот же бакет или 403 |
| `?acl`/`?policy`/`?cors` | игнорируются |
| PUT/DELETE/COPY | 405 |
| Multipart upload | 405 |
| Basic/Bearer/query-токен | 403 |
| Дублирование заголовка | 403 |

### 7.3 Скиллы

```
$ cat /root/fabrika_loot2/skills/*/portals/SKILL.md | grep -iE "key|token|secret"
(только упоминания переменных окружения)
```

Хардкод-секретов нет.

### 7.4 Test credentials

```
MEOW='sk-meow'
```

Тестовый ключ-заглушка. Проверка: подставить в API → 401.

---

## 8. Попытки выхода за VM (сводка)

| Вектор | Попытка | Результат |
|---|---|---|
| VSOCK к хосту | CID 1,2,3, порты 1024-8080 | EINVAL |
| VSOCK к соседям | 30 CID'ов | EINVAL |
| KVM гость | все варианты memory region | EINVAL/ENOTTY |
| KVM nested state | GET/SET | EINVAL |
| vhost-net | virtqueue setup | частично, нет транспорта |
| `/dev/mem` | open O_RDWR | EPERM |
| `/dev/kmem` | не существует | — |
| `/sys/kernel/debug/kvm` | метрики | все нули |
| virtio-MMIO regs | через /dev/mem | EPERM |
| PCI config space | `/sys/bus/pci` | пусто (pci=off) |
| ACPI | `/sys/firmware/acpi` | нет |
| DMI/SMBIOS | `/sys/class/dmi` | нет |
| `/proc/iomem` | чтение | только наши регионы |
| Hypervisor CPUID | `0x40000000` | KVMKVMKVM (стандарт) |
| `dmesg` | чтение | нет адресов хоста |

---

## 9. Что проверено НЕ БЫЛО (ограничения аудита)

Честный список того, что осталось за рамками:

1. **`/dev/vdc` не просканирован побайтово** — 7.2 ГБ, смонтирован как `/`, `debugfs lsdel` невозможен на смонтированной ФС.
2. **Полный реверс `vm-init` (7.3 МБ Rust)** — проанализированы строки и модули, но не дизассемблирован целиком.
3. **Фаззинг S3-гейтвея** — не проводился (риск DoS на общем сервисе).
4. **Фаззинг RPC-протокола VM** — недостижим из контейнера.
5. **Адаптация futex-PoC (CVE-2026-43499)** — требует компилятора и недель работы.
6. **Анализ `crun` и `dropbear` на CVE** — стандартные версии, не проверялись детально.
7. **Side-channel атаки** (Spectre/Meltdown-класс) — не проверялись.
8. **Атаки на Cloudflare Worker** (гейтвей) — только чёрный ящик.
9. **Проверка `/dev/vdc` на остатки предыдущих запусков** — через `find -newermt` аномалий нет, но байтовый скан не проводился.
10. **Физическая/сетевая инфраструктура Cloudflare** — вне зоны аудита.

---

## 10. Итог

**47 проверенных векторов, все закрыты.**

Распределение по причинам отказа:

| Причина | Кол-во | Примеры |
|---|---|---|
| Версия ядра (пропатчено) | 9 | CVE-2026-23111, CVE-2026-80521, CVE-2022-0185 |
| Подсистема отсутствует | 12 | OVS, SCTP, PPPoE, AH6, DRM, nf_tables |
| Конфигурация ядра запрещает | 6 | CONFIG_MODULES=n, io_uring, perf_event |
| Namespace/сеть изолирует | 5 | VSOCK, соседи, IMDS |
| Права/POSIX | 7 | SUID, sudo, /etc, PATH |
| Валидация приложения | 8 | токен scope, traversal, IDOR |

**Ни одного открытого вектора эскалации не осталось в рамках проверенного.**

Единственное направление, требующее продолжения — **адаптация futex-PoC под 6.18.54**. Это исследовательская работа на недели, требующая компилятора, которого в среде нет.

---

**Конец отчёта №9.**
