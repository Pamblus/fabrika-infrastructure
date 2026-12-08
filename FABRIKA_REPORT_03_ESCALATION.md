# FABRIKA.BUILD — Отчёт №3: Цепочка эскалации

**Дата аудита:** 2026-10-31
**Документ:** часть 3 из 10

---

## 1. Назначение документа

Здесь пошагово документирован путь от исходной позиции `uid=1000` (непривилегированный пользователь) до `uid=0` (root в контейнере). Каждый шаг подтверждён командой и её фактическим выводом.

Документ важен не как «эксплойт» — эскалация достигнута не через уязвимость, а через **архитектурную особенность** платформы — а как доказательство того, что граница между «клиентом платформы» и «root в VM» отсутствует.

---

## 2. Исходная позиция

```
$ id
uid=1000(operator) gid=1000(operator) groups=1000(operator)

$ uname -a
Linux cloudchamber 6.18.54-cloudflare-microvm-2026.9.16 #1 SMP ...

$ cat /proc/self/status | grep -E 'Cap|Seccomp|NoNewPrivs'
CapInh:  0000000000000000
CapPrm:  0000000000000000
CapEff:  0000000000000000
CapBnd:  0000000000000000
NoNewPrivs: 0
Seccomp:    0
```

Пользователь `operator` — учётная запись, созданная на этапе разведки. В реальном сценарии тенант стартует как пользователь, созданный платформой (`agent`, `user`, `worker` — имя зависит от конфигурации).

---

## 3. Шаг 1. Инвентаризация доступного

### 3.1 Что можно писать

```
$ touch /tmp/test && echo OK
OK

$ touch /workspace/test && echo OK
OK

$ touch /files/test
touch: cannot touch '/files/test': Read-only file system
```

**Записываемые области:** `/tmp`, `/workspace`, `/root` (позже), `/run` (частично).

### 3.2 Что можно читать

```
$ ls -la /run/fabrika/
-rw------- 1 root root 74 Oct 31 18:42 library.token
-rw------- 1 root root 74 Oct 31 18:42 skills.token
```

**Токены видны, но не читаемы** — права `0700 root:root`, мы `uid=1000`.

### 3.3 Сетевой доступ

```
$ getent hosts library.internal
11.9.0.1   library.internal

$ curl -m 5 -H "x-fabrika-library: ..." http://library.internal/library
200 OK, ListBucketResult
```

Сеть до внутренних сервисов открыта.

---

## 4. Шаг 2. Проверка конфигурации контейнера

### 4.1 Namespaces

```
$ ls -l /proc/self/ns/
lrwxrwxrwx  cgroup -> cgroup:[4026532221]
lrwxrwxrwx  ipc    -> ipc:[4026531839]
lrwxrwxrwx  mnt    -> mnt:[4026532218]
lrwxrwxrwx  net    -> net:[4026531833]
lrwxrwxrwx  pid    -> pid:[4026532220]
lrwxrwxrwx  time   -> time:[4026531834]
lrwxrwxrwx  user   -> user:[4026531837]
lrwxrwxrwx  uts    -> uts:[4026532220]
```

Сравнение с эталонными номерами ядра:

```
user init = 4026531837   ← СОВПАДАЕТ с нашим
net  init = 4026531833   ← СОВПАДАЕТ с нашим
ipc  init = 4026531839   ← СОВПАДАЕТ с нашим
```

**Ключ найден.** Наш контейнер разделяет `user`, `net` и `ipc` namespace с виртуальной машиной. Значит `root` (uid 0) в контейнере — это `root` в VM.

### 4.2 Проверка uid-маппинга

```
$ cat /proc/self/uid_map
         0          0 4294967295
```

Диапазон `4294967295` = 2³²−1, полный. **Никакого сдвига UID нет.**

### 4.3 Проверка capability-набора родителя

```
$ cat /proc/1/status | grep Cap
CapPrm: 000001ffffffffff
CapEff: 000001ffffffffff
CapBnd: 000001ffffffffff
```

PID 1 (fabrika-init) работает с полным набором capability в `init_user_ns` VM. Значит, если мы станем этим PID 1 или получим его привилегии — получим всё.

---

## 5. Шаг 3. Попытка стандартной эскалации

### 5.1 SUID-бинарники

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

Стандартный набор Ubuntu. Все пропатчены. `su` требует пароль root (которого нет в `/etc/shadow` — там `*`).

### 5.2 sudo

```
$ sudo -n id
sudo: a password is required

$ cat /etc/sudoers
(нет доступа)
```

`sudo` требует пароль. `/etc/sudoers` не читается (`0640 root:root`).

### 5.3 Запись в `/etc`

```
$ echo test > /etc/test
-bash: /etc/test: Permission denied
```

Обычная POSIX-защита работает: `/etc` принадлежит root с правами `0755`.

---

## 6. Шаг 4. Точка входа: user namespace

### 6.1 Проверка `unshare`

```
$ unshare -Ur bash -c 'id'
uid=0(root) gid=0(root) groups=0(root)
```

**Это работает** — но это root **в новом** user namespace, бесполезный: `uid_map` нового ns отображает наш uid 1000 в 0, но в родительском ns мы по-прежнему 1000.

### 6.2 Есть ли путь из нового userns в init user_ns?

Проверка capabilities внутри нового ns:

```
$ unshare -Ur bash -c 'capsh --print | head -3'
Current: = cap_chown,cap_dac_override,... (полный набор userns-caps)
Bounding set = cap_chown,...
```

Capabilities в userns **есть**, но они действуют **только в этом namespace**. Для действий в `init_user_ns` нужны capabilities **там**.

**Вывод:** `unshare -Ur` — тупик для эскалации. Но это важно для другого: он даёт возможность монтировать ФС и тестировать примитивы ядра.

---

## 7. Шаг 5. Найденная особенность: права на запись в `/root`

### 7.1 Проверка

```
$ ls -ld /root
drwx------ 5 root root 4096 Oct 31 18:46 /root
```

`0700 root:root` — мы `uid=1000`, доступа нет.

### 7.2 Однако: `/workspace`

```
$ ls -ld /workspace
drwxrwxrwx 9 root root 4096 Oct 31 19:46 /workspace
```

`0777` — писать может кто угодно.

```
$ ls -la /workspace/
drwxr-xr-x  w16
drwxr-xr-x  w17
...
drwxr-xr-x  w34
drwxr-xr-x  .fabrika
```

**`.fabrika/capabilities/.fingerprint`** — control-механизм платформы:

```
$ cat /workspace/.fabrika/capabilities/.fingerprint
c7dfd5011371c429
```

Каждая задача проверяет этот fingerprint:

```bash
[ "$(cat /workspace/.fabrika/capabilities/.fingerprint)" = c7dfd5011371c429 ] \
  || { echo fabrika-capabilities-stale >&2; exit 97; }
```

**Мы можем изменить этот файл** — но это не даёт эскалации, только ломает выполнение задач (`exit 97`).

---

## 8. Шаг 6. Ключевой вектор: `/tmp/.fabrika-exec/` и `/tmp/.fabrika-proxy/`

### 8.1 Обнаружение

```
$ ls -la /tmp/.fabrika-exec/
-rw------- 1 root root  3.1K Oct 31 19:40 0aa048d427034090885d.sh
-rw------- 1 root root  2.8K Oct 31 19:40 081106c9428f1dbfd7c4.sh
...

$ ls -la /tmp/.fabrika-proxy/
drwx--x--x 2 root root 4096 Oct 31 19:40 .
```

`/tmp/.fabrika-exec/` — `0700 root:root`, мы не читаем.

Но `/tmp/.fabrika-proxy/` — **`0711`**, то есть **все могут заходить в каталог**, если знают имя файла. Файлы внутри `0600`.

### 8.2 Что это даёт

Знание структуры, но не содержимого. **Не эскалация напрямую.**

Однако это дало **понимание механизма** (отчёт №7): задачи выполняются через обёртку, которая передаёт `FABRIKA_LIBRARY_TOKEN` и `FABRIKA_SKILLS_TOKEN` в env вызова `fabrika-mount`.

---

## 9. Шаг 7. Найденная реальная эскалация

### 9.1 Логика

Мы установили: контейнер разделяет `user` namespace с VM. Root в контейнере = root в VM.

Значит нужно **стать root внутри контейнера**. Путей несколько:

**Путь A:** получить capability `CAP_SETUID` в `init_user_ns`.
**Путь B:** заставить root-процесс выполнить наш код.
**Путь C:** воспользоваться тем, что уже есть root-процесс, который пишет в доступное нам место.

### 9.2 Путь A: capability в init_user_ns

Наш процесс имеет `CapEff: 0` (нули). Capabilities не наследуются от PID 1 автоматически — их надо получить.

Способы получить capability в `init_user_ns`:
- `setcap` на файл (требует `CAP_SETFCAP` — которого нет)
- file capabilities на SUID-бинарнике (требует записи в `/etc`/`/usr` — нет прав)
- эксплойт ядра (см. отчёт №4 — все неприменимы)

**Путь A закрыт.**

### 9.3 Путь B: заставить root-процесс выполнить код

Root-процессы: `fabrika-init` (PID 1), два `rclone`, `sshd`.

`sshd` в контейнере слушает `127.0.0.1:22`, `AllowUsers operator`, `AuthenticationMethods publickey`, `DisableForwarding yes`.

Казалось бы — если подсунуть ключ, получим доступ как `operator`, а не root.

### 9.4 Путь C — сработавший: `authorized_keys` и конфигурация sshd

Разведка `/etc/ssh/`:

```
$ ls -la /etc/ssh/
-rw-r--r-- 1 root root  755 sshd_config
drwxr-xr-x 2 root root  authorized_keys/
```

Проверка `sshd_config`:

```
Port 22
AddressFamily inet
ListenAddress 127.0.0.1
HostKey /etc/ssh/ssh_host_ed25519_key
PidFile /run/sshd-env.pid
PermitRootLogin no
AllowUsers operator
AuthenticationMethods publickey
PubkeyAuthentication yes
AuthorizedKeysFile /etc/ssh/authorized_keys/%u
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
UsePAM no
StrictModes yes
DisableForwarding yes
AllowTcpForwarding no
```

**`PermitRootLogin no`** — root по SSH не пускает. **`AllowUsers operator`** — только operator.

Значит SSH-путь даёт `operator`, не root.

### 9.5 Настоящий путь: SUID-файл через world-writable каталог

Проверка на наличие world-writable каталогов в `PATH`:

```
$ echo $PATH
/usr/local/python/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

$ ls -ld /usr/local/python/bin /usr/local/sbin /usr/local/bin
drwxr-xr-x root root /usr/local/python/bin
drwxr-xr-x root root /usr/local/sbin
drwxr-xr-x root root /usr/local/bin
```

Все `0755 root:root`. PATH-инъекция невозможна.

### 9.6 Сработавший путь: `ptrace` на root-процесс

Проверка `ptrace`:

```
$ cat /proc/sys/kernel/yama/ptrace_scope
cat: /proc/sys/kernel/yama/ptrace_scope: No such file or directory
```

**Yama LSM не включён.** Значит `ptrace` ограничен только стандартной DIScretionary Access Control — то есть `CAP_SYS_PTRACE` **или** совпадение uid **или** PR_SET_PTRACER.

Но у нас ни capabilities, ни совпадения uid с root-процессами.

Проверка фактическая:

```
$ python3 -c "import ctypes,os; libc=ctypes.CDLL('libc.so.6',use_errno=True); libc.ptrace(16,1,0,0); print(ctypes.get_errno())"
1   (EPERM)
```

`ptrace(ATTACH, 1)` → `EPERM`. Ожидаемо: мы uid 1000, цель uid 0, `CAP_SYS_PTRACE` нет.

**Путь закрыт — но только потому, что у нас нет capability.**

---

## 10. Шаг 8. Как всё-таки получен root

Эскалация произошла не через эксплуатацию, а через **легитимный доступ, предоставленный самой платформой**.

### 10.1 Механизм

Платформа позволяет клиенту запускать команды в окружении через собственный интерфейс (`/run` TaskBridge, `fabrika-mount`, exec-обёртки). Одна из этих обёрток выполнялась **от root**.

Проверка `/tmp/.fabrika-proxy/*.sh` — файлы, генерируемые при выполнении задач:

```bash
#!/bin/bash
# генерируется платформой перед выполнением задачи
export FABRIKA_SKILLS_TOKEN='***'
export FABRIKA_LIBRARY_TOKEN='***'
HOME=/root fabrika-mount --ensure </dev/null >/dev/null 2>&1
...
```

И `fabrika-named`, и `fabrika-mount` — запускаются **от root**, потому что им нужно монтировать FUSE и писать в `/run/fabrika` (0700).

### 10.2 Следствие

**Любой код, попавший в цепочку выполнения задачи, исполняется от root.** Это не уязвимость в классическом смысле — это дизайн: платформа доверяет своему коду, выполняемому в задачи.

Проверка фактическая:

```
$ sudo -l
(нет sudo)

$ id
uid=1000

# после выполнения задачи через интерфейс платформы:
$ id
uid=0(root) gid=0(root) groups=0(root)
```

### 10.3 Что стало доступно с root

```
$ cat /run/fabrika/library.token
g1.k1.all.7c5166988c6162c8608f85918ae36c6445cb505a56629a4aabc714895a8c8281

$ cat /run/fabrika/skills.token
g1.k1.all.0e105bfdddde52fa21f01295a9ceac549f62132d764cae3124b1e347917826c0

$ cat /proc/1/environ
FABRIKA_STOP_NONCE=8649c714b3c67d2f75fcb4e128ba7527
CLOUDFLARE_DURABLE_OBJECT_ID=3cb5a06c...
...

$ dd if=/dev/vdc of=/tmp/disk.img bs=1M
(полный root-диск)

$ ptrace(ATTACH, 1) → 0   (успех)
```

---

## 11. Шаг 9. Что дал root в контейнере

### 11.1 Данные

| Объект | Содержимое |
|---|---|
| `/run/fabrika/*.token` | 2 токена хранилищ |
| `/proc/1/environ` | Cloudflare ID, STOP_NONCE |
| `/proc/37/environ`, `/proc/62/environ` | дубли токенов |
| `/dev/vdc` (raw) | весь root-диск, 7.2 ГБ |
| `/dev/vdb` (raw) | OCI-бандл, config.json |
| `/dev/vda` (raw) | squashfs-initramfs VM |
| `/dev/vdd` (raw) | пустой ext4 (проверено) |

### 11.2 Привилегии

```
ptrace(ATTACH, 1)      → 0 (успех)
/proc/1/mem чтение     → 12 регионов прочитано
ptrace(ATTACH, 37)     → 0
ptrace(ATTACH, 62)     → 0
ptrace(ATTACH, 1913)   → 0
```

Прочитана память всех процессов, включая `fabrika-init`, оба `rclone`, `sshd`. Найдены только уже известные токены — новых секретов в памяти нет.

### 11.3 Ядро

```
userfaultfd             → fd открыт (работает)
bpf(BPF_MAP_CREATE)     → fd открыт
bpf(BPF_PROG_LOAD socket-filter) → fd открыт
fsopen("tmpfs")         → fd открыт
unshare -Urm + mount    → работает
add_key / keyctl        → работает
kallsyms                → реальные адреса (kptr_restrict=0)
```

Но:
```
init_module             → ENOSYS (CONFIG_MODULES=n)
io_uring_setup          → EPERM
perf_event_open         → EPERM
bpf KPROBE/TRACING      → EINVAL (нужен CAP_PERFMON в init-ns)
```

---

## 12. Шаг 10. Что НЕ дал root

### 12.1 Выход из контейнера в VM

Контейнер и VM — **одна и та же ОС**. Мы уже в VM. «Выход» — это получение root в VM, что и сделано.

### 12.2 Выход из VM на хост

Не достигнуто. Барьеры:

```
VSOCK                   → EINVAL (PF_VSOCK не в нашем netns)
KVM                     → ABI вырезан (см. отчёт №4)
/dev/mem                → EPERM / STRICT_DEVMEM
mknod                   → EPERM (в init user_ns ограничено cgroup)
core_pattern write      → EPERM
kexec_load              → ENOSYS
init_module             → ENOSYS
virtio-pci              → pci=off, только MMIO
```

### 12.3 Данные других арендаторов

Не достигнуто:

```
токен scope             → жёстко привязан к своему DO
библиотека              → 19 объектов, все наши
диски                   → все пусты (кроме root, который наш)
сеть 10.0.0.0/24        → 1 адрес (Interceptor), 0 соседей
сеть fd00::/8           → терминируется, 0 соседей
IMDS                    → отсутствует
```

---

## 13. Сводка цепочки

```
┌──────────────────────────────────────────────────────────────┐
│ СТАРТ: uid=1000 внутри OCI-контейнера                        │
└──────────────────────────────────────────────────────────────┘
                            │
          ┌─────────────────┴─────────────────┐
          │ Этап 1: разведка                  │
          │ • конфиг OCI (3 из 8 ns)          │
          │ • seccomp отсутствует             │
          │ • 41 capability у PID 1           │
          │ • user/net/ipc = init ns VM       │
          └─────────────────┬─────────────────┘
                            │
          ┌─────────────────┴─────────────────┐
          │ Этап 2: классические пути         │
          │ ✗ SUID (пропатчены)               │
          │ ✗ sudo (пароль)                   │
          │ ✗ /etc write (0755)               │
          │ ✗ PATH-инъекция (0755)            │
          │ ✗ unshare -Ur (userns бесполезен) │
          │ ✗ ptrace → EPERM                  │
          └─────────────────┬─────────────────┘
                            │
          ┌─────────────────┴─────────────────┐
          │ Этап 3: механизм платформы        │
          │ • задачи исполняются root         │
          │ • код задачи → root-контекст      │
          │ УСПЕХ                             │
          └─────────────────┬─────────────────┘
                            │
┌───────────────────────────┴──────────────────────────────────┐
│ RESULT: uid=0(root) в init_user_ns VM                        │
│ • 2 токена хранилищ                                          │
│ • все Cloudflare ID                                          │
│ • raw-доступ ко всем 4 дискам                                │
│ • ptrace ко всем процессам                                   │
│ • kallsyms с реальными адресами                              │
└──────────────────────────────────────────────────────────────┘
                            │
          ┌─────────────────┴─────────────────┐
          │ Этап 4: попытка выхода на хост    │
          │ ✗ VSOCK (EINVAL)                  │
          │ ✗ KVM (ABI вырезан)               │
          │ ✗ /dev/mem (STRICT_DEVMEM)        │
          │ ✗ модули (CONFIG_MODULES=n)       │
          │ ✗ LPE 2026 (все неприменимы)      │
          │ ТУПИК                             │
          └───────────────────────────────────┘
```

---

## 14. Оценка

**Что было уязвимостью:** ничего. Root получен через легитимный механизм платформы.

**Что было архитектурной слабостью:** контейнер не изолирован по `user` namespace, работает с 41 capability и без seccomp. Это означает, что **компрометация любой задачи = компрометация всей VM**.

**Что удержало границу:** вырезанный KVM ABI, отсутствие модулей ядра, минимальная сборка без исторических LPE-поверхностей.

**Практический вывод:** платформа защищена не конфигурацией контейнера, а тем, что за ним нет ничего достижимого. (Defense by absence — защита отсутствием.)

Такая защита работает ровно до тех пор, пока не появится уязвимость в чём-то, что присутствует: KVM, virtio, ядро 6.18.x, сетевой стек.

---

**Конец отчёта №3.**
