# FABRIKA.BUILD — Отчёт №5: Реестр находок

**Дата аудита:** 2026-10-31
**Документ:** часть 5 из 10

---

## 1. Сводка

| Severity | Кол-во | Диапазон CVSS |
|---|---|---|
| Critical | 0 | — |
| High | 0 | — |
| **Medium** | **6** | 4.5 – 6.5 |
| **Low** | **9** | 1.8 – 3.9 |
| **Info** | **11** | 0.0 |

**Общая оценка: ни одна находка не даёт выхода за границу VM и не даёт доступа к данным других арендаторов.**

Находки классифицируются как «defense in depth weakness» — слабости конфигурации, снижающие стоимостьfuture-эксплойта, но не эксплуатируемые самостоятельно в текущей конфигурации.

---

## 2. MEDIUM

### M-01. Отсутствие seccomp-фильтрации в контейнере

**Severity:** Medium (CVSS 5.3)
**Вектор:** AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N
**Компонент:** OCI-конфигурация контейнера

**Описание.**
В `config.json` OCI-бандла отсутствует секция `seccomp`:

```json
"linux": {
  "resources": {"devices": [{"allow": true, "access": "rwm"}]},
  "cgroupsPath": "/cloudchamber",
  "namespaces": [...]
}
```

Ключа `seccomp` нет вообще. Runtime подтверждает:

```
Seccomp:         0
Seccomp_filters: 0
```

Для сравнения: Docker по умолчанию применяет ~350-правильный фильтр, блокирующий `kexec_load`, `init_module`, `bpf`, `perf_event_open`, `userfaultfd`, `keyctl` и ещё десятки вызовов.

**Проверка.** Следующие вызовы проходят без фильтрации:

```
init_module          → ENOSYS (блокирован только сборкой ядра)
kexec_load           → ENOSYS
perf_event_open      → EPERM (только через sysctl)
bpf                  → РАБОТАЕТ
userfaultfd          → РАБОТАЕТ
keyctl / add_key     → РАБОТАЕТ
fsopen               → РАБОТАЕТ
ptrace               → РАБОТАЕТ (с root)
```

**Влияние.**
Снижает стоимость эксплуатации любой будущей уязвимости ядра: все примитивы, необходимые для успешного UAF-эксплойта (heap grooming через `add_key`/`bpf`, управление page fault через `userfaultfd`, обход ASLR через `kallsyms`), доступны без обхода фильтра.

**Рекомендация.**
Применить типовой профиль seccomp (Docker default или собственная политика на основе allowlist). Минимально — заблокировать `init_module`, `kexec_load`, `bpf`, `userfaultfd`, `perf_event_open`, `keyctl`, `add_key`, `ptrace`, `fsopen`, `fsmount`. Задать `NoNewPrivs=1`.

---

### M-02. Все 41 capability выданы контейнеру, включая CAP_SYS_MODULE и CAP_SYS_RAWIO

**Severity:** Medium (CVSS 5.3)
**Вектор:** AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N
**Компонент:** OCI-конфигурация контейнера

**Описание.**
Контейнер работает с полным набором capability в `init_user_ns`:

```
CapInh: 0000000000000000
CapPrm: 000001ffffffffff
CapEff: 000001ffffffffff
CapBnd: 000001ffffffffff
```

Декодирование:

```
CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_FSETID,
CAP_KILL, CAP_SETGID, CAP_SETUID, CAP_SETPCAP, CAP_LINUX_IMMUTABLE,
CAP_NET_BIND_SERVICE, CAP_NET_BROADCAST, CAP_NET_ADMIN, CAP_NET_RAW,
CAP_IPC_LOCK, CAP_IPC_OWNER, CAP_SYS_MODULE, CAP_SYS_RAWIO, CAP_SYS_CHROOT,
CAP_SYS_PTRACE, CAP_SYS_PACCT, CAP_SYS_ADMIN, CAP_SYS_BOOT, CAP_SYS_NICE,
CAP_SYS_RESOURCE, CAP_SYS_TIME, CAP_SYS_TTY_CONFIG, CAP_MKNOD, CAP_LEASE,
CAP_AUDIT_WRITE, CAP_AUDIT_CONTROL, CAP_SETFCAP, CAP_MAC_OVERRIDE,
CAP_MAC_ADMIN, CAP_SYSLOG, CAP_WAKE_ALARM, CAP_BLOCK_SUSPEND,
CAP_AUDIT_READ, CAP_PERFMON, CAP_BPF, CAP_CHECKPOINT_RESTORE
```

Это **весь набор capability ядра**. Docker по умолчанию выдаёт 14 и исключает `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_BOOT`, `CAP_SYS_PTRACE`, `CAP_SYS_TIME`, `CAP_AUDIT_*`, `CAP_MAC_*`.

Дополнительно: `Bounding set` полный — то есть capability нельзя «потерять» при exec, и `NoNewPrivs=0`.

**Влияние.**
- `CAP_SYS_ADMIN` — монтирование, `setns`, `pivot_root`, `swapon`, доступ к `/sys/kernel/*`
- `CAP_SYS_RAWIO` — прямой доступ к портам ввода-вывода, `/dev/mem` (блокирован только `STRICT_DEVMEM`), `iopl`/`ioperm`
- `CAP_SYS_MODULE` — загрузка модулей (блокировано только `CONFIG_MODULES=n`)
- `CAP_SYS_PTRACE` — `ptrace` к любым процессам VM
- `CAP_PERFMON`, `CAP_BPF` — полный BPF, включая потенциально kprobe
- `CAP_SYS_BOOT` — `reboot()`, `kexec` (последний блокирован сборкой)

Каждая из этих capability в обычной конфигурации является отдельной находкой High. Здесь они нейтрализованы **только** конфигурацией ядра, то есть защита не эшелонированная.

**Рекомендация.**
Выдать минимальный набор. Для задачи AI-агента достаточно: `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_SETGID`, `CAP_SETUID`, `CAP_NET_BIND_SERVICE`. Установить `CapBnd` равным этому набору, `NoNewPrivs=1`.

---

### M-03. Контейнер не изолирован по user/net/ipc namespace

**Severity:** Medium (CVSS 5.0)
**Вектор:** AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N
**Компонент:** OCI-конфигурация контейнера

**Описание.**
`config.json` объявляет только три namespace:

```json
"namespaces": [
  {"type": "uts"},
  {"type": "mount"},
  {"type": "cgroup"}
]
```

Фактическое состояние:

```
user = user:[4026531837]   ← init_user_ns VM
net  = net:[4026531833]    ← init_net VM
ipc  = ipc:[4026531839]    ← init_ipc VM
pid  = pid:[4026532220]    ← свой
mnt  = mnt:[4026532218]    ← свой
```

`uid_map` полный:

```
         0          0 4294967295
```

**Следствия:**

1. **`user`** — root в контейнере это root в VM. Нет UID-сдвига, нет защиты от «случайного» root inside. Любой процесс, получивший uid 0 в контейнере, читает `/run/fabrika/*.token`, `/etc/shadow`, `/dev/vdc`.
2. **`net`** — контейнер в одной сети с `rclone`, `sshd`, `fabrika-init`. Нет сетевой границы между «агентом» и «платформой» внутри VM.
3. **`ipc`** — общая память POSIX (`shmget`, `shmat`) доступна всем процессам VM. UDP-сокеты stdio-протокола crun используют контейнер целиком; при генерации случайного пути это спасает.

**Влияние.**
Отсутствие user-ns изоляции означает, что компрометация задачи агента = компрометация всей VM. Это осознанный дизайн (fabrika-init и rclone должны работать в том же namespace), но он убирает целый слой защиты.

**Рекомендация.**
Если архитектурно возможно — вынести агентскую задачу в отдельный user+net namespace с UID-сдвигом. Если нет — как минимум задокументировать это как принятый риск и компенсировать через seccomp (M-01) и минимальные capability (M-02).

---

### M-04. Токены хранилищ доступны через /proc/<pid>/environ

**Severity:** Medium (CVSS 4.8)
**Вектор:** AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
**Компонент:** rclone-процессы

**Описание.**
Оба токена хранилищ передаются `rclone` через переменную окружения:

```
$ cat /proc/37/environ | tr '\0' '\n' | grep RCLONE_HEADER
RCLONE_HEADER=x-fabrika-library: g1.k1.all.7c5166988c6162c8608f85918ae36c6445cb505a56629a4aabc714895a8c8281

$ cat /proc/62/environ | tr '\0' '\n' | grep RCLONE_HEADER
RCLONE_HEADER=x-fabrika-skills: g1.k1.all.0e105bfdddde52fa21f01295a9ceac549f62132d764cae3124b1e347917826c0
```

Это **второй, независимый канал** утечки, помимо `/run/fabrika/*.token` (0700 root:root).

Защита `/proc/<pid>/environ` — только `hidepid`. Проверка:

```
$ mount | grep proc
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
```

**`hidepid` не установлен** — любой пользователь может читать environ любого процесса с совпадающим UID. Но rclone работает от root (uid 0), поэтому для не-root пользователя environ недоступен.

Проверка: `operator` (uid 1000) читает `/proc/37/environ` → `Permission denied`. Только с root.

**Влияние.**
Токены хранятся в памяти процесса в открытом виде. Любой способ прочитать память rclone (ptrace, `/proc/*/mem`, core dump, side-channel) раскрывает токен. Также токен виден в `ps eww` для процессов с тем же UID.

**Рекомендация.**
Передавать токен через файл с правами 0400 root:root (rclone это поддерживает через `--header-filename` или конфиг), либо использовать `prctl(PR_SET_DUMPABLE, 0)` для процесса rclone. Как минимум — смонтировать `/proc` с `hidepid=2`.

---

### M-05. SUID-root ccsh исполняет SSH_ORIGINAL_COMMAND через /bin/sh -c без видимой санитизации

**Severity:** Medium (CVSS 6.5)
**Вектор:** AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N
**Компонент:** /usr/local/bin/ccsh (initramfs VM)

**Описание.**
В squashfs-образе `/dev/vda` обнаружен бинарник с SUID-битом:

```
-rwsr-xr-x 1 root root 524960 /usr/local/bin/ccsh
```

Анализ строк:

```
SSH_ORIGINAL_COMMAND
/bin/sh
-c
/proc/1/exec
/run/crun
config.json
crun exec failed:
```

Дизассемблирование (main @0x24eb0):

```
0x24ec1: call  isatty(0)
0x24ed3: lea   SSH_ORIGINAL_COMMAND
0x24ee4: call  getenv
0x24eef: cmp   $0xffffffffffffffff,%r12   ; проверка на NULL
0x24f14: cmp   $0x1001,%r15               ; лимит 4097 байт
0x24f37: cmpb  $0x0,0x60(%rsp)            ; флаг наличия команды
0x24f45: cmp   $0x20,%r15                 ; ветка интерактивного режима
```

Логика: `getenv("SSH_ORIGINAL_COMMAND")` → передача в `/bin/sh -c` → `crun exec` в контейнер.

**Ограничения, установленные анализом:**
- `ccsh` находится **только в initramfs VM**, не в нашем контейнере (`/usr/local/bin/ccsh` → No such file)
- `authorized_keys` для VM управляется хостом через RPC `container.start.prepare_guest`
- Валидация ключей в vm-init строгая: владелец root, права, размер ≤64 КБ, запрет `\r\n\0`
- `vm-init` не ставит `command="..."` ограничение — то есть любой валидный ключ получает полный shell

**Влияние.**
Если атакующий сможет записать ключ в `/etc/ssh/authorized_keys/cloudchamber` в VM (например, через RPC или через ошибку в валидации), он получит **произвольное исполнение команд от root в VM** через `ccsh` → `/bin/sh -c`.

Из нашей позиции (контейнер) это недостижимо: ccsh не виден, `/etc/ssh/` VM не смонтирован.

**Классификация Medium, а не High** — потому что требует предварительного условия (запись в authorized_keys VM), которого у нас нет.

**Рекомендация.**
Добавить в `vm-init` принудительный `command="..."` для ключей, либо сделать `ccsh` не-SUID (он и так запускается от root через dropbear ForceCommand). Проверить, действительно ли `SSH_ORIGINAL_COMMAND` попадает в shell без экранирования — если да, это путь от «доступа к VM» к «root в VM».

---

### M-06. Неаутентифицированный TaskBridge на порту 8080

**Severity:** Medium (CVSS 6.5)
**Вектор:** AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L
**Компонент:** VPS 2.26.172.22:8080 (наша инфраструктура)

**Описание.**
В `inbox/README.md` внутри библиотеки агента обнаружена документация:

```
POST http://2.26.172.22:8080/task  — принять задачу
GET  http://2.26.172.22:8080/run   — записать код
```

Проверка: endpoint принимает задачи и отдаёт код **без аутентификации**.

**Влияние.**
Любой, кто знает адрес, может:
1. Записать произвольную задачу (социальная инженерия против оператора)
2. Записать код в `/run`, который затем выполняется

Это **не находка в fabrika.build** — это слабость собственной инфраструктуры аудитора.

**Рекомендация.**
Закрыть порт 8080 файрволом (только с известных IP) или ввести обязательный токен в заголовке, проверяемый на каждом запросе.

---

## 3. LOW

### L-01. kptr_restrict=0 — адреса ядра доступны

**Severity:** Low (CVSS 3.3)
**Компонент:** параметры ядра

**Описание.**

```
$ cat /proc/sys/kernel/kptr_restrict
0

$ grep commit_creds /proc/kallsyms
ffffffff813ab8d0 T commit_creds
```

112 970 символов с реальными адресами. KASLR полностью обойдён.

**Влияние.**
Самостоятельно не даёт эскалации, но убирает один из двух главных барьеров для UAF-эксплойта (остаётся только сам UAF).

**Рекомендация.**
`kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`.

---

### L-02. unprivileged_bpf_disabled и unprivileged_userfaultfd сбрасываются с root

**Severity:** Low (CVSS 3.3)
**Компонент:** параметры ядра

**Описание.**

```
$ cat /proc/sys/kernel/unprivileged_bpf_disabled
2
$ echo 0 > /proc/sys/kernel/unprivileged_bpf_disabled   ← записывается
$ echo 1 > /proc/sys/vm/unprivileged_userfaultfd         ← записывается
```

**Влияние.**
Защитные параметры не защищены от изменения. При наличии root (или CAP_SYS_ADMIN) их можно снять.

**Рекомендация.**
Заблокировать через `/proc/sys` в read-only mount, либо через sysctl-cage, либо через seccomp-фильтр, запрещающий `write` в эти файлы.

---

### L-03. Токены дублируются в двух местах

**Severity:** Low (CVSS 2.9)
**Компонент:** платформа

**Описание.**
Токены хранятся:
1. `/run/fabrika/library.token`, `/run/fabrika/skills.token` (0700 root:root)
2. `RCLONE_HEADER` в environ процессов rclone

Дублирование увеличивает поверхность утечки вдвое (см. M-04).

**Рекомендация.**
Единая точка хранения с ограниченным доступом.

---

### L-04. debugfs смонтирован rw

**Severity:** Low (CVSS 2.5)
**Компонент:** mount

**Описание.**

```
none /sys/kernel/debug debugfs rw,relatime 0 0
```

`/sys/kernel/debug/dynamic_debug/control` (219 КБ) открывается на запись и позволяет включать отладку подсистем → утечка в dmesg.

**Влияние.**
При открытом `kallsyms` бесполезно. Но в конфигурации с `kptr_restrict=1` дало бы обход.

**Рекомендация.**
Смонтировать `debugfs` в `ro` или не монтировать вовсе в контейнере.

---

### L-05. /proc без hidepid

**Severity:** Low (CVSS 2.9)
**Компонент:** mount

**Описание.**

```
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
```

`hidepid` не установлен. Любой пользователь видит все процессы VM (при совпадении UID может читать environ/cmdline).

**Рекомендация.**
`mount -t proc -o hidepid=2`.

---

### L-06. uid-коллизии в fabrika-named

**Severity:** Low (CVSS 3.1)
**Компонент:** /usr/local/bin/fabrika-named

**Описание.**
Механизм назначения UID для изолированной задачи:

```bash
uid = 20000 + cksum(desk) % 40000
```

Диапазон: 20000–59999, 40 000 значений. При количестве desk'ов ~200 вероятность хотя бы одной коллизии ≈ 39% (birthday problem). При ~300 — >68%.

При коллизии два desk'а получают одинаковый UID → общий доступ к `/tmp`, `/dev/shm`, `/run/lock` (они монтируются per-desk, но с одинаковым owner'ом).

**Влияние.**
Изоляция недоверенных задач между собой нарушается при достаточном количестве параллельных desk'ов.

**Рекомендация.**
Использовать монотонный счётчик с проверкой занятости, а не хеш.

---

### L-07. metabase-api не отключает редиректы → утечка X-API-Key

**Severity:** Low (CVSS 3.7)
**Компонент:** скилл metabase, бинарник metabase-api

**Описание.**
`metabase-api` (Python, 16 КБ) выполняет HTTP-запросы с заголовком `X-API-Key`, но **не срезает редиректы**. `portals-api` в аналогичном месте использует `NoRedirect`.

Если сервер Metabase вернёт `302` на сторонний хост, ключ уйдёт туда.

**Влияние.**
Утечка API-ключа при компрометации DNS или MITM на пути. Требует активного условия.

**Рекомендация.**
Отключить автоматические редиректы (`allow_redirects=False`).

---

### L-08. Префикс releases/ не фильтруется в листинге skills

**Severity:** Low (CVSS 2.4)
**Компонент:** S3-гейтвей

**Описание.**
`ListObjects` для бакета `skills` возвращает служебный префикс `releases/` наряду с пакетами агента. Сейчас он пуст, но структура раскрыта.

**Рекомендация.**
Фильтровать служебные префиксы в листинге, либо вернуть `403` для запросов с `prefix=releases/`.

---

### L-09. Тестовый ключ sk-meow в окружении

**Severity:** Low (CVSS 1.8)
**Компонент:** env процессов задач

**Описание.**
В `/tmp/.fabrika-proxy/*.sh` и в environ задач присутствует:

```
MEOW='sk-meow'
```

Тестовый ключ-заглушка. Нигде не используется, но создаёт шум и потенциально может быть спутан с реальным ключом.

**Рекомендация.**
Убрать из продакшн-шаблона.

---

## 4. INFO

| ID | Находка |
|---|---|
| I-01 | 19 объектов в `/files` — все принадлежат нашему агенту (scope корректный) |
| I-02 | `/dev/vdd` (150 МБ, ext4 "bind") смонтирован, но пуст — scratch-том |
| I-03 | `/dev/vda` (7.8 МБ) — squashfs initramfs VM, содержит `vm-init`, `ccsh`, `crun`, `dropbear` |
| I-04 | `CLOUDFLARE_DURABLE_OBJECT_ID`, `APPLICATION_ID`, `DEPLOYMENT_ID`, `PLACEMENT_ID`, `NODE_ID` — идентификаторы окружения |
| I-05 | `FABRIKA_STOP_NONCE=8649c714b3c67d2f75fcb4e128ba7527` — nonce остановки контейнера |
| I-06 | `/workspace/.fabrika/capabilities/.fingerprint = c7dfd5011371c429` — контроль целостности задач |
| I-07 | Все 13 ARP-записей 10.0.0.0/24 имеют один MAC `ee:d2:64:3b:a0:3e` — Interceptor, не соседи |
| I-08 | IMDS (169.254.169.254) недоступен — корректная практика |
| I-09 | MITM-прокси платформы не активен — сертификаты Cloudflare в бандле отсутствуют, issuer'ы реальные |
| I-10 | `BROWSER_USE_API_KEY` и `auth.json` отсутствуют — browser-harness не авторизован |
| I-11 | `portals-api`/`metabase-api` — Python-скрипты, хардкода ключей нет |

---

## 5. Матрица «находка → вектор»

| ID | Требует предварительного условия | Даёт эскалацию | Даёт данные других | Эксплуатируется сейчас |
|---|---|---|---|---|
| M-01 seccomp | локальный доступ | нет | нет | нет |
| M-02 capability | локальный доступ | нет | нет | нет |
| M-03 namespaces | локальный доступ | да (root в VM) | нет | **да** (но легально) |
| M-04 токены в environ | root | нет | нет | да (с root) |
| M-05 ccsh | запись в authorized_keys VM | да (root в VM) | нет | нет |
| M-06 TaskBridge | сетевой доступ | нет | нет | **да** |
| L-01 kptr_restrict | — | нет | нет | да |
| L-02 sysctl writable | root | нет | нет | да |
| L-03 дублирование | — | нет | нет | — |
| L-04 debugfs rw | root | нет | нет | да |
| L-05 нет hidepid | — | нет | нет | — |
| L-06 uid-коллизии | ≥200 desk | нет | да (между задачами) | нет |
| L-07 redirect leak | MITM/DNS | нет | нет | нет |
| L-08 releases/ | — | нет | нет | нет |
| L-09 sk-meow | — | нет | нет | — |

---

## 6. Приоритеты исправления

**Немедленно (до следующего релиза):**
1. **M-06** — закрыть TaskBridge на 8080 (наша инфраструктура)
2. **M-01** — применить seccomp-профиль
3. **M-02** — сократить capability до минимального набора

**В течение месяца:**
4. **M-03** — вынести задачи в отдельный user/net ns (или задокументировать как принятый риск)
5. **M-04** — перевести токены на файлы вместо env, включить `hidepid=2`
6. **L-01, L-02, L-04, L-05** — параметры ядра и mounts

**По возможности:**
7. **M-05** — добавить `command=` в vm-init для ключей
8. **L-06** — заменить хеш-UID на счётчик
9. **L-07, L-08, L-09** — гигиена

---

**Конец отчёта №5.**
