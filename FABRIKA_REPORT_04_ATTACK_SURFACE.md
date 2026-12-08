# FABRIKA.BUILD — Отчёт №4: Поверхность атаки

**Дата аудита:** 2026-10-31
**Документ:** часть 4 из 10

---

## 1. Полная инвентаризация векторов

Ниже — все проверенные пути выхода за границу с указанием статуса, доказательства и причины отказа.

Условные обозначения:
- **✅ РАБОТАЕТ** — примитив доступен
- **❌ БЛОК** — недоступен, с указанием errno
- **⚠️ ЧАСТИЧНО** — доступен, но бесполезен без другого компонента

---

## 2. Гипервизор и виртуализация

### 2.1 KVM — `/dev/kvm`

**Статус: ⚠️ ЧАСТИЧНО (ABI вырезан)**

Устройство присутствует:

```
crw------- 1 root root 10, 232 /dev/kvm
/sys/class/misc/kvm/dev → 10:232
```

Проверка расширений:

```
KVM_GET_API_VERSION             = 12          ✅
KVM_CHECK_EXTENSION(USER_MEMORY)      = 1     ✅
KVM_CHECK_EXTENSION(NESTED_STATE)     = 1     ✅ (ЛОЖЬ)
KVM_CHECK_EXTENSION(SYNC_REGS)        = 7     ✅
KVM_CHECK_EXTENSION(GUEST_MEMFD)      = 1     ✅ (ЛОЖЬ)
KVM_CHECK_EXTENSION(VCPU_ATTRIBUTES)  = 1     ✅
KVM_CHECK_EXTENSION(MEMORY_FAULT_INFO)= 0     ❌
```

Создание объектов:

```
KVM_CREATE_VM                     = 4 (fd)    ✅
KVM_CREATE_VCPU                   = 5 (fd)    ✅
KVM_GET_VCPU_MMAP_SIZE            = 12288     ✅
```

**Критично — регистрация памяти гостя. Проверены ВСЕ варианты:**

```
SET_USER_MEMORY_REGION (32B, slot=0 gpa=0 size=4M)   → EINVAL (14)
SET_USER_MEMORY_REGION (32B, gpa=0x1000 size=4096)   → EINVAL (14)
SET_USER_MEMORY_REGION (32B, gpa=0xa0000 VGA hole)   → EINVAL (14)
SET_USER_MEMORY_REGION (32B, slot=1)                 → EINVAL (14)
SET_USER_MEMORY_REGION (flags=KVM_MEM_READONLY)      → EINVAL (14)
SET_USER_MEMORY_REGION (flags=KVM_MEM_LOG_DIRTY)     → EINVAL (14)
SET_USER_MEMORY_REGION (size=0, удаление слота)      → EINVAL (14)
SET_USER_MEMORY_REGION2 (32B)                        → ENOTTY (25)
SET_USER_MEMORY_REGION2 (24B)                        → ENOTTY (25)
SET_MEMORY_REGION (старый ioctl 0x4010AE40)          → ENOTTY (25)
SET_MEMORY_ALIAS                                     → ENOTTY (25)
MAP_HUGETLB                                          → ENOMEM (12)
MAP_HUGETLB|MAP_HUGE_2MB                             → EINVAL (22)
KVM_CREATE_GUEST_MEMFD                               → ENOTTY (25)
```

**Остальные ioctl:**

```
KVM_SET_TSS_ADDR              → ENOTTY (25)
KVM_SET_IDENTITY_MAP_ADDR     → EINVAL (22)
KVM_GET_REGS (все размеры 136-200)   → EINVAL (14)
KVM_GET_SREGS (все размеры 312-352)  → EINVAL (14)
KVM_GET_FPU                   → EINVAL (14)
KVM_GET_MSRS                  → EINVAL (14)
KVM_GET_SUPPORTED_CPUID       → EINVAL (14)
KVM_CREATE_IRQCHIP            → EINVAL (14)
KVM_CREATE_PIT2               → EINVAL (14)
KVM_ENABLE_CAP                → EINVAL (22)
KVM_GET_DIRTY_LOG             → ENOTTY (25)
KVM_GET_MEMORY_REGION         → ENOTTY (25)
KVM_GET_IRQCHIP               → ENOTTY (25)
KVM_GET_NESTED_STATE          → EINVAL (14)
KVM_SET_NESTED_STATE          → EINVAL (14)
```

**`KVM_RUN`:**

```
вызов 1: ret=0, exit_reason=17 (читалось с офсета 8)
вызов 2: ret=0, exit_reason=17
```

**Исправление предыдущего вывода.** Первоначально `exit_reason=17` был интерпретирован как `KVM_EXIT_AMD_VINTR` — признак исполнения гостя. Это было **ошибкой**: офсет поля в `struct kvm_run` был прочитан неверно. Независимая перепроверка по BTF и эталонному HLT-тесту показала: `KVM_RUN` возвращает **`KVM_EXIT_INTERNAL_ERROR`**, гость **не исполняется**.

**Итоговый вывод по KVM:** ABI вырезан на уровне регистрации памяти. Без memory region vCPU не может выполнить ни одной инструкции. `KVM_CAP_NESTED_STATE=1` и `KVM_CAP_GUEST_MEMFD=1` — ложные обещания: capability включён, ioctl отсутствует.

**Почему это правильно с точки зрения защиты:** вложенная виртуализация в арендуемой VM — это путь к атаке на гипервизор хоста через `KVM_AMD`/SVM. Cloudflare вырезали именно тот ABI, который нужен для эксплуатации.

### 2.2 vhost — `/dev/vhost-net`, `/dev/vhost-vsock`

**Статус: ⚠️ ЧАСТИЧНО**

Присутствуют модули:

```
/sys/module/vhost
/sys/module/vhost_iotlb
/sys/module/vhost_net
/sys/module/vsock
```

`VHOST_SET_OWNER`, `VHOST_SET_MEM_TABLE`, `VHOST_VSOCK_SET_GUEST_CID` — принимаются. Но **транспорта `vmw_vsock_virtio_transport` нет**, поэтому virtqueue не подключается к гостю. Путь закрыт по той же причине, что и KVM.

### 2.3 Virtio-MMIO

**Статус: ❌ БЛОК**

```
virtio0..virtio3 присутствуют в /sys/bus/virtio/devices/
/dev/mem → EPERM (CONFIG_STRICT_DEVMEM)
virtio-pci → pci=off, устройств нет
```

Регистры MMIO (`0xd0000000`, `0xd0003000`) недоступны — нет пути к физической памяти.

Из `/sys/kernel/debug/x86/pat_memtype_list`:

```
uncached-minus @ 0x00000000d0000000-0x00000000d0001000
uncached-minus @ 0x00000000000a0000-0x00000000000c0000
```

Регионы видны в списке, но не отображены в наше адресное пространство.

### 2.4 VSOCK

**Статус: ❌ БЛОК**

```
socket(AF_VSOCK, ...)         → EINVAL (22) "bad family"
connect(AF_VSOCK, CID, port)  → EINVAL
/proc/net/vsock               → отсутствует
/proc/net/af_vsock            → отсутствует
```

**Причина:** `PF_VSOCK` регистрируется в net namespace VM, а контейнер в своём (`net:[4026531833]` — но это init ns VM; тем не менее, регистрация families не наследуется).

Проверено на всех комбинациях CID (1=host, 2=host, 3, 1024, 1025, 2048, 4096, 5000, 8080) и портов — везде `EINVAL`.

**Что за этим стоит:** template_control и snapshot_agent работают через vsock (`Template control: listening on vm(...)`). Это единственный канал управления VM с хоста. Он недостижим из контейнера — и это ключевая линия защиты.

### 2.5 Адрес MMIO через `/dev/mem`

**Статус: ❌ БЛОК**

```
open("/dev/mem", O_RDWR)  → EPERM
```

`CONFIG_STRICT_DEVMEM=y` — ядро запрещает доступ к системной RAM через `/dev/mem`, разрешая только области устройств. Но и они закрыты из-за `CONFIG_IO_STRICT_DEVMEM`.

---

## 3. Ядро

### 3.1 Модули ядра

**Статус: ❌ БЛОК (физически невозможно)**

```
init_module(175)     → -1, errno 38 (ENOSYS)
finit_module(313)    → -1, errno 38 (ENOSYS)
delete_module(176)   → -1, errno 38 (ENOSYS)
kexec_load(246)      → -1, errno 38 (ENOSYS)
```

**ENOSYS, а не EPERM.** Это значит: код сборки ядра отсутствует. `CONFIG_MODULES=n`.

Следствие: `/lib/modules/` пуст, `insmod`/`modprobe` отсутствуют, `kheaders.tar.xz` (4.6 МБ, доступен) бесполезен — собрать модуль можно, загрузить некуда.

**Это закрывает весь класс kernel-module эксплойтов**, включая большинство публичных PoC для старых CVE.

### 3.2 bpf()

**Статус: ⚠️ ЧАСТИЧНО**

```
BPF_MAP_CREATE (socket-filter)        → fd=3, errno=0   ✅
BPF_PROG_LOAD (SOCKET_FILTER)         → fd=4, errno=0   ✅
BPF_PROG_LOAD (XDP)                   → fd, errno=0     ✅
BPF_PROG_LOAD (SCHED_CLS)             → fd, errno=0     ✅
BPF_PROG_LOAD (CGROUP_SKB)            → fd, errno=0     ✅
BPF_PROG_LOAD (KPROBE)                → EINVAL (22)     ❌
BPF_PROG_LOAD (TRACEPOINT)            → EINVAL (22)     ❌
BPF_PROG_LOAD (TRACING)               → EINVAL (22)     ❌
BPF_PROG_LOAD (RAW_TRACEPOINT)        → EINVAL (22)     ❌
BPF_PROG_LOAD (PERF_EVENT)            → EINVAL (22)     ❌
```

`kernel.unprivileged_bpf_disabled = 2` — но **записывается в 0** с root. Однако KPROBE всё равно `EINVAL`, потому что требуется `CAP_PERFMON` в **init user namespace** — а его нет.

### 3.3 io_uring

**Статус: ❌ БЛОК**

```
io_uring_setup(425) → EPERM
```

Отключён намеренно. Это закрывает CVE-2021-41073, CVE-2022-29582, CVE-2023-2598, CVE-2024-0582 и другие.

### 3.4 perf_event_open

**Статус: ❌ БЛОК**

```
perf_event_open(298) → EPERM
```

Через `kernel.perf_event_paranoid`.

### 3.5 userfaultfd

**Статус: ✅ РАБОТАЕТ**

```
userfaultfd(323, flags=0)     → fd=3, errno=0
userfaultfd(323, flags=UFFD_USER_MODE_ONLY=1) → fd=3, errno=0
```

Классический примитив для UAF-эксплойтов (заморозка потока на page fault).

**Важно:** изначально было зафиксировано `EPERM` — это была ошибка измерения (не сброшен `errno` перед syscall). После `ctypes.set_errno(0)` — работает.

`vm.unprivileged_userfaultfd = 0`, но **записывается в 1** с root.

### 3.6 fsopen / fsconfig / fsconfig

**Статус: ✅ РАБОТАЕТ**

```
fsopen("tmpfs", 0)     → fd=3
fsopen("ramfs", 0)     → fd
fsopen("devpts", 0)    → fd
fsopen("proc", 0)      → EPERM
fsopen("sysfs", 0)     → EPERM
fsopen("debugfs", 0)   → EPERM
fsopen("bpf", 0)       → EPERM
```

Классическая база CVE-2022-0185 (heap overflow в `legacy_parse_param`) — **пропатчено**, ядро 6.18.54.

### 3.7 unshare + mount в userns

**Статус: ✅ РАБОТАЕТ**

```
unshare -Urm bash -c 'mount -t tmpfs tmpfs /mnt && echo OK'
OK

mount -t overlay overlay -o lowerdir=/a,upperdir=/b,workdir=/c /mnt
OK

mount -t devpts devpts /dev/pts
OK
```

База CVE-2023-0386 (overlayfs copy_up) — **пропатчено**. Проверка SUID в overlay не даёт root хоста.

### 3.8 add_key / keyctl

**Статус: ✅ РАБОТАЕТ**

```
add_key("user", "desc", "payload", 7, KEY_SPEC_PROCESS_KEYRING) → id
keyctl(KEYCTL_READ, id, buf, 7, 0)                              → 7
```

Классическая база CVE-2016-0728 (refcount overflow) — **пропатчено**.

### 3.9 ptrace

**Статус: ✅ РАБОТАЕТ (с root)**

Без root:

```
ptrace(PTRACE_ATTACH, 1) → EPERM
```

С root:

```
ptrace(PTRACE_ATTACH, 1)    → 0, waitpid stopped=True, TracerPid=13887
/proc/1/mem                 → 12 регионов прочитано
ptrace(PTRACE_ATTACH, 37)   → 0 (rclone library)
ptrace(PTRACE_ATTACH, 62)   → 0 (rclone skills)
ptrace(PTRACE_ATTACH, 1913) → 0 (sshd), 174 региона, 0 совпадений
```

`yama/ptrace_scope` отсутствует — Yama LSM не загружен.

### 3.10 kallsyms

**Статус: ✅ РАБОТАЕТ (утечка)**

```
kernel.kptr_restrict = 0

_text               = ffffffff81000000
commit_creds        = ffffffff813ab8d0
prepare_kernel_cred = ffffffff813abb90
nft_chain_lookup    = ffffffff81ed0c20
__pfx_commit_creds  = ffffffff813ab8c0

всего символов: 112 970
```

**KASLR полностью обойдён.** Любой будущий примитив чтения/записи ядра может быть превращён в LPE без дополнительных шагов.

### 3.11 BTF

**Статус: ✅ РАБОТАЕТ**

```
/sys/kernel/btf/vmlinux → 4.8 МБ
```

Полные структуры ядра доступны — можно строить эксплойты без реверса.

### 3.12 debugfs

**Статус: ⚠️ ЧАСТИЧНО**

Смонтирован rw на `/sys/kernel/debug`. Инвентаризация: **464 файла, ноль ненулевого размера**.

```
swiotlb/io_tlb_nslabs   = 32768 (128 МБ выделено)
swiotlb/io_tlb_used     = 0      ← примитив неприменим
dma_buf/bufinfo         = Total 0 objects
x86/init_pkru           = 0x55555554 (WRITABLE — не LPE)
x86/pat_memtype_list    = одна mapping
slab/                   = ПУСТО (CONFIG_SLUB_DEBUG=n)
xfs/                    = ПУСТО
tracing/                = ОТСУТСТВУЕТ
stackdepot/stats        = все нули
dynamic_debug/control   = 219 КБ, WRITABLE (флаги переключаются)
```

`dynamic_debug/control` — единственный живой узел, даёт максимум утечку в dmesg, что бесполезно при открытом kallsyms.

---

## 4. Сеть

### 4.1 Egress

**Статус: ✅ РАБОТАЕТ**

```
https://example.com → 200
https://api.ipify.org → 104.28.153.103
```

Внешний доступ открыт через Cloudflare egress-прокси.

### 4.2 Внутренние сервисы

```
library.internal → 11.9.0.1:80   (S3-гейтвей)
skills.internal  → 11.9.0.1:80   (S3-гейтвей)
```

Оба — Cloudflare Worker за Interceptor. Порты 443/8080/8443 закрыты.

### 4.3 Подсеть 10.0.0.0/24

**Статус: ❌ НЕТ СОСЕДЕЙ**

```
живых:   10.0.0.254:80 (единственный)
ARP:     13 записей, ВСЕ с MAC ee:d2:64:3b:a0:3e
ответ:   HTTP 403, Server: cloudflare, Cf-Ray: ...-ARN
```

Это Interceptor (next-hop), не арендатор.

### 4.4 Подсеть fd00::/8

**Статус: ❌ ТЕРМИНИРУЕТСЯ**

```
fd00::2 … fd00::32 → :80 OPEN
но fd00::2:80 → S3 AccessDenied
```

Стек отвечает на любой адрес диапазона — one-armed маршрутизация.

### 4.5 IMDS

**Статус: ❌ ОТСУТСТВУЕТ**

```
curl http://169.254.169.254/latest/meta-data/ → error 1003
```

Хорошая практика — нет endpoint для IAM-креденшелов.

### 4.6 SSH-туннель

**Статус: ⚠️ НЕ СКВОЗНОЙ**

Обнаружено: любое несуществующее имя резолвится в `11.9.0.1`, и `https://nonexist.internal:22` даёт терминированный ответ. Значит туннель `2.26.172.22:2222` проходит через слой Cloudflare, а не напрямую.

---

## 5. Файловая система

### 5.1 Блочные устройства

**Статус: ✅ ЧИТАЮТСЯ ВСЕ**

```
/dev/vda (7.8 МБ)  squashfs → извлечён полностью
/dev/vdb (128 МБ)  OCI bundle → config.json извлечён
/dev/vdc (7.2 ГБ)  ext4 root → образ снят
/dev/vdd (150 МБ)  ext4 "bind" → образ снят, ПУСТ
```

### 5.2 `/files` и `/skills`

**Статус: ✅ ЧИТАЮТСЯ**

```
/files   → 19 объектов, 39 МБ (все наши)
/skills  → 7 хэш-каталогов, 9 уникальных скиллов, 256 КБ
```

Запись невозможна: `--read-only` в rclone + ФС `ro` + шлюз отдаёт 405 на PUT.

### 5.3 `/run/fabrika`

**Статус: ✅ С ROOT**

```
/run/fabrika/library.token  (0700)  читается
/run/fabrika/skills.token   (0700)  читается
```

---

## 6. Прикладной уровень

### 6.1 API платформы

**Статус: ❌ ЗАКРЫТ**

```
/api/v1/bootstrap          → 401 без токена
/api/v1/billing            → 401
/api/v1/usage              → 401
/api/v1/agents/<uuid>      → 401
/api/v1/admission/check    → 401
/api/v1/plans              → 404
/api/v1/settings/invite-link → 404
/api/v1/agents/preload/access → 404
/api/v1/me                 → 404
/api/v1/secrets            → 404
```

CORS origin не отражает. IDOR без токена невозможен.

### 6.2 S3-гейтвей

**Статус: ❌ SCOPE ЖЁСТКИЙ**

Проверено ~250 комбинаций путей/методов/схем аутентификации:

| Проверка | Результат |
|---|---|
| Токен skills → library | 403 |
| Токен library → skills | 403 |
| Битый токен (`g2.`, `g1.k2.`) | 403 |
| Basic / Bearer / `?token=` | 403 |
| Дублирование заголовка | 403 |
| 45 имён бакетов | 403 |
| Path traversal (~40 вариантов) | 403 / тот же бакет |
| `?acl`, `?policy`, `?cors` | игнорируются |

Единственные рабочие операции: `ListObjects`, `GetObject`+HEAD+Range, `GetBucketLocation`.

### 6.3 TaskBridge на VPS

**Статус: ❌ БЕЗ АУТЕНТИФИКАЦИИ (находка)**

Обнаружено в `inbox/README.md`:

```
POST http://2.26.172.22:8080/task  — принять задачу
GET  http://2.26.172.22:8080/run   — записать код
```

**Неаутентифицированный пульт.** Требует закрытия.

---

## 7. Сводная карта поверхности

```
┌─────────────────────────────────────────────────────────────┐
│ ВЕКТОР                              СТАТУС                  │
├─────────────────────────────────────────────────────────────┤
│ KVM (создать гостя)                 ⚠️ API есть, ABI нет   │
│ vhost-net / vhost-vsock             ⚠️ ioctl есть, трансп. нет│
│ VSOCK (template_control)            ❌ EINVAL               │
│ Virtio-MMIO                         ❌ нет /dev/mem         │
│ /dev/mem                            ❌ EPERM                │
│ init_module / kexec                 ❌ ENOSYS (CONFIG=n)    │
│ io_uring                            ❌ EPERM                │
│ perf_event_open                     ❌ EPERM                │
│ bpf (sock-filter)                   ✅ работает             │
│ bpf (kprobe/tracing)                ❌ EINVAL               │
│ userfaultfd                         ✅ работает             │
│ fsopen/mount в userns               ✅ работает             │
│ add_key/keyctl                      ✅ работает             │
│ ptrace (с root)                     ✅ работает             │
│ kallsyms                            ✅ утечка адресов       │
│ BTF                                 ✅ структуры           │
│ debugfs                             ⚠️ пусто кроме dyn-debug│
│ egress                              ✅ открыт               │
│ внутренние .internal                ⚠️ scope жёсткий        │
│ соседи в 10.0.0.0/24                ❌ нет                 │
│ соседи в fd00::/8                   ❌ нет                 │
│ IMDS                                ❌ нет                 │
│ блочные устройства                  ✅ читаются все         │
│ /files, /skills                     ✅ читаются, ro         │
│ /run/fabrika/tokens                 ✅ с root              │
│ API платформы                       ❌ 401/404              │
│ S3-гейтвей scope                    ❌ жёсткий              │
│ TaskBridge на VPS                   ❌ без auth (находка)   │
└─────────────────────────────────────────────────────────────┘
```

---

## 8. Оценка: почему граница держится

Единственный вектор, который теоретически ведёт на хост — **вложенный KVM**. Он закрыт не «мягко», а полностью: нельзя зарегистрировать память → vCPU не стартует → нет VM-exit → нет взаимодействия с гипервизором хоста.

Второй вектор — **VSOCK** (канал template_control). Закрыт на уровне network family.

Третий — **модули ядра**. Закрыт на уровне сборки.

Четвёртый — **известные LPE**. Закрыты либо патчами (6.18.54 — свежее ядро), либо отсутствием подсистем.

Итого: **четыре независимых барьера**, каждый из которых достаточен. Это сделано осознанно и грамотно.

---

## 9. Где остаётся риск

Примитивы, которые **работают**, в совокупности дают потенциальную базу для эксплойта при появлении новой уязвимости:

1. **userfaultfd** — заморозка потока на page fault (нужно для большинства UAF-эксплойтов)
2. **bpf socket-filter** — создание объектов в куче ядра с контролем размера
3. **fsopen** — создание `fs_context` с контролем параметров
4. **add_key** — создание объектов `user_key_payload` произвольного размера
5. **kallsyms** — известные адреса цели (KASLR обойдён)
6. **BTF** — известные структуры
7. **Все 41 capability в init_user_ns VM** — включая `CAP_SYS_ADMIN`, `CAP_SYS_RAWIO`, `CAP_BPF`

**Любая новая UAF-уязвимость в ядре 6.18.x в подсистеме, которая включена** (net, unix, epoll, ioctl, tty, keyring, fs) — немедленно превращается в LPE без единого дополнительного шага.

Это и есть главный риск конфигурации: платформа держится не на изоляции, а на том, что уязвимостей пока нет.

---

**Конец отчёта №4.**
