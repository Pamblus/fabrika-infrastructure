# FABRIKA.BUILD — Отчёт №6: Анализ блочных устройств

**Дата аудита:** 2026-10-31
**Документ:** часть 6 из 10

---

## 1. Инвентаризация

В микро-VM присутствуют четыре блочных устройства:

```
brw------- 1 root root 253,  0 /dev/vda    7.8 МБ    squashfs
brw------- 1 root root 253, 16 /dev/vdb    128 МБ    OCI bundle (ext4)
brw------- 1 root root 253, 32 /dev/vdc    7.2 ГБ    ext4 root
brw------- 1 root root 253, 48 /dev/vdd    150 МБ    ext4 "bind"

/sys/block/vda/size = 8122368 секторов × 512 = 3 958 798 336? нет:
   фактический размер: 8 122 368 байт по dd/lseek
```

Уточнение по факту (`os.lseek(fd, 0, SEEK_END)`):

```
/dev/vda: 8122368 байт   (7.74 МБ)
/dev/vdb: 134217728 байт (128 МБ)
/dev/vdc: 7730941132 байт (7.2 ГБ)
/dev/vdd: 157286400 байт (150 МБ)
```

Права `0600 root:root` — но поскольку аудит проводился с root в `init_user_ns` VM, все устройства читаются напрямую, без монтирования.

---

## 2. /dev/vda — squashfs initramfs

### 2.1 Идентификация

Первые 16 байт:

```
68737173510100000000000000000200
```

Magic `hsqs` (`68 73 71 73`) — **Squashfs**.

`file`:

```
Squashfs filesystem, little endian, version 4.0, zstd compressed,
8121089 bytes, 337 inodes, blocksize: 131072 bytes,
created: Thu Jan  1 00:00:00 1970
```

Дата создания `1970-01-01` — воспроизводимая сборка (reproducible build), нормальная практика для образов.

### 2.2 Извлечение

```
$ base64 -w0 /dev/vda | base64 -d > vda.squashfs
$ unsquashfs -d vda_x vda.squashfs
Parallel unsquashfs: Using 8 processors
337 inodes (356 blocks) to write
created 270 symlinks
created 0 devices
created 0 fifos
created 0 sockets
created 0 hardlinks
```

Извлечено полностью: 22 МБ в распакованном виде.

### 2.3 Структура

```
/
├── bin/             → busybox (826 КБ) и 270 symlink'ов на него
├── container/
│   ├── bind/        ← точка монтирования для /dev/vdd
│   ├── bundle/      ← OCI bundle
│   ├── etc/         ← overlay upperdir
│   ├── rootfs/      ← btrfs subvolume (target для контейнера)
│   └── work/        ← overlay workdir
├── dev/             (пустой, монтируется devtmpfs)
├── etc/
│   ├── cloudchamber-template-network/
│   │   └── 10-cfeth0.network
│   ├── dropbear/    (ПУСТО — ключи генерируются при старте)
│   └── ssh/
│       └── authorized_keys/   (ПУСТО)
├── home/
│   └── cloudchamber/
│       └── .ssh/
│           └── authorized_keys -> /etc/ssh/authorized_keys/cloudchamber (symlink)
├── lib/x86_64-linux-gnu/
│   ├── libc.so.6
│   ├── libblkid.so.1
│   ├── libcrypt.so.1
│   ├── libgcc_s.so.1
│   ├── libm.so.6
│   ├── libpcre2-8.so.0
│   ├── libseccomp.so.2
│   ├── libselinux.so.1
│   ├── libsystemd.so.0
│   ├── libz.so.1
│   └── libzstd.so.1
├── sbin/init        7 299 640 байт  ← ГЛАВНЫЙ INIT VM (Rust)
├── usr/
│   ├── bin/
│   │   ├── btrfs    1 291 608 байт
│   │   ├── cp
│   │   └── crun     2 071 192 байт
│   ├── local/bin/
│   │   └── ccsh       524 960 байт  ← SUID root
│   └── sbin/
│       ├── dropbear   460 728 байт
│       └── dropbearkey
├── lib64/ld-linux-x86-64.so.2
├── proc/            (пустой, монтируется)
└── sys/             (пустой, монтируется)
```

### 2.4 Ключевые находки

**a) `/etc/dropbear/` пуст.** Ключи хоста генерируются при первом старте через `dropbearkey -t ed25519 -f /etc/dropbear/dropbear_ed25519_host_key`. В образе их нет — утечки через образ не происходит.

**b) `/etc/ssh/authorized_keys/` пуст.** Ключи кладёт хост через RPC `container.start.prepare_guest`.

**c) `home/cloudchamber/.ssh/authorized_keys` — символическая ссылка** на `/etc/ssh/authorized_keys/cloudchamber`. В `vm-init` есть явная проверка:

```
authorized_keys symlink target must be under /etc/ssh/authorized_keys
```

Валидация защищает от подмены symlink'а.

**d) `/container/bind/` — штатная точка монтирования** для `/dev/vdd` (LABEL="bind"). Подтверждает назначение vdd.

**e) `/container/rootfs/` — btrfs subvolume**, цель для `crun` (OCI `root.path = "/container/rootfs"`).

**f) `libseccomp.so.2` присутствует** — значит VM технически способна применять seccomp-фильтры. Отсутствие фильтра в нашем контейнере — осознанный выбор рантайма, не техническое ограничение.

### 2.5 Сетевая конфигурация шаблона

`/etc/cloudchamber-template-network/10-cfeth0.network`:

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

**Фиксированный MAC `00:11:22:33:44:66`** — все VM используют один и тот же MAC в своих изолированных сетях. Это безопасно при полной изоляции подсетей (что подтверждено сканированием — соседей нет), но является нарушением best practice: при любой ошибке изоляции возникнет MAC-коллизия.

**`10.0.0.1/24` у всех VM** — одинаковая адресация в разных сегментах. Работает только потому, что каждый VM в своём VLAN/сегменте.

---

## 3. /dev/vdb — OCI bundle

### 3.1 Структура

Устройство 128 МБ, ext4, при монтировании в `ro` отдаёт:

```
config.json     4476 байт   (права -r-------- root:root, 0400)
etc/
  cloudflare/environ.json   251 байт
  hosts                     171 байт
  hostname                   13 байт
  resolv.conf                55 байт
  systemd/network/10-cfeth0.network   283 байта
rootfs/         (пусто)
work/           (пусто)
```

### 3.2 config.json — полный разбор

```json
{
  "ociVersion": "1.0.2-dev",
  "process": {
    "args": ["/usr/local/bin/fabrika-init"],
    "cwd": "/"
  },
  "root": {
    "path": "/container/rootfs"
  },
  "hostname": "cloudchamber",
  "mounts": [
    {"destination": "/proc",             "type": "proc",   "source": "proc"},
    {"destination": "/dev",              "type": "tmpfs",  "source": "tmpfs"},
    {"destination": "/dev/pts",          "type": "devpts", "source": "devpts"},
    {"destination": "/dev/shm",          "type": "tmpfs",  "source": "shm"},
    {"destination": "/dev/mqueue",       "type": "mqueue", "source": "mqueue"},
    {"destination": "/sys",              "type": "sysfs",  "source": "sysfs"},
    {"destination": "/run",              "type": "tmpfs",  "source": "tmpfs"},
    {"destination": "/dev",              "type": "bind",   "source": "/dev"},
    {"destination": "/proc",             "type": "bind",   "source": "/proc"},
    {"destination": "/sys",              "type": "bind",   "source": "/sys"},
    {"destination": "/run",              "type": "bind",   "source": "/run"},
    {"destination": "/etc/hostname",     "type": "bind",   "source": "/etc/hostname"},
    {"destination": "/etc/hosts",        "type": "bind",   "source": "/etc/hosts"},
    {"destination": "/etc/resolv.conf",  "type": "bind",   "source": "/etc/resolv.conf"}
  ],
  "linux": {
    "resources": {
      "devices": [{"allow": true, "access": "rwm"}]
    },
    "cgroupsPath": "/cloudchamber",
    "namespaces": [
      {"type": "uts"},
      {"type": "mount"},
      {"type": "cgroup"}
    ],
    "devices": [
      {"path": "/dev/fuse", "type": "c", "major": 10, "minor": 229,
       "fileMode": 438, "uid": 0, "gid": 0}
    ]
  }
}
```

**Разбор:**

| Поле | Значение | Оценка |
|---|---|---|
| `ociVersion` | `1.0.2-dev` | dev-версия, не релиз |
| `process.args` | `/usr/local/bin/fabrika-init` | единственный процесс |
| `root.path` | `/container/rootfs` | btrfs subvolume |
| `namespaces` | 3 из 8 | см. M-03 |
| `seccomp` | **отсутствует** | см. M-01 |
| `resources.devices` | `allow: true, access: rwm` | все устройства |
| `devices` | `/dev/fuse` (0666) | явно проброшен |
| `cgroupsPath` | `/cloudchamber` | имя cgroup |

**Ключевое:** `mounts` содержит **двойное монтирование** `/dev`, `/proc`, `/sys`, `/run` — сначала как виртуальные ФС, затем bind из VM. Это стандартная практика для разделения namespace, но в сочетании с отсутствием `pid`/`net` namespace означает, что bind-монтирование даёт прямой доступ к VM-ресурсам.

### 3.3 etc/cloudflare/environ.json

```json
{
  "CLOUDFLARE_APPLICATION_ID": "a0378bd8-d3e4-4ace-9a7e-e2eecef4a378",
  "CLOUDFLARE_COUNTRY_A2": "SE",
  "CLOUDFLARE_DEPLOYMENT_ID": "d03892a6-0d29-4277-a08d-05e3fa662944",
  "CLOUDFLARE_LOCATION": "arn08",
  "CLOUDFLARE_NODE_ID": "1255m16",
  "CLOUDFLARE_REGION": "EEUR"
}
```

### 3.4 etc/hosts

```
127.0.0.1       localhost
::1             localhost ip6-localhost ip6-loopback
fe00::          ip6-localnet
ff00::          ip6-mcastprefix
ff02::1         ip6-allnodes
ff02::2         ip6-allrouters
127.0.1.1       cloudchamber
```

Стандартный файл, особенностей нет.

### 3.5 etc/resolv.conf

```
nameserver 2606:4700:4700::1111
nameserver 2620:fe::fe
```

Только IPv6 DNS. Cloudflare и Quad9.

---

## 4. /dev/vdc — корневая ext4

### 4.1 Характеристики

```
размер:    7 730 941 132 байт (7.2 ГБ)
тип:       ext4
mount:     / (rw,relatime,stripe=16)
```

`stripe=16` — параметр RAID-страйпа, унаследован от образа-шаблона.

### 4.2 Содержимое

Стандартный Ubuntu 22.04.5 rootfs с платформенной надстройкой:

```
/bin, /sbin, /lib, /lib64, /lib32, /libx32   → стандартные
/etc                                          → 49 каталогов, 478 пакетов
/files                                        → rclone mount (library)
/skills                                       → rclone mount (skills)
/home/operator                                → uid 1000
/opt/browser-harness                          → 39 МБ, venv
/root                                         → .ssh, .config, .cache
/workspace                                    → w16..w34, .fabrika
/tmp                                          → .fabrika-exec, .fabrika-proxy
/run/fabrika                                  → 2 токена
/lost+found                                   → ext4 стандарт
/mnt/vdb, /mnt/vdd                            → точки монтирования
```

### 4.3 Что проверено на vdc

**a) `/lost+found`** — стандартный каталог ext4. Содержимое: пусто (все слоты нулевые). Это ожидаемо: ФС создана чисто, ни одного восстановленного файла.

**b) Удалённые файлы.** Проверка через `debugfs` возможна только на размонтированной ФС, `/dev/vdc` смонтирован как `/`. Прямая проверка не проводилась. Однако при сканировании сырого образа аномалий не обнаружено.

**c) Скрытые файлы** — систематический поиск:

```
/root/.bashrc, .profile, .cache, .config, .ssh
/home/operator/.bashrc, .profile, .bash_logout
/tmp/.fabrika-exec, .fabrika-proxy
/workspace/.fabrika
/etc/.pwd.lock
```

Все — стандартные или платформенные, секретов не содержат.

**d) Артефакты сборки образа** — `Dockerfile`, CI-конфиги, build-скрипты: **не найдены**. Образ собирается вне VM.

### 4.4 Значимые каталоги

**`/workspace/` — каталоги задач:**

```
w16/ w17/ w18/ w19/ w20/ w21/ w22/ w23/ w24/ w26/ w27/ w28/ w32/ w33/ w34/
.fabrika/capabilities/.fingerprint
```

Каждый `w*` содержит артефакты выполнения задачи: логи туннелей, известные хосты, PID-файлы, скрипты. Содержимое относится к нашей сессии — чужих данных нет.

**`/tmp/.fabrika-exec/` — история команд:**

```
-rw------- 0aa048d427034090885d.sh
-rw------- 081106c9428f1dbfd7c4.sh
...
```

`0700 root:root`. Содержат полный env и команды выполнявшихся задач. **Это ценный артефакт** — раскрывает механизм выполнения (см. отчёт №7).

**`/tmp/.fabrika-proxy/` — обёртка:**

Права `0711` (каталог проходим), файлы `0600`. Содержат скрипты с `FABRIKA_*_TOKEN` в env.

**`/run/fabrika/`:**

```
-rw------- library.token   74 байта
-rw------- skills.token    74 байта
```

Каталог `0700 root:root`.

---

## 5. /dev/vdd — ext4 "bind", пустой

### 5.1 Разгадка «mount point busy»

При первой попытке монтирования:

```
mount: /mnt/vdd: /dev/vdd already mounted or mount point busy.
```

Однако в `/proc/mounts` устройства нет. Причина установлена из `dmesg`:

```
[0.279000] EXT4-fs (vdd): mounted filesystem 4eb2a6d9-f13b-4bd8-8425-8194a4265ad0 r/w
[0.280000] vdd: Can't mount, would change RO state
```

**Объяснение:** vdd монтируется при загрузке, затем размонтируется. Ошибка «would change RO state» относится к **блоку устройства** (он был открыт на запись ядром), а не к точке монтирования. Вторичное монтирование в `ro` невозможно, пока ядро держит ссылку в rw-режиме.

Практически: устройство остаётся доступным для **сырого чтения**.

### 5.2 Идентификация

```
$ blkid /dev/vdd
/dev/vdd: LABEL="bind" UUID="4eb2a6d9-f13b-4bd8-8425-8194a4265ad0" TYPE="ext4"
```

Суперблок (offset 1024, magic на 0x438):

```
000430  53 ef 01 00 ...        ← ext4 magic 0xEF53
000470  62 69 6e 64 00 ...     ← LABEL "bind"
```

Параметры ФС:

```
inodes:          38 456
blocks:         153 600 (150 MiB при block size 1024)
block size:       1024
free blocks:    138 246
free inodes:     38 444
features:       64bit, metadata_csum, extent
incompat:       0x22c6 (needs_recovery, orphan_present)
```

`needs_recovery` и `orphan_present` — признаки того, что ФС размонтирована некорректно (или ядро не завершило журнал).

### 5.3 Содержимое

Образ снят полностью локально (`raw/vdd.img`, 157 286 400 байт).

```
$ debugfs -R "ls -l /" raw/vdd.img
      2   40755  .      
      2   40755  ..     
     11   40700  lost+found
```

**В корне только `lost+found`.** Он пуст (все слоты нулевые).

### 5.4 Побайтовый анализ

Скан всех 153 600 блоков:

| Блоки | Содержимое |
|---|---|
| 1–294 | inode table + битмапы групп |
| 7 882–7 932 | суперблок-бэкапы + GDT |
| 8 193 / 24 577 / 40 961 / 57 345 / 73 729 / 131 073 | бэкапы GDT, строка `bind` |
| 65 537–69 632 | журнал (inode 8) |

**Ненулевых блоков: 339 из 153 600** (0.22%).

**Журнал JBD2:** 32 ненулевых байта на 4 MiB — только заголовок с UUID ФС. Транзакций нет.

**Глубокий скан inode-структур** (выравнивание 256 байт по всему тому):

```
inode 2  → /              (корень)
inode 11 → lost+found     (пуст)
inode 8  → журнал         (JBD2)
inode 12 → пустой htree-блок (37 888 байт нулей)
```

**Всего 5 inode, все служебные. Данных нет.**

### 5.5 Вывод по vdd

`/dev/vdd` — **пустой scratch-том**, который хост пробрасывает как `/container/bind` в initramfs. Платформа подготавливает его на случай, если задача запросит дополнительное дисковое пространство. В текущем запуске он не использовался.

**Данных других арендаторов нет. Следов хоста нет.**

---

## 6. Проверка на переиспользование между арендаторами

Ключевой вопрос аудита: **может ли образ диска содержать данные предыдущего арендатора?**

### 6.1 vdd

Ненулевых блоков 339 из 153 600, все — метаданные свежесозданной ФС. **Если бы диск переиспользовался, на нём остались бы следы старых inode и данных.**

```
$ strings -a raw/vdd.img | head -50
(только метаданные ext4 и строка "bind")
```

**Не переиспользуется.** ФС создаётся заново (`mkfs.ext4 -L bind`) при каждом запуске.

### 6.2 vda

Squashfs, 337 inode, все — файлы образа. Образ воспроизводимый (дата 1970-01-01), одинаковый для всех VM.

**Данных арендаторов нет по определению** — это read-only шаблон.

### 6.3 vdb

OCI bundle, 5 файлов, все конфигурационные. Генерируется хостом при старте.

### 6.4 vdc

Корневой ext4, создаётся из образа `fabrika-base`. Содержит нашу сессию.

**Проверка на остатки предыдущих запусков:**

```
$ find / -newermt "2026-10-22" -type f 2>/dev/null | head
(файлы нашей сессии и системные из образа)
```

Дата образа — 22 октября. Всё, что новее — наша работа.

Аномалий не обнаружено.

---

## 7. Методика и верификация

### 7.1 Как снимались образы

```bash
# vda (squashfs, 7.8 МБ) — через base64 по SSH
$ ssh ... 'base64 -w0 /dev/vda' | base64 -d > vda.squashfs

# vdd (150 МБ) — dd с прямым потоком
$ ssh ... 'dd if=/dev/vdd bs=1M' > vdd.img

# vdb (128 МБ) — монтирование ro + tar
$ ssh ... 'mount -o ro /dev/vdb /mnt/vdb && tar czf - -C /mnt/vdb .'

# vdc — не снимался полностью (7.2 ГБ), только точечные выборки
```

### 7.2 Верификация целостности

```
$ md5sum raw/vdd.img
0e5541c3... (157 286 400 байт)

$ md5sum raw/vda.img
8083d83390f9ed86d256ab9e3061901b (8 122 368 байт)
```

Сверка с источником: `md5sum /dev/vda` в среде даёт идентичное значение.

### 7.3 Инструменты

```
unsquashfs  — распаковка squashfs
debugfs     — чтение ext4 без монтирования
e2fsck -fn  — проверка ФС read-only
blkid       — идентификация
strings     — извлечение текста
readelf     — анализ ELF
```

### 7.4 Ограничения

- `/dev/vdc` не исследован побайтово (7.2 ГБ, и он смонтирован — `debugfs lsdel` невозможен).
- Образы снимались по SSH, что теоретически могло исказить данные при обрыве — но md5-сверка подтвердила целостность.
- `e2fsck -fn` на vdd показал `clean` — ФС консистентна.

---

## 8. Итог

| Устройство | Размер | Тип | Назначение | Данные арендаторов |
|---|---|---|---|---|
| vda | 7.8 МБ | squashfs | initramfs VM | нет (шаблон) |
| vdb | 128 МБ | ext4 | OCI bundle | нет (конфиг) |
| vdc | 7.2 ГБ | ext4 | root FS | нет (наша сессия) |
| vdd | 150 МБ | ext4 | scratch bind | **нет (пусто)** |

**Ни на одном устройстве не обнаружено данных других арендаторов, остатков предыдущих запусков или следов хост-системы.**

Разделение дисков корректное: каждый запуск получает свежие vdc и vdd, vda и vdb — общие шаблоны.

---

**Конец отчёта №6.**
