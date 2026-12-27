# crate

Crate — контейнеризатор для FreeBSD. Пакує застосунки та сервіси в ізольовані самодостатні контейнери (файли `.crate`) і запускає їх у виділених FreeBSD jail з автоматичною мережею, файрволом та очищенням ресурсів.

Контейнери Crate містять все необхідне для запуску — потрібні лише виконуваний файл `crate` та ядро FreeBSD.

**Мова:** C++17 | **Ліцензія:** BSD 3-Clause | **Статус:** Alpha (активна розробка з 2026; на реальному залізі ще не тестувався)

[English version](README.md) | [Порівняння з BastilleBSD](docs/research/COMPARISON-BASTILLEBSD_UK.md)

## Можливості

### Керування контейнерами
* **34 команди**: `create`, `run`, `validate`, `snapshot`, `list`, `info`, `console`, `clean`, `export`, `import`, `gui`, `stack`, `stats`, `logs`, `stop`, `restart`, `top`, `inter-dns`, `vpn`, `inspect`, `migrate`, `backup`, `backup-prune`, `restore`, `replicate`, `template`, `retune`, `throttle`, `doctor`, `vm-wrap`, `update`, `profile-from-trace`, `audit`, `wrap` — усі описані в `crate(5)`
* **YAML-специфікація** з успадкуванням шаблонів (`--template`)
* **Інтеграція з ZFS**: знімки (create/list/restore/delete/diff), COW-клони, шифрування (AES-256-GCM/CCM, AES-128), підключення datasets
* **Copy-on-Write**: ефемерний або персистентний режим через ZFS clone або unionfs
* **Експорт/Імпорт**: запущені контейнери в `.crate` архіви з SHA256-валідацією, захистом від traversal, перевіркою версії ОС
* **Перелік контейнерів** у таблиці або JSON (`crate list -j`)
* **Інтерактивна консоль** (`crate console TARGET`)
* **pkgbase** для FreeBSD 16+ (`--use-pkgbase`)

### Графіка та робочий стіл
* **5 режимів X11**: shared (X11 хоста), nested (Xephyr), headless (Xvfb), GPU (DRM leasing з nvidia/amdgpu/intel), none
* **VNC**: x11vnc з паролем, автоматичний вибір порту
* **noVNC/WebSocket**: доступ через браузер за допомогою websockify
* **Менеджер GUI-сесій** (`crate gui`): list, focus, attach, url, tile, screenshot, resize
* **Ізоляція буфера обміну**: режими isolated/shared/none з контролем напрямку (in/out/both)
* **Ізоляція D-Bus**: per-container політика system/session bus (allow_own, deny_send)
* **OpenGL/GPU прискорення**: апаратний рендеринг з автовизначенням драйверів
* **Відеопристрої**: проброс V4L `/dev/videoN`

### Мережа
* **4 мережеві режими**: NAT (за замовчуванням), bridge (`if_bridge`), passthrough (прямий NIC), netgraph (`ng_bridge`)
* **NAT режим**: ipfw з автоматичною адресацією 10.0.0.0/8, контроль вихідного трафіку (wan/lan/host/dns), проброс портів (TCP/UDP)
* **Bridge режим**: контейнер на фізичній мережі через `if_bridge` з DHCP або статичним IP
* **Passthrough режим**: виділений фізичний NIC передається безпосередньо контейнеру через VNET
* **Netgraph режим**: `ng_bridge` + `eiface` як альтернатива `if_bridge`
* **DHCP**: синхронне отримання lease (`SYNCDHCP`-семантика)
* **Статичний IP**: CIDR-нотація (напр. `192.168.1.50/24`) з gateway
* **IPv6**: NAT ULA (fd00:c7a7:e::/48, pf транслює її в адресу хоста), SLAAC для bridge/passthrough/netgraph, статичні IPv6-адреси
* **Статичний MAC**: детерміністична генерація MAC-адрес (SHA-256, vendor OUI `58:9c:fc`)
* **VLAN**: 802.1Q тегування (ID 1-4094) для bridge/passthrough/netgraph режимів
* **Декілька інтерфейсів**: основний + додаткові інтерфейси, кожен з незалежними mode/IP/VLAN
* **Іменовані мережі**: визначення мережевих профілів у системному конфігу, посилання за іменем у специфікаціях контейнерів
* **pf anchors**: per-container файрвол (block_ip, allow_tcp/udp, default_policy)
* **DNS-фільтрація**: per-jail unbound з блокуванням доменів (wildcard-патерни, nxdomain/redirect)
* **Динамічні слоти файрволу**: унікальні номери правил, без конфліктів, RAII-очищення

### Безпека
* **Non-root за замовчуванням**: команда виконується від віддзеркаленого облікового запису оператора; оператор-root отримує окремий непривілейований запис `crate`; `run/user: root` — явний вибір, `run/user: www` — запис пакунка (1.1.64)
* **securelevel**: налаштовуваний (-1 auto / 0-3, default=2)
* **children.max**: налаштовуваний (default=0 — без вкладених jail)
* **CPU pinning**: cpuset через `security:` в YAML
* **RCTL ресурсні обмеження**: memoryuse, pcpu, maxproc, openfiles та 20+ інших ресурсів
* **MAC bsdextended**: ugidfw правила для гранулярного контролю доступу
* **MAC portacl**: обмеження прив'язки до портів
* **Capsicum**: sandbox на основі capabilities
* **pathnames.h**: абсолютні шляхи до всіх зовнішніх команд (захист від CWE-426)
* **Очищення environment**: чистий environ, відновлення лише TERM/DISPLAY/LANG
* **execv** (без пошуку по PATH) замість execvp у setuid-контексті
* **lstat** для перевірки symlink (захист від CWE-59)
* **JAIL_OWN_DESC**: race-free видалення jail (FreeBSD 15+)
* **Захист від directory traversal**: валідація шляхів перед розпакуванням
* **Signal-safe RAII cleanup**: гарантоване очищення ресурсів при SIGINT/SIGTERM
* **Класи пристроїв**: у `/dev` jail видно лише базові вузли плюс класи з `devices:` у специфікації (sound, gpu, video, input, usb, serial); `terminal/devfs_ruleset` лишається запасним ходом (1.1.62)

### Сервіси та IPC
* **Керовані сервіси**: авто-старт/стоп у порядку, генерація rc.conf
* **Socket proxying**: socat-проксі host<->jail сокетів
* **SysV IPC / POSIX mqueue**: налаштовуваний per container
* **Tor інтеграція**: вбудована опція tor проксі з опціональним control port

### Хуки життєвого циклу
* `run:begin`, `run:before-create-jail`, `run:after-create-jail`, `run:before-create-users`, `run:after-create-users`, `init`, `run:before-start-services`, `run:after-start-services`, `run:before-execute`, `run:after-execute`, `run:end`, `run:before-remove-jail`, `run:after-remove-jail`
* `create:start`, `create:end`
* З 1.1.75 секції `run`, починаючи з `run:after-create-jail`, виконуються всередині jail від його root; `run:begin`, `run:before-create-jail` і `run:after-remove-jail` — у тимчасовому jail на тому самому дереві (лише root). Раніше всі вони йшли як `chroot <дерево> /bin/sh` від root хоста.

## Команди

| Команда | Опис |
|---|---|
| `crate create -s spec.yml -o app.crate` | Створити контейнер зі специфікації |
| `crate create -s spec.yml --template base.yml` | Створити з успадкуванням шаблону |
| `crate run -f app.crate [-- args]` | Запустити контейнер |
| `crate run NAME [-- args]` | Запустити профіль за іменем: специфікація з `~/.config/crate/profiles/`, `/usr/local/share/crate/profiles/` або встановлених прикладів, `.crate` збирається при першому запуску (1.1.59) |
| `crate run --status-fd N ...` | Те саме, плюс по JSON-об'єкту на подію життєвого циклу (`jail_created`, `net_ready`, `exited`, ...) у дескриптор N (1.1.65) |
| `crate profile-from-trace -o spec.yml -- CMD [args]` | Один раз запустити CMD на хості під `truss(1)` і скласти чернетку мінімальної специфікації з того, чого програма торкалась (1.1.60) |
| `crate audit TARGET [-j] [--offline]` | Що запущений контейнер реально бачить зсередини: шляхи хоста, пристрої, сокети, мережа (1.1.61) |
| `crate wrap install PROFILE [--desktop]` | Лаунчер у `~/.local/bin` (і `.desktop`-запис), що запускає контейнер профілю; `wrap remove`, `wrap list` (1.1.66) |
| `crate validate -s spec.yml` | Перевірити специфікацію |
| `crate snapshot create\|list\|restore\|delete\|diff` | Керування ZFS-знімками |
| `crate list [-j]` | Перелік запущених контейнерів (таблиця або JSON) |
| `crate info TARGET` | Детальна інформація про контейнер |
| `crate console TARGET [-u USER] [CMD [ARG...]]` | Інтерактивна оболонка в контейнері або одна команда з аргументами (без оболонки; аргументи, що починаються з дефіса, — після `--`) |
| `crate clean [-n]` | Очищення ресурсів (підтримує dry-run) |
| `crate export TARGET [-o FILE] [-P PASSFILE] [-K SIGNKEY]` | Експорт запущеного контейнера в .crate (опціональне шифрування + ed25519-підпис) |
| `crate import FILE [-o FILE] [--force] [-P PASSFILE] [-V PUBKEY]` | Імпорт .crate з валідацією (авто-розшифрування, перевірка підпису) |
| `crate gui list\|focus\|attach\|url\|tile\|screenshot\|resize` | Менеджер GUI-сесій |
| `crate top` | Інтерактивний моніторинг ресурсів у стилі htop по всіх запущених контейнерах (1 Гц; `q` — вихід) |

`TARGET` — це ім'я jail, яке показує `crate list` (`firefox_pid4242`), jid або ім'я контейнера, під яким jail запущено (`firefox`: ім'я файлу `.crate` чи `--name`). З 1.1.70 усі три приймають кожна команда, control-сокет і HTTP API; ім'я контейнера, яке мають кілька запущених jail, відхиляється. З 1.1.77 рахуються лише jail-и crate, ім'я контейнера знаходить тільки власні jail-и того, хто викликає (root дістається до чужого jail за його ім'ям у ядрі або jid), а число, що є і jid, і ім'ям контейнера, відхиляється як неоднозначне. `crate restart` і restart демонів шукають, що запускати, за ім'ям контейнера ще до зупинки, тож контейнер, для якого нічого не записано, лишається запущеним.

## Швидкий старт

```sh
# Створити контейнер зі специфікації
crate create -s examples/firefox.yml -o firefox.crate

# Запустити
crate run -f firefox.crate

# ...або без обох кроків: встановлені приклади — це профілі (1.1.59)
crate run firefox

# Переглянути запущені контейнери
crate list

# Відкрити оболонку в запущеному контейнері
crate console firefox

# Експортувати запущений контейнер
crate export firefox -o backup.crate
```

### Шифрований експорт/імпорт

`.crate` артефакти переносні — на відміну від jail'ів Bastille, що
прив'язані до місця — і починаючи з 0.5.4 можуть бути **приватними**.
Експорт обгортається у `AES-256-CBC + PBKDF2` через `openssl enc(1)`,
тож той самий образ можна переносити між хостами без витоку файлової
системи стороннім, що мають доступ до мережі чи бекап-сховища.

```sh
# 1. Записати парольну фразу у файл (режим 0600 — лише власник)
printf 'cRatE2026craTE#UKR' > /etc/crate/secret
chmod 0600 /etc/crate/secret

# 2. Експорт із шифруванням
crate export firefox -P /etc/crate/secret -o firefox.crate
# -> firefox.crate         (шифротекст AES-256-CBC)
# -> firefox.crate.sha256  (рахується по шифротексту)

# 3. scp/rsync на цільовий хост …

# 4. Імпорт — шифрування авто-визначається за magic-байтами
crate import firefox.crate -P /etc/crate/secret
# Без -P на шифрованому архіві імпорт швидко падає з зрозумілим повідомленням.
```

Зауваги:
- Парольна фраза `cRatE2026craTE#UKR` — лише приклад, оберіть свою. PBKDF2
  робить brute force дорогим, але сильна фраза — все ще ваша відповідальність.
- Файл із паролем передається через `-kfile <path>` у `openssl`, тож секрет
  ніколи не з'являється у командному рядку і не видно через `ps`.
- `crate` відмовиться працювати з паролем-файлом, що не має `0600`, не
  є regular file або порожній.
- `.sha256` sidecar покриває **шифротекст**: якщо хочете детектувати
  bit-flip під час перенесення — звіряйте його out-of-band перед
  розшифровкою.
- Для автентифікації походження ("цей архів справді від мене"),
  поєднуйте `-P` з `-K`/`-V` (ed25519-підпис — див. нижче).

### Підписаний експорт/імпорт (ed25519)

Шифрування (флаг `-P` вище) дає **конфіденційність**. Підпис дає
**автентичність** — отримувач може переконатися, що `.crate` справді
прийшов від володаря відповідного секретного ключа, навіть якщо
проходив через недовірених посередників. Ці два механізми незалежні
і можуть комбінуватися.

```sh
# 1. Один раз: згенерувати пару ключів ed25519
openssl genpkey -algorithm ED25519 -out crate-sign.key
openssl pkey -in crate-sign.key -pubout -out crate-sign.pub
chmod 0600 crate-sign.key
# (crate-sign.pub можна публікувати будь-де; crate-sign.key тримати в секреті)

# 2. Підписати при експорті. Комбінується з -P для конфіденційності + автентичності.
crate export firefox -K crate-sign.key -P /etc/crate/secret -o firefox.crate
# -> firefox.crate         (шифротекст AES-256-CBC)
# -> firefox.crate.sha256  (по шифротексту)
# -> firefox.crate.sig     (підпис ed25519 по шифротексту)

# 3. На стороні отримувача: перевірити публічним ключем.
crate import firefox.crate -V crate-sign.pub -P /etc/crate/secret
# Відмовляється імпортувати, якщо firefox.crate.sig відсутній/не збігається —
# якщо тільки не передано --force.
```

Що саме підписується: **байти архіву на диску** (разом із шифрованим
шаром). Тому:
- Спотворений шифротекст виявляється підписом ще до того, як
  отримувач введе парольну фразу.
- Публічний ключ може перевірити походження не маючи парольної фрази.
- Непідписаний архів імпортується нормально; *підписаний* архів
  без `-V` відмовляється імпортуватися (свідомо — opt-in у
  слабший непідписаний режим через `--force`).

Зауваги:
- Реалізація: `openssl pkeyutl -sign -rawin -inkey ed25519-key`.
  ed25519 видає фіксований 64-байтовий підпис; `.sig` — бінарний файл.
- Файл секретного ключа відхиляється, якщо mode не `0600`, не
  regular або порожній.
- Шлях до підпису: `<archive>.sig`. Якщо verifier exit-код ≠ 0,
  імпорт переривається, якщо тільки не передано `--force`.

### Журнал аудиту

Кожна state-changing команда crate (`create`, `run`, `stop`,
`restart`, `snapshot`, `export`, `import`, `clean`, `console`, `gui`,
`stack`) дописує один рядок JSON у `/var/log/crate/audit.log`. Команди
лише для читання (`list`, `info`, `stats`, `logs`, `validate`)
пропускаються — щоб журнал лишався компактним.

```sh
$ crate create -s spec.yml -o myapp.crate
...
$ tail -1 /var/log/crate/audit.log | jq .
{
  "ts":      "2026-05-01T20:55:01Z",
  "pid":     12345,
  "uid":     1000,                          // реальний uid (користувач)
  "euid":    0,                             // ефективний uid (setuid root)
  "gid":     1000,
  "egid":    0,
  "user":    "alice",
  "host":    "build-server",
  "cmd":     "create",
  "target":  "spec.yml",
  "argv":    "'crate' 'create' '-s' 'spec.yml' '-o' 'myapp.crate'",
  "outcome": "ok"
}
```

Зауваги:
- Файл живе під `Config::Settings::logs` (за замовчуванням
  `/var/log/crate`); змінюється через `crate.yml`.
- Mode 0640, append-only — готовий до `auditd(8)` / `syslogd(8)`.
  Ротуйте через `newsyslog(8)`.
- Захоплюються **обидва** uid/gid (real + effective), щоб ревізор
  бачив "користувач X (uid=1000) діяв через euid=0" — важливо для
  setuid-бінарників.
- Спарювати записи `outcome: "started"` і `outcome: "ok"` за `pid`,
  щоб міряти тривалість команди; `failed: <msg>` містить текст
  винятку для post-mortem.

### Логи консолі (1.1.111)

- `crate run` копіює stdout і stderr команди в
  `/var/log/crate/<container>/console.log` (rootless-запуск:
  `/var/run/crate/<uid>/logs/<container>/console.log`) між рядком
  старту і рядком виходу з кодом і причиною; перезапущений контейнер
  дописує в кінець. На терміналі команда отримує власний псевдотермінал;
  відокремлений запуск (crated, `crate stack`) пише в лог те, що раніше
  йшло в `/dev/null`. Читати — `crate logs <container> [-f] [-n N]` або
  `GET /api/v1/containers/:name/logs`.
- `crated` пише в `/var/log/crate/console.log` (було
  `/var/log/crated.log`).
- Ротація: `newsyslog(8)` з `/usr/local/etc/newsyslog.conf.d/crate.conf`
  з пакета, або logrotate з `/usr/local/share/crate/logrotate.crate`
  (скопіювати в `/usr/local/etc/logrotate.d/crate` і прибрати запис
  newsyslog). Обидва записувачі помічають повернутий файл і
  перевідкривають його без перезапуску; crated також перевідкриває лог
  на SIGHUP (`service crated reload`), який до 1.1.111 його вбивав.

### Автоматичне створення bridge

Раніше bridge-режим вимагав, щоб оператор створив `bridge0` (або
інший інтерфейс зі spec) до `crate run`. Тепер spec може дати згоду
на створення на льоту:

```yaml
options:
    net:
        mode: bridge
        bridge: bridge0
        auto_create_bridge: true
        ip: dhcp
```

Якщо bridge уже існує, `auto_create_bridge` нічого не робить (тож
кілька контейнерів можуть ділити `bridge0` без гонок). Якщо bridge
відсутній і прапор виставлено, crate створює його. Без прапора
відсутність bridge дає зрозумілу помилку, що вказує на опцію.

Ім'я інтерфейсу перевіряється проти `[A-Za-z0-9_]{1,15}` з
обов'язковим driver-префіксом та обов'язковим unit-номером —
помилки на кшталт `brige0` ловляться до того, як дістануться
`ifconfig(8)`.

Міст, який створив crate, позначається (`description:
crate-auto-bridge`) і видаляється, коли з нього виходить останній
учасник — хоч би який це був контейнер (до 1.1.82 його знищував
контейнер-творець під час власного завершення, з-під решти). Міст,
створений вами, crate не видаляє ніколи. У режимі rootless міст
створює `crated` — і з 1.1.83 так само прибирає його разом з останнім
учасником.

`mode: auto` — це те саме плюс адреса: міст береться з `default_bridge`
у `crate.yml` (або `crate0`), а з `network_pool` jail отримує наступну
вільну адресу пулу, тоді як створений crate міст отримує першу адресу
пулу — шлюз для jail. Вихідний трафік транслює **pf**, який має
обробляти якорі crate — три рядки в `/etc/pf.conf`, трансляція перед
фільтром:

```
nat-anchor "crate/*"
rdr-anchor "crate/*"
anchor "crate/*"
```

`crate run` називає рядки, яких бракує. Той самий рядок `anchor`
потрібен політиці `firewall:` у будь-якому мережевому режимі. Без pf
бекендом стає ipfw (1.1.83): адресу jail транслює той самий
NAT-екземпляр, яким користуються jail у режимі NAT (`ipfw nat 50000`,
зникає разом з останнім користувачем), а на хості без жодного
фаєрвола root завантажує ipfw так само, як це робить режим NAT — з
default-accept. `firewall_backend` у `crate.yml` (`pf`, `ipfw`, `none`)
задає вибір явно.

Хост пересилає пакети (`net.inet.ip.forwarding`) лише доки працює jail,
якому це потрібно — режим NAT або jail на мосту з адресою з
`network_pool`, — і останній такий jail повертає sysctl назад. Jail,
під'єднаний мостом до LAN, передана карта і netgraph-jail не роблять
хост маршрутизатором.

**IPv6 у режимі NAT** (`ipv6: true`): jail отримує unique-local адресу з
`fd00:c7a7:e::/48`. Хост їй відповідає; щоб дістатися далі хоста, pf
транслює її у власну адресу хоста (ті самі рядки `nat-anchor` /
`rdr-anchor`; `inbound-tcp` / `inbound-udp` прокидаються і по IPv6).
Без pf crate під час запуску каже, що далі хоста ця адреса не піде.
Поки такий jail працює, хост пересилає IPv6 і далі приймає router
advertisements (`net.inet6.ip6.rfc6204w3`); обидва sysctl повертає
останній такий jail.

**`firewall:` і мережевий режим.** Політика — це правила pf на хості,
прив'язані до хостового кінця epair цього jail (`in quick on
epair<N>a`, кожен інтерфейс jail, включно з `extra:`), а не до адреси
jail, яку root усередині може змінити (1.1.84). Вона покриває все, що
jail надсилає; з `default: block` відкритими лишаються IPv6 neighbour
discovery і, для jail з DHCP, поновлення оренди.

- режим NAT: застосовується, налаштовувати нічого не треба.
- bridge і `mode: auto` (LAN або `network_pool`): pf бачить пакети
  учасника моста на самому учаснику лише з
  `net.link.bridge.pfil_member=1` **і**
  `net.link.bridge.pfil_local_phys=1`; у FreeBSD 14 обидва дорівнюють 0.
  Додайте їх у `sysctl.conf` або дозвольте crate вмикати їх на час
  роботи такого jail і повертати, коли зупиниться останній:
  `firewall_bridge_pfil: true` у `crate.yml` (1.1.85; типово вимкнено;
  для rootless-запусків вирішує `crate.yml` демона crated). В обох
  випадках pf тоді фільтрує кожен міст хоста. Без них `crate run`
  відмовляє, а не запускає jail з політикою, яка не діє.
- `mode: passthrough` / `mode: netgraph`, також як інтерфейс у `extra:`:
  відмова ще на `crate validate` — цей трафік узагалі не проходить
  через pf хоста.

Політика, яку не вдалося завантажити, зупиняє запуск у будь-якому
режимі.

`ip: dhcp` та `ip6: slaac` запускають `dhclient(8)` і `rtsol(8)`
усередині jail; `crate create` лишає їх і те, що потрібно
`dhclient-script` (1.1.82 — контейнер, зібраний старішим релізом, треба
пересоздати або перелічити ці файли в `base/keep`). `vlan: <id>` ставить
адреси jail на `<інтерфейс>.<id>`. `mode: netgraph` і
`mode: passthrough` потребують root, а netgraph — один jail на фізичний
інтерфейс.

### Інтерактивний моніторинг ресурсів (`crate top`)

`crate top` опитує всі crate-керовані клітки раз на секунду і малює
таблицю з CPU%, пам'яттю, дисковим записом та кількістю процесів для
кожного контейнера. Натисніть `q` (або Ctrl-C) для виходу. CPU% може
перевищувати 100% на багатоядерних клітках — наприклад, рядок
build-ci нижче використовує близько трьох ядер:

Колонка `WRITE/s` — швидкість запису (RCTL `writebps`, байтів за
секунду), а не зайнятий диск; CPU% береться з RCTL `pcpu`.

```
NAME               JID              IP    CPU%        MEM     WRITE/s  PROC
postgres            12      10.0.0.20    14.2    420.0 MB   12.5 MB/s    23
nginx-edge          15      10.0.0.21     3.1     48.0 MB      0 B/s     7
build-ci            18      10.0.0.22   210.5      1.2 GB  340.0 MB/s    42
3 jails  CPU 227.8%  MEM 1.7 GB  WRITE 352.5 MB/s  PROC 72
```

Якщо stdout не є терміналом (`crate top | grep`, `watch crate top`),
рендер виводить один кадр і виходить. `crate top` — read-only команда
і не потрапляє у `/var/log/crate/audit.log`.

### Кросдискові спільні файли

`files:`-шейри більше не вимагають, щоб шлях на хості і шлях у клітці
лежали на одній файловій системі. Коли `crate run` бачить, що пара
шляхів перетинає межу пристрою (хост на tmpfs, датасет клітки на
іншому ZFS-пулі, зовнішній диск тощо), він автоматично переходить на
single-file `nullfs`-байнд-маунт замість жорсткого посилання, яке
повертає `EXDEV`. Семантика всередині клітки ідентична:
читання/запис, редагування на місці, власник і права відповідають
файлу на хості.

```yaml
# Це працює незалежно від того, чи /etc/resolv.conf і датасет
# клітки на одному пристрої. crate сам обирає для кожного файлу:
# жорстке посилання (один пристрій) або nullfs-байнд (різні).
files:
  /etc/resolv.conf: /etc/resolv.conf
  /var/log/myapp.log: /home/me/logs/myapp.log
```

Таблиця стратегій опублікована в `CHANGELOG.md` (0.6.0); чиста логіка
вибору міститься в `lib/share_pure.{h,cpp}` з 9 ATF-кейсами, які
покривають кожну клітинку матриці (host_exists × jail_exists ×
same_device).

### Безпека X11-режимів

`crate` підтримує п'ять режимів X11-дисплея — і **вони не рівнозначні
з погляду безпеки**. І `crate validate`, і `crate run` видають
попередження, коли обрано слабкий режим ізоляції.

| Режим | Ізоляція | Використовуйте коли |
|---|---|---|
| `nested` (Xephyr) | Сильна: контейнери отримують власний X-сервер | desktop-додатки, дефолт для production |
| `headless` (Xvfb) + VNC/noVNC | Сильна: жодного доступу до X-сервера хоста | server/автоматизація/скріншоти |
| `gpu` (DRM leasing) | Сильна: виділений GPU, без X-сервера хоста | додатки з апаратним прискоренням |
| `shared` | **Жодної** — повний read/write до X-сервера хоста | лише всередині повністю довірених jail'ів |
| `none` | — | без GUI |

З 1.1.74 jail у режимі `nested`, `headless` чи `gpu` бачить у
`/tmp/.X11-unix` лише сокет власного X-сервера, а копію `.Xauthority`
хоста отримує тільки `shared`. Раніші релізи й у цих режимах монтували
весь `/tmp/.X11-unix` хоста, а `nested` ще й отримував cookie хоста,
тож `DISPLAY=:0` з jail відкривав дисплей хоста.

З 1.1.78 X-сервери, які crate запускає для цих режимів, працюють із
`MIT-MAGIC-COOKIE-1`, окремим на кожен запуск (`-auth`; раніше Xvfb
стартував із `-ac`, а Xephyr і Xorg — узагалі без контролю доступу):
іншому локальному користувачеві чи іншому jail, що дістався сокета в
хостовому `/tmp/.X11-unix`, сервер відмовляє. Cookie лежить у jail як
`/var/run/crate-Xauthority` (`XAUTHORITY`). `shared` тепер монтує лише
сокет дисплея, названого в `DISPLAY`, і тільки для читання — а не весь
каталог.

**Чому `shared` небезпечний.** Віддати jail X-сокет хоста
означає, що будь-який процес всередині цього jail може:
- Читати кожне натискання клавіші у будь-якому додатку на хості
  (X — глобальний, не per-window).
- Переміщати/піднімати/мінімізувати/закривати будь-яке вікно хоста.
- Знімати скріншоти всього робочого столу.

`crate` попереджає про це і при `crate validate spec.yml`, і при запуску.
Оператори, які свідомо приймають ризик, можуть вимкнути runtime-попередження
встановивши `CRATE_X11_SHARED_ACK=1`.

```yaml
# НІ (поведінка за замовчуванням для старих специфікацій)
options: [x11]               # ⚠️ неявний mode=shared

# ТАК
options: [x11]
x11:
    mode: nested             # приватний Xephyr-сервер для кожного jail
    resolution: 1920x1080
```

### Headless GUI з доступом через браузер

```yaml
# spec.yml
pkg:
    install: [firefox]
run:
    command: /usr/local/bin/firefox
options: [net]
gui:
    mode: headless
    vnc: true
    novnc: true
    vnc_password: secret
```

```sh
crate create -s spec.yml -o firefox-headless.crate
crate run -f firefox-headless.crate &
crate gui url firefox    # виведе noVNC URL для доступу через браузер
```

VNC і noVNC слухають на `127.0.0.1`, доки `gui/vnc_bind` не каже
іншого (з 1.1.78 і noVNC — раніше websockify слухав на всіх
інтерфейсах). Діставайтесь до них через SSH-тунель або задайте в
`vnc_bind` адресу хоста разом із `vnc_password`.

На IPv6 ніщо не слухає, доки `gui/vnc_bind6` не назве адресу — `::1`
для IPv6-loopback поруч із `127.0.0.1` (1.1.79). Раніше x11vnc і
вбудований сервер відповідали ще й на кожній IPv6-адресі хоста, хоч би
що казав `vnc_bind`.

### Wayland-сесія хоста (`gui: auto`, `gui.mode: wayland`)

На Wayland-хості ці режими показують вікна jail на компонувальнику
самого оператора. З 1.1.78 jail не отримує власний сокет
компонувальника: crate просить у компонувальника **security context**
(`wp_security_context_v1`; sway 1.9 / wlroots 0.17, KWin 6, Mutter 46 і
новіші) і монтує цей обмежений сокет, на якому компонувальник не
віддає привілейовані протоколи — віртуальні клавіатуру й мишу, знімок
екрана, менеджери буфера обміну, перелік чужих вікон. `crate doctor`
показує, чи вміє це компонувальник.

До 1.1.80 жоден із цих режимів не клав у jail Wayland-сокет (як і
сокети PipeWire / PulseAudio): перевірка, що приймає лише звичайні
файли, пропускала їх усі з 1.1.46. Тепер вони потрапляють у jail як
каталог лише для читання, змонтований усередині його
`XDG_RUNTIME_DIR` (`/tmp/wayland`), із символічним посиланням на
звичному імені; власний `XDG_RUNTIME_DIR` оператора має бути з правами
0700.

```yaml
gui:
    mode: wayland
    wayland_security_context: require   # auto (дефолт) | require | off
```

`auto` повертається до власного сокета компонувальника з попередженням,
якщо компонувальник такого протоколу не має; `require` натомість
відмовляється запускатись; `off` свідомо монтує власний сокет
компонувальника (панелі чи запису екрана в jail привілейовані протоколи
потрібні). Вікна все одно в сесії оператора — див.
[`docs/trust-model.uk.md`](docs/trust-model.uk.md), «Спільний
дисплейний план».

### Мережеві режими

Режиму NAT потрібен `ipfw_nat`. На хості, де ipfw ще немає, crate
завантажує його з `net.inet.ip.fw.default_to_accept=1` (1.1.81):
власне правило ipfw за замовчуванням — «заборонити все», і раніше
перший же контейнер із мережею відрізав такий хост від мережі разом із
SSH. Хост, де ipfw уже завантажено чи налаштовано, crate не чіпає.

```yaml
# NAT (за замовчуванням) — автоматичний IP, ipfw NAT, контроль вихідного трафіку
options:
    net:
        outbound: [wan, dns]
        inbound-tcp:
            8080: 80

# Bridge — контейнер на фізичній мережі через if_bridge
options:
    net:
        mode: bridge
        bridge: bridge0
        ip: dhcp
        static-mac: true

# Bridge зі статичним IP та VLAN
options:
    net:
        mode: bridge
        bridge: bridge0
        ip: 192.168.1.100/24
        gateway: 192.168.1.1
        vlan: 100
        ip6: slaac

# Passthrough — виділений NIC безпосередньо контейнеру
options:
    net:
        mode: passthrough
        interface: vtnet1
        ip: dhcp
        ip6: slaac

# Netgraph — альтернатива if_bridge через ng_bridge
options:
    net:
        mode: netgraph
        interface: em0
        ip: 192.168.1.100/24
        gateway: 192.168.1.1
        static-mac: true

# Декілька інтерфейсів
options:
    net:
        mode: bridge
        bridge: bridge0
        ip: dhcp
        extra:
            - mode: bridge
              bridge: bridge1
              ip: 10.0.0.50/24
              gateway: 10.0.0.1
              vlan: 100

# Використання іменованих мереж (визначених у crate.yml)
options:
    net:
        network: external
        ip: 192.168.1.50/24
        extra:
            - network: internal
              ip: 10.0.0.50/24
```

## Конфігурація

Файли конфігурації (YAML, вищий пріоритет перемагає):

| Файл | Область |
|---|---|
| `/usr/local/etc/crate.yml` | Системна |
| `/usr/local/etc/crate.d/*.yml` | Drop-in фрагменти (за алфавітом) |
| `~/.config/crate/crate.yml` | Користувацька |

Основні параметри: `prefix`, `cache`, `logs`, `zfs_enable`, `zfs_zpool`, `network_interface`, `default_bridge`, `static_mac_default`, `bootstrap_method`, `securelevel`, `children_max`, `search_path`, `compress_xz_options`, `networks`.

### Іменовані мережі

Визначення багаторазових мережевих профілів у системному конфігу з посиланням за іменем у специфікаціях контейнерів:

```yaml
# /usr/local/etc/crate.yml
networks:
    external:
        mode: bridge
        bridge: bridge0
        gateway: 192.168.1.1
        static-mac: true
    internal:
        mode: bridge
        bridge: bridge1
        gateway: 10.0.0.1
        vlan: 100
    dmz:
        mode: netgraph
        interface: em1
        gateway: 172.16.0.1
```

```yaml
# специфікація контейнера (.crate)
options:
    net:
        network: external
        ip: 192.168.1.50/24
        extra:
            - network: internal
              ip: 10.0.0.50/24
```

Поля іменованої мережі працюють як значення за замовчуванням — явно вказані значення у специфікації контейнера завжди мають пріоритет.

## Профілі

`crate run NAME` без `-f` (1.1.59, за зразком `<app>.profile` + `<app>.local` у firejail) шукає специфікацію за іменем, перший збіг виграє:

| Шлях | Хто пише |
|---|---|
| `~/.config/crate/profiles/NAME.yml` | оператор |
| `/usr/local/share/crate/profiles/NAME.yml` | сайт (каталог створює оператор, належить root) |
| `/usr/local/share/examples/crate/NAME.yml` | постачається з crate — приклади і є набором профілів |

`.crate` збирається при першому запуску в `~/.local/share/crate/profiles/NAME.crate` і далі використовується повторно; перезбирається, коли змінюється злита специфікація, значення `--var` або версія crate — `NAME.key` поряд зберігає їхній sha256 (1.1.71; доти перезбірку запускали лише новіші профіль чи `.local`, тож видалений `.local`, старіша копія чи інші `--var` лишали старий архів). Jail називається як профіль, точно як при `-f NAME.crate`. Збірка — це `crate create`, якому досі потрібен root: непривілейований оператор отримує повідомлення з точним рецептом `crate create -s … -o … && chown` для root (злита специфікація вже записана), а коли архів існує — запускає як звично.

Необов'язковий `~/.config/crate/profiles/NAME.local.yml` зливається поверх профілю: map — ключ за ключем, списки — доповнюються без дублікатів, `options` — за іменем опції, скаляри — замінюються. Він може додавати пакунки, опції, ліміти, аргументи запуску і спільні каталоги в межах `$HOME`:

```yaml
# ~/.config/crate/profiles/firefox.local.yml
pkg:
    install: [noto-emoji]
run:
    command: /usr/local/bin/firefox --private-window
dirs:
    share:
        - [$HOME/Downloads, $HOME/Downloads]
limits:
    memoryuse: 4G
```

Він **не може** послабити те, що обрав автор профілю: `security_advanced`, `dbus`, `base`, `scripts`, `encrypted`, `socket_proxy`, `devices`, `security/securelevel`, `security/enforce_statfs`, `security/children_max`, ключі `security/allow_*`, `ipc/raw_sockets`, `ipc/sysvipc`, `zfs/datasets` і спільні каталоги поза домашнім відхиляються з поясненням — у будь-якому написанні (`socket-proxy` теж), а двічі названий ключ відхиляється так само (1.1.71). Для такого скопіюйте профіль у `~/.config/crate/profiles/` і редагуйте копію. Злита специфікація записується поряд з архівом як `NAME.yml` (згенерований файл) і саме вона потрапляє у `+CRATE.SPEC`. Імена профілів підпорядковуються правилу імен jail (`[A-Za-z0-9._-]`), тож приклади на кшталт `chromium+tor` потребують копії з дефісом в імені.

З 1.1.59 `crate create --template` використовує те саме YAML-злиття, і злита специфікація потрапляє в архів; раніше шаблон впливав лише на збірку, і crate із `--template privacy` запускався без tor, шифрування, COW та DNS-фільтра.

### Лаунчери для робочого стола (`crate wrap`)

`crate wrap install PROFILE` (1.1.66, за зразком `firecfg` у firejail) ставить контейнер перед програмою: пише `~/.local/bin/PROFILE` з `exec crate run PROFILE -- "$@"`, тож набраний у shell `firefox` запускає профіль firefox, якщо `~/.local/bin` стоїть у `PATH` перед `/usr/local/bin` (команда підказує, коли це не так). `--desktop` додає `~/.local/share/applications/crate-PROFILE.desktop` (`Exec=crate run PROFILE -- %U`, `Terminal=true`, якщо профіль не має x11/gui, `Icon=` — ім'я профілю або `--icon`), щоб пункти меню і файлові асоціації також запускали контейнер; `--no-launcher` пише лише його, `--name` обирає інше ім'я лаунчера. Обидва файли мають маркер з іменем профілю: `wrap remove PROFILE` і `wrap list` чіпають лише файли з маркером, а `install` відмовляється перезаписати файл без нього, якщо не вказано `--force`. Усе живе в домашньому каталозі, привілеї не потрібні.

```sh
crate wrap install firefox --desktop     # `firefox` і пункт меню запускають контейнер
crate wrap install fetch --name sfetch   # ~/.local/bin/sfetch -> crate run fetch
crate wrap list
crate wrap remove firefox
```

## Чернетка специфікації з трейсу

`crate profile-from-trace -o app.yml -- <команда> [аргументи]` (1.1.60, за зразком `--build` у firejail) **один раз запускає програму на хості, без пісочниці**, під `truss -f` і перетворює трейс на чернетку мінімальної специфікації:

| Побачено в трейсі | Стає |
|---|---|
| виконані програми з `/usr/local` | `pkg/install` (власники через `pkg which`; пакунки, з яких лише читали, — коментар) |
| файли у домашньому каталозі | `dirs/share` / `files/share` з `$HOME`; каталоги стану на кшталт `.config/<app>`, `.local/share/<app>`, `.mozilla` окремим списком з коментарем «прибери, щоб лишити в контейнері»; `.cache`, `.Xauthority` і login-dotfiles пропускаються |
| інші каталоги | `dirs/share`, згорнуті до найкоротших предків; базова система, `/usr/local`, `/tmp`, `/var`, `/dev`, `/mnt`, `/media` ігноруються |
| сокети X11 / D-Bus, `/dev/dri`, `/dev/video*`, файли сертифікатів | `x11`, `dbus/session` або `dbus/system`, `gl`, `video`, `ssl-certs` |
| вихідні з'єднання | `options/net/outbound` за класом адреси (`wan`, `lan`, `host`, `dns` для порту 53); проста опція `net`, коли потрібні всі чотири |
| `bind`+`listen`, прив'язки datagram-сокетів | `inbound-tcp`, `inbound-udp` |

Побачені адреси, звукові/вхідні/USB-пристрої, сокети Wayland, невідомі unix-сокети й файли `/usr/local` без пакунка стають коментарями наприкінці. `--trace-file FILE` бере збережений вивід `truss` замість запуску; `--keep-trace FILE` зберігає сирий трейс. Перегляньте чернетку, потім `crate validate -s app.yml` і `crate create`.

## Аудит зсередини

`crate audit <контейнер|jid>` (1.1.61, за зразком `--audit` у firejail) відповідає на питання, якого специфікація не дає: до чого запущений контейнер *реально* має доступ? Один probe на `/bin/sh` виконується всередині jail лише з інструментами базової системи (`mount`, `ifconfig`, `netstat`, `sysctl`, `ls`, `find`, `sockstat`, `ps`, `nc`, `drill`), а його вивід стає таблицею PASS/WARN/FAIL, як у `crate doctor`, або JSON з `-j`:

| Категорія | Що показує |
|---|---|
| `jail` | securelevel, hostname і `kern.hostid` у порівнянні з хостом, прапорці `allow.*` так, як їх бачить jail (raw sockets, mount, chflags, sysvipc, socket_af, enforce_statfs, devfs ruleset) |
| `mounts` | кожний шлях хоста, видимий через nullfs, rw чи ro; procfs, zfs, tmpfs |
| `devfs` | класи пристроїв: gpu, video, sound, input, usb, serial, disks, raw (`mem`, `kmem`, `pf`), bpf (попередження лише без vnet, 1.1.71) |
| `interfaces` | адреси й маршрут за замовчуванням |
| `sockets` | inet-слухачі; unix-сокети на файловій системі, що належать хосту (X11, системний/сесійний D-Bus, Wayland, звуковий сервер) |
| `processes` | хто що виконує всередині |
| `connectivity` | резолвер, одне TCP-з'єднання до шлюзу за замовчуванням, один DNS-запит (`--offline` пропускає обидва, `--dns NAME` задає ім'я) |

WARN позначає не помилку, а те, на що варто глянути: цілий каталог хоста змонтований на запис, сирі дискові чи memory-пристрої, клавіатурні пристрої, сокет хоста, hostid такий самий, як у хоста. Код виходу 0, 1 (є WARN) або 2 (probe не виконався). `crate doctor` дивиться на хост, `crate audit` — на один контейнер; потрібен root або privops-сокет crated, як для `crate console`.

## Ідентичність машини (`privacy:`)

Jail успадковує `kern.hostuuid` / `kern.hostid` хоста, якщо не створений зі своїми, а crate передавав ім'я хоста як hostname jail, тож кожний jail ідентифікував машину будь-кому, хто їх читає (`crate audit` попереджає про це з 1.1.61). З 1.1.67 (аналог `--machine-id`, `--hostname` у bwrap/firejail):

```yaml
privacy:
    hostid: random        # host | random (свіжий UUID v4 при кожному запуску) | буквальний UUID (сталий для crate)
    hostname: random      # host | random (crate-<8 hex>) | буквальне ім'я хоста
```

Jail створюється з `host.hostuuid` і `host.hostid`, виведеним так, як це робить `/etc/rc.d/hostid` (перші 32 біти md5 від тексту UUID); у `/etc/hostid` jail записується UUID, щоб `rc(8)` усередині збігався з ядром. `crate validate` попереджає, коли `tor` чи `i2pd` використано без `privacy/hostid`; `templates/privacy.yml` і приклади tor / i2pd мають обидва ключі. Під rootless обидва параметри йдуть у whitelist-списку параметрів `create_jail`.

## Класи пристроїв

З 1.1.62 кожний jail отримує **приватний devfs ruleset** (аналог `--nosound` / `--novideo` / `--no3d` / `--noinput` / `--nou2f` у firejail, навпаки): у `/dev` ховається все, відкриваються базові вузли (`null`, `zero`, `random`, `urandom`, `crypto`, `tty`, `ptmx`, `pts/*`, `fd/*`, `stdin`/`stdout`/`stderr`, `fuse`, `zfs`; `bpf*` з опцією `net`), а далі — класи, названі у специфікації:

```yaml
devices:
    sound: true      # /dev/dsp*, mixer*, sndstat, audio*, midi*
    gpu: true        # /dev/dri, dri/*, drm/*, nvidia*   (мається на увазі з `gl` та gui gpu/auto/compositor)
    video: true      # /dev/video*                        (мається на увазі з опції `video`)
    input: true      # /dev/input/* — усе набране на хості читається зсередини; мається на увазі з drm-бекендом compositor
    usb: true        # /dev/usb/*, usbctl, ugen*, uhid*, u2f*
    serial: true     # /dev/cua*, ttyu*, ttyU*
```

`devices: [sound, gpu]` — форма списку; `devices: all` лишає видимим увесь `/dev` хоста — саме так до 1.1.62 бачив його кожний jail без `terminal/devfs_ruleset` (диски, пам'ять, клавіатури включно). `terminal/devfs_ruleset: N` далі працює: ruleset оператора включається замість вбудованої бази, класи додаються поверх. `crate validate` попереджає про `all`, `input`, `usb` і `serial`; `crate audit` показує результат зсередини. Десктопні приклади містять `devices: {sound: true}`.

## Read-only shares, tmpfs, записи /etc хоста

Ще три важелі з набору bwrap/firejail (1.1.63):

```yaml
dirs:
    share:
        - $HOME/Downloads                     # на читання і запис, як раніше
        - $HOME/Documents:ro                  # лише читання (nullfs MNT_RDONLY)
        - [$HOME/Music, /mnt/music, ro]       # [шлях у jail, шлях на хості, ro|rw]

tmpfs:                                        # свіжий tmpfs при кожному старті
    - /tmp                                    #   належить root, sticky 01777
    - $HOME/.cache                            #   у домашньому каталозі: належить користувачу jail, 0700
# або з розмірами:  tmpfs: {/tmp: 512m, $HOME/.cache: 2g}

etc:
    keep: [localtime, hosts, ssl]             # записи /etc хоста, скопійовані у /etc jail при створенні
```

Share файлу — це жорстке посилання або копія, тому read-only він бути не може: поділіться каталогом з `:ro`. tmpfs монтується після shares (tmpfs над share ховає його; `crate validate` попереджає) — окрім tmpfs на каталогах GUI-сокетів або над ними (`/tmp`): з 1.1.70 він іде перед налаштуванням X11 і shares, тож `tmpfs: [/tmp]` у профілях firefox і chromium більше не ховає X11-сокет — і забороняється на `/`, `/dev`, `/proc`, `/etc`, `/bin`, `/sbin`, `/lib`, `/libexec`, `/usr`, `/usr/local` і `/var/run`. `/etc` у jail — чистий, з base.txz; `etc/keep` — спосіб узяти з собою часовий пояс, hosts чи каталог сертифікатів хоста (аналог `--private-etc` у firejail, навпаки); `resolv.conf` пише `crate run`, коли специфікація має мережу. Томи стеків з `:ro` тепер справді монтуються лише на читання. Під rootless tmpfs іде через новий privops-verb `mount_tmpfs`, обмежений шляхом так само, як `mount_nullfs`.

## Потік життєвого циклу і `run/timeout`

`crate run --status-fd N` (1.1.65; bwrap `--json-status-fd`) пише по одному JSON-об'єкту на рядок у дескриптор, який відкрив той, хто викликає, — по рядку на фазу, щоб скрипт, CI чи супервізор отримували точні фази замість grep по логах:

```sh
crate run --status-fd 3 -f nginx.crate 3>nginx.status.jsonl
```
```json
{"event":"started","ts":1761300000,"pid":4242}
{"event":"jail_created","ts":1761300001,"jid":12,"name":"nginx_pid4242","path":"/var/run/crate/0/jail-nginx-1a2b"}
{"event":"net_ready","ts":1761300001,"mode":"bridge","ip":"10.0.0.7"}
{"event":"mounts_ready","ts":1761300001}
{"event":"services_started","ts":1761300002}
{"event":"healthy","ts":1761300004}
{"event":"exec_started","ts":1761300004,"user":"alice","command":"/run.sh"}
{"event":"exited","ts":1761303604,"code":0,"reason":"exited normally","timed_out":false}
{"event":"teardown_done","ts":1761303605}
```

Запуск, що впав до старту команди, закінчується `failed` (з текстом помилки) і `teardown_done`; у потоці завжди рівно одна з подій `exited` і `failed` (1.1.70: помилка після виходу команди йде лише в stderr). Значення — плоскі рядки, цілі числа й булеві; `ip` є, коли адреса відома. `crate stack up` і `crated` запускають контейнери через такий канал і читають його до `jail_created` замість опитування `jls`, тож член стека, який не стартував, каже чому.

Те, що стек додає члену зі `spec:` — його `template`, адресу з пулу, скрипти для `/etc/hosts` і `resolv.conf`, іменовані `volumes` — збирається у файл специфікації члена ще до збірки, тож саме це лежить у `+CRATE.SPEC` архіву і саме це виконує `crate run` члена (до 1.1.68 член запускався зі своєю «голою» специфікацією). Шаблон, заданий іменем, шукається так само, як для `crate create --template`. Плейсхолдери `${KEY}` лишаються в архіві; `crate run --var KEY=VALUE` підставляє їх під час читання специфікації. `${KEY:-default}` бере значення за замовчуванням, коли `KEY` не задано або воно порожнє, — також зовсім без `--var`, у `create`, `run`, `validate` і в самому файлі стека (1.1.71; раніше лишався текстом, і `examples/webapp.yml` не розбирався). Адресу з пулу (`ip_range`) отримує лише член у bridge-режимі на мосту цієї мережі, що не задає власного `ip`; NAT-член її мати не може, і `stack up` попереджає про кожного члена, що лишився без адреси (1.1.70).

`run/timeout: 15m` (firejail `--timeout`; секунди або `s`/`m`/`h`) запускає команду під `timeout(1)`: SIGTERM на дедлайні, SIGKILL через десять секунд, код виходу 124, `"timed_out": true` у події `exited` і звичайне прибирання.

## Шаблони

Каталог `templates/` містить готові базові конфігурації:

| Шаблон | Опис |
|---|---|
| `standard.yml` | NAT з WAN+DNS, спільна тека Downloads |
| `development.yml` | NAT з повним доступом, спільна домашня тека, SysV IPC |
| `minimal.yml` | Мінімальний jail, без мережі, без X11 |
| `privacy.yml` | Tor проксі, ZFS шифрування, ефемерний COW, DNS-фільтрація |
| `network-isolated.yml` | Без мережі, nested X11 (1280x720) |
| `bridge-dhcp.yml` | Bridge режим з DHCP та статичним MAC |
| `bridge-static.yml` | Bridge режим зі статичним IP та gateway |
| `passthrough.yml` | Passthrough з DHCP та IPv6 SLAAC |
| `netgraph.yml` | Netgraph режим з DHCP та статичним MAC |

## Приклади

Каталог `examples/` містить готові специфікації:

**Десктопні застосунки:**
firefox, chromium, gimp, thunderbird, meld, mpv, vlc, qbittorrent, qtox, telegram-desktop, xfce-desktop, lxqt-desktop, lxqt-desktop-nested, lxqt-minimal, lxqt-wayland

**Headless/GPU режими:**
firefox-headless, firefox-gpu, chromium-headless, chromium-gpu, gimp-headless, blender-gpu, glxgears-gpu

**Мережеві сервіси:**
gogs, nginx, syncthing, tor, i2pd

**Приватність (Tor/I2P):**
chromium+tor, firefox+i2pd, chromium+i2pd, qbittorrent+i2pd

**Утиліти:**
nmap, amass, wget, aria2, fetch, gzip, yt-dlp, xeyes

## Довідка YAML-специфікації

Підтримувані ключі верхнього рівня у файлах `.crate` / `.yml`:

| Ключ | Опис |
|---|---|
| `base` | `keep`, `keep-wildcard`, `remove` — керування файлами базової системи |
| `pkg` | `install`, `local-override`, `nuke` — керування пакунками |
| `run` | `command`, `service`, `user`, `timeout` — що запускати в контейнері, від кого (1.1.64: за замовчуванням віддзеркалений обліковий запис оператора, `crate` коли оператор — root, `root` на явну вимогу, або обліковий запис у jail) і щонайбільше як довго (1.1.65: `90`, `15m`, `2h` → timeout(1), код 124) |
| `dirs` | `share` — спільні теки (host<->jail) |
| `files` | `share` — спільні файли (host<->jail) |
| `options` | `net`, `x11`, `ssl-certs`, `tor`, `video`, `gl`, `no-rm-static-libs`, `dbg-ktrace` |
| `scripts` | Хуки життєвого циклу (run:begin, run:after-create-jail тощо) |
| `security` | `securelevel`, `children_max`, `cpuset`, `enforce_statfs`, `allow_*` |
| `limits` | RCTL ресурсні обмеження (memoryuse, pcpu, maxproc тощо) |
| `ipc` | `sysvipc`, `mqueue`, `raw_sockets` |
| `zfs` | `datasets` — додаткові ZFS datasets |
| `encrypted` | ZFS шифрування (method, keyformat, cipher) |
| `cow` | Copy-on-Write (mode: ephemeral/persistent, backend: zfs/unionfs): zfs запускає клон образу, розпакованого один раз на архів, persistent зберігає зміни контейнера між запусками (1.1.110) |
| `base_container` | Корінь jail — ZFS-клон запущеного jail; з архіву береться лише специфікація (1.1.110) |
| `dns_filter` | DNS-фільтрація (allow, block, redirect_blocked) |
| `firewall` | Per-container pf політика (block_ip, allow_tcp/udp, default) |
| `x11` | X11 дисплей (mode: nested/shared/none, resolution, clipboard) |
| `gui` | GUI сесія (mode: nested/headless/gpu/auto, vnc, novnc, resolution) |
| `clipboard` | Ізоляція буфера обміну (mode: isolated/shared/none, direction) |
| `privacy` | `hostid: host\|random\|<uuid>` — власні `kern.hostuuid`/`kern.hostid` і `/etc/hostid` jail; `hostname: host\|random\|<ім'я>` (1.1.67) |
| `dbus` | D-Bus політика (system, session, policy/allow_own/deny_send) |
| `services` | Керовані сервіси (managed list, auto_start) |
| `socket_proxy` | Проксі сокетів (share, proxy з host/jail/direction) |
| `terminal` | Ізоляція терміналу (devfs_ruleset, allow_raw_tty) |
| `devices` | Класи пристроїв, видимі у `/dev`: sound, gpu, video, input, usb, serial або `all` (1.1.62) |
| `tmpfs` | Свіжий tmpfs за цими шляхами jail при кожному старті: `[/tmp, $HOME/.cache]` або `{/tmp: 512m}` (1.1.63) |
| `etc` | `keep: [localtime, hosts, ssl]` — записи `/etc` хоста, скопійовані у чистий `/etc` jail при створенні (1.1.63) |
| `security_advanced` | Capsicum, MAC bsdextended/portacl, hide_other_jails |

## Встановлення

### Через порти FreeBSD

Порт лежить у `port/` цього репозиторію. Покладіть його в дерево портів як
`sysutils/crate`, один раз запишіть контрольну суму distfile релізу і
збирайте:

```sh
cp -R port/ /usr/ports/sysutils/crate/
cd /usr/ports/sysutils/crate && make makesum && make install clean
```

`make test` там запускає юніт-тести (потрібен devel/atf; kyua є в базовій
системі). З 1.1.117 порт збирається GNU make, бере тег `vX.Y.Z` і проходить
`make stage check-plist stage-qa` на FreeBSD 14.5.

Порт підтримує OPTIONS збірки (увімкнені за замовчуванням, якщо не зазначено інше):

| Опція | Опис |
|---|---|
| `DAEMON` | Демон керування контейнерами (crated) |
| `SNMPD` | SNMP-агент моніторингу (crate-snmpd) |
| `HUB` | Агрегатор вузлів і веб-дашборд (crate-hub) (вимкнено за замовчуванням) |
| `EXAMPLES` | Приклади специфікацій контейнерів |
| `COMPLETIONS` | Автодоповнення Bash/ZSH (вимкнено за замовчуванням) |
| `CAPSICUM` | Підтримка Capsicum sandbox (libcasper) |
| `LIBVIRT` | Підтримка віртуальних машин (bhyve через libvirt) (з 1.1.117 вимкнено за замовчуванням: поки ніщо її не викликає) |
| `X11` | Проброс X11 дисплею |
| `VNCSERVER` | Вбудований VNC-сервер (libvncserver) (вимкнено за замовчуванням) |
| `LIBSEAT` | Керування DRM/GPU сесіями (libseat) |

Опції `ZFS`, `IFCONFIG` і `PFCTL` (типово увімкнені) були в порту до
1.1.117. Жодна з них не збиралася зі встановленою системою, тож їх
прибрано: libifconfig і libpfctl — внутрішні бібліотеки базової системи
(ні заголовок, ні бібліотека не встановлюються), а `/usr/include/libzfs.h`
підключає `libshare.h`, якого теж нема. crate викликає `zfs(8)`,
`ifconfig(8)` і `pfctl(8)`.

```sh
# Інтерактивне налаштування опцій
cd /usr/ports/sysutils/crate && make config && make install clean
```

### З вихідних кодів

```sh
make && sudo make install
```

**Залежності:** yaml-cpp, rang (лише заголовки), libjail / libnv / libnetgraph
(базова система). `crated` додатково потребує cpp-httplib (лише заголовки);
`crate-hub` — cpp-httplib і sqlite3.

**Прапорці збірки** (увімкнено, якщо задано будь-яке значення, крім `0`;
не задано чи `=0` — вимкнено; до 1.1.117 будь-яке значення, навіть `0`,
вмикало прапорець):

```sh
make HAVE_CAPSICUM=1 WITH_X11=1 WITH_LIBSEAT=1 WITH_LIBVNCSERVER=0
```

`HAVE_LIBZFS`, `HAVE_LIBIFCONFIG` і `HAVE_LIBPFCTL` потребують заголовків і
бібліотек дерева вихідних кодів FreeBSD (див. вище); `WITH_LIBVIRT` збирає
код, який поки ніщо не викликає.

Всі нативні API-обгортки мають fallback на shell-команди при збірці без відповідного прапорця.

### Make-цілі

| Ціль | Опис |
|---|---|
| `make` | Зібрати CLI `crate` |
| `make all-daemon` | Зібрати `crate` + демон `crated` |
| `make all-snmpd` | Зібрати `crate` + агент `crate-snmpd` |
| `make install` | Встановити crate CLI + man-сторінки |
| `make install-daemon` | Встановити crated, RC-скрипт, конфігурацію |
| `make install-snmpd` | Встановити crate-snmpd + MIB-файл |
| `make install-examples` | Встановити приклади до `/usr/local/share/examples/crate/` |
| `make install-completions` | Встановити автодоповнення shell |
| `make test` | Скомпілювати юніт-тести та запустити через kyua |

## crated — REST API демон

`crated` — демон керування життєвим циклом контейнерів з REST API для віддаленого керування.

### Можливості

* Слухає на **Unix-сокеті** (локально) та **TCP/TLS** (віддалено)
* **Автентифікація токенами** (SHA-256 хеші, ролі: `viewer`/`admin`)
* **Обмеження швидкості** (100 зап/с читання, 10 зап/с запис)
* **Prometheus-метрики** на `/metrics`
* Інтеграція з **RC-сервісами** FreeBSD

### API ендпоінти

| Ендпоінт | Авт. | Опис |
|---|---|---|
| `GET /healthz` | — | Перевірка стану |
| `GET /api/v1/containers` | — | Перелік запущених контейнерів |
| `GET /api/v1/containers/:name/gui` | — | Інформація GUI-сесії (дисплей, VNC/WS порти) |
| `GET /api/v1/containers/:name/stats` | так | Використання ресурсів (RCTL) |
| `GET /api/v1/containers/:name/logs` | так | Логи (`?follow=true`, `?tail=N`) |
| `POST /api/v1/containers/:name/start` | так | Запустити контейнер з .crate |
| `POST /api/v1/containers/:name/stop` | так | Зупинити контейнер (SIGTERM → SIGKILL) |
| `POST /api/v1/containers/:name/restart` | так | Зупинка + запуск одним викликом |
| `DELETE /api/v1/containers/:name` | так | Знищити контейнер |
| `GET /api/v1/containers/:name/snapshots` | так | Перелік ZFS-снапшотів |
| `POST /api/v1/containers/:name/snapshots` | так | Створити снапшот (тіло: `{"name":"<snap>"}` необов'язкове) |
| `DELETE /api/v1/containers/:name/snapshots/:snap` | так | Видалити снапшот |
| `GET /api/v1/containers/:name/stats/stream` | так | Server-Sent Events потік RCTL-лічильників (1 Гц) |
| `GET /api/v1/containers/:name/console` (WS) | так | RFC 6455 WebSocket — інтерактивна `/bin/sh` через PTY (окремий listener; роль admin) |
| `POST /api/v1/containers/:name/export` | так | Експорт активного контейнера в `/var/run/crate/0/<name>-<unixtime>.crate` (1.1.73; раніше `/var/run/crate/`); повертає `{file,size,sha256}` |
| `GET /api/v1/exports/:filename` | так | Стрім раніше експортованого `.crate` до клієнта |
| `POST /api/v1/imports/:name` | так | Завантаження raw `.crate` (octet-stream); атомарне rename у `/var/run/crate/0/<name>.crate` (1.1.73; раніше `/var/run/crate/<name>.crate`) |
| `GET /api/v1/host` | — | Інформація про хост-систему |
| `GET /metrics` | опційно (`metrics.require_token`; не pool-токен) | Prometheus-метрики; кеш `metrics.cache_seconds` (типово 5 с) |

#### WebSocket-консоль

Інтерактивна консоль слухає окремий TCP-сокет (`console_ws.port`
у `crated.conf`; за замовчуванням 0 — вимкнено), не спільний з HTTP API.
Реалізує RFC 6455 версії 13. Handshake вимагає
`Authorization: Bearer <admin-token>`; далі daemon пропускає байти
між WebSocket-з'єднанням і `/bin/sh -i` всередині клітки, запущеною
через `jexec(8)`. Сервер→клієнт використовує binary-кадри, щоб
TTY-escape-послідовності проходили без змін; клієнт→сервер кадри
(text або binary) пишуться у stdin шелу. PING/PONG працюють, CLOSE
завершує шел через SIGTERM.

Адреса bind проходить через `getaddrinfo(3)`, тож приймається
`127.0.0.1`, `::1`, `::` (dual-stack) або hostname. Admin-токен із
handshake відкриває root-шел у будь-якому контейнері пулів токена, тож
або вмикайте для консолі TLS (`console_ws.tls: true`, 1.1.99 — `wss://`
із `tls.cert` / `tls.key` HTTP-лісенера, TLS 1.2+, а з `tls.ca` —
обов'язковий клієнтський сертифікат, підписаний ним), або тримайте її на
loopback і заходьте через тунель (`ssh -L 9802:127.0.0.1:9802 host`).
`crated` попереджає при старті, якщо консоль без TLS прив'язана не до
loopback.

```yaml
console_ws:
    port: 9802
    bind: 127.0.0.1   # типово; "::" без tls відкриває вхід у root-шел відкритим текстом
    # tls: true       # wss:// — потрібні tls.cert і tls.key
```

Handshake має прийти за 15 с **сумарно** (1.1.92; раніше таймаут діяв
на кожне читання, а заголовок читався побайтно, тож клієнт, що
надсилав байт раз на кілька секунд, тримав слот сесії вічно), і з
однієї адреси одночасно може йти не більше 4 handshake.

#### Потік статистики SSE

`/stats/stream` шле один кадр `data:` за секунду з полями
`{name, jid, ip, ts, <RCTL-лічильники...>}`. Клієнти можуть споживати
його чистим JavaScript через `new EventSource(...)` або через
`curl --no-buffer`. Потік завершується сам подією `event: end`, коли
клітка зникає.

#### Снапшот-ендпоінти

Імена снапшотів перевіряються на стороні сервера за регулярним виразом
`[A-Za-z0-9._-]{1,64}` (значення `.` та `..` відхиляються).
`POST /snapshots` без тіла генерує авто-ім'я виду
`auto_2026-05-01_220000`. `DELETE /snapshots/:snap` не є ідемпотентним:
повторний виклик повертає 500 з помилкою ZFS, бо й сам `zfs destroy`
не ідемпотентний.

### Конфігурація

```yaml
# /usr/local/etc/crated.conf
listen:
    unix: /var/run/crate/crated.sock
    tcp_port: 9800
    tcp_bind: 0.0.0.0

tls:
    cert: /usr/local/etc/crate/tls/server.pem
    key: /usr/local/etc/crate/tls/server.key
    ca: /usr/local/etc/crate/tls/ca.pem
    require_client_cert: true

auth:
    tokens:
        - name: ansible
          token_hash: "sha256:..."
          role: admin
        - name: grafana
          token_hash: "sha256:..."
          role: viewer

log:
    file: /var/log/crate/console.log   # типово з 1.1.111 (було /var/log/crated.log)
    level: info
```

### RC-сервіс

```sh
# /etc/rc.conf
crated_enable="YES"

# Керування
service crated start
service crated stop
service crated status
```

## crate-snmpd — SNMP-агент моніторингу

`crate-snmpd` — AgentX-підагент, що віддає crate через SNMP під `.1.3.6.1.4.1.59999` (тимчасовий номер підприємства): кількість jail crate і запущених із них, версію crate і ім'я хоста, `crateContainerTable` — рядок на кожен jail crate з ім'ям, jid, станом, CPU, пам'яттю, мережевими байтами (vnet-jail), часом роботи й GUI-портами — і сповіщення `crateContainerStarted` / `crateContainerStopped` (з 1.1.113; раніше лише скаляри, а реєстрація в net-snmp взагалі не проходила). `CRATE-MIB.txt` (встановлюється до `/usr/local/share/snmp/mibs/`) описує саме це дерево. Майстер-агент — `snmpd` з net-snmp з `master agentx`: у `bsnmpd` з FreeBSD немає AgentX-майстра. Див. `crate-snmpd(8)`.

```sh
make all-snmpd && sudo make install-snmpd
```

## Тестування

Проєкт використовує **Kyua** та **ATF** (стандартний фреймворк тестування FreeBSD).

```sh
make test                     # Зібрати та запустити всі тести
cd tests && kyua test         # Запуск з каталогу tests
kyua test unit/               # Лише юніт-тести
kyua test functional/         # Лише функціональні тести
cd tests/functional && kyua test   # Те саме без збирання юніт-тестів
kyua report -v                # Детальний звіт
```

**Юніт-тести** (C++17, libatf-c++): парсинг специфікацій, мережеві опції, IPv6, життєвий цикл jail, обробка помилок.

**Функціональні тести** (shell-based ATF, FreeBSD, `atf-sh` з пакета `atf`): CLI наскрізно — `--help`, `--version`, `validate` (відсутній файл, мінімальна специфікація, невідомий ключ, кожна специфікація з `examples/`), `list` (від root). Вони запускають власний `./crate` дерева, якщо його зібрано, інакше встановлений; `kyua -v test_suites.crate.crate=/шлях/до/crate test` задає інший. CI ганяє їх у FreeBSD smoke-джобі на кожен pull request.

## Сумісність

**Підтримується:** FreeBSD 13.0 та новіші (13.x, 14.x, 15.x). Усі версійно-специфічні функції мають безпечні fallback-шляхи.

Адаптації для FreeBSD 15.0 (автоматичні, без дій з боку користувача):
* JAIL_OWN_DESC — race-free видалення jail через owning descriptor (на старших ядрах використовує `jail_remove()`)
* Виправлення checksum offload для epair — `txcsum`/`txcsum6` вимикаються безумовно (безпечно на 13.x/14.x)
* Попередження про невідповідність версій ОС — виявляє різницю major-версій FreeBSD між хостом та контейнером
* Попередження про сумісність ipfw — сповіщає коли хост FreeBSD 15 запускає контейнер зі старішою базою

## Застереження

* Вхідні мережеві порти не можуть бути доступні з хоста, на якому запущений контейнер, через [цю помилку](https://bugs.freebsd.org/bugzilla/show_bug.cgi?id=239590), наразі до них можна підключитися лише з інших хостів.

## Статус проєкту

`crate` знаходиться на стадії альфа. Проєкт започатковано в червні 2019;
активна розробка почалась у 2026.

На реальному залізі його ще не тестували. CI збирає його й запускає тести
лише у віртуальних машинах FreeBSD; перевірки, які ще чекають на фізичний
хост, перелічено в [docs/on-hardware-validation.md](docs/on-hardware-validation.md).

## Список завдань

Дивіться файл TODO у проєкті.
