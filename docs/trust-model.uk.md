# Модель довіри та мультитенантна ізоляція

**Аудиторія:** оператори, що запускають crate на спільному хості
(кілька операторів на одній машині), і контрибʼютори, які розширюють
привілейовану поверхню.

**Стосується:** 1.1.33 (rootless-модель + серія per-tenant authz 1.1.12 →
1.1.17 покриває кожен privops-верб з operator-controlled ownership-
сигналом). Про ≤ 0.9.x setuid-модель і міграцію див.
[`rootless-migration.md`](rootless-migration.md).

Цей документ явно фіксує, **де enforce-иться міжтенантна ізоляція, а
де — ні**, щоб розгортання правильно визначали межі довіри, а майбутні
зміни не зламали їх непомітно.

---

## Стисло

Crate має дві площини з двома різними моделями довіри:

1. **Площина привілейованого виконання — privops-поверхня `crated`.**
   Починаючи з 1.0.0 `crate(1)` **більше не setuid** (`Makefile`,
   `-m 0755`); це непривілейований клієнт. Кожну root-операцію
   (створення/знищення jail, ZFS attach, mount, RCTL, налаштування
   інтерфейсів/фаєрволу, сигнали) виконує `crated` (працює від root) на
   запит через **privops** — або `POST /api/v1/privops/<verb>`
   (лише admin), або libnv `AF_UNIX` privops-сокет (gated по групі).
   Ця площина **не арбітрує між операторами.** Будь-хто, хто має доступ
   до privops, має root-еквівалентний контроль над *кожним* jail на
   хості. Це **єдиний домен довіри** — та сама властивість, що мав
   старий setuid `crate(1)`, перенесена в демон.

2. **Площина спостереження / контролю з пулами.** Саме тут
   **enforce-иться потенантна ізоляція**, через pool-ACL + scope токена,
   на точках входу, що несуть ідентичність викликача: виділені
   control-сокети (`getpeereid` gid + pool ACL), віддалені bearer-токени
   (scope + pool ACL) та ws-консоль (bearer + pool ACL). Поверхня:
   `list` / `get` / `stats` / `logs` / `start` / `stop` / `restart` /
   `PATCH resources` / інтерактивна консоль.

**Інваріант:** мультитенантна ізоляція між взаємно недовірливими
операторами живе **лише** на точках входу площини з пулами, що несуть
ідентичність (control-сокет `pools`, токен `pools` + `scope`),
enforce-иться на боці демона на кожен запит і прив'язана до пулу
**цільового** jail. Privops-площина та локальний Unix-сокет-доступ до
головного HTTP API — це єдині домени довіри. Тому розгортання з
ворожою мультитенантністю має видавати недовіреним операторам **лише
pool-scoped control-сокет або bearer-токен** — ніколи доступ до
privops-сокета, ніколи admin-токен і ніколи Unix-сокет головного API.

---

## Що змінилось від 0.7.19 — привілейована площина переїхала

У 0.7.19 єдиним доменом довіри привілейованої площини був setuid-root
бінарник `crate(1)`. Rootless-трек (0.9.0–1.0.0, див.
[`rootless-migration.md`](rootless-migration.md)) виніс кожну
привілейовану операцію з `crate(1)` у privops-поверхню `crated`; 1.0.0
зняв setuid-біт (`Makefile`, коментар біля install-рядка `crate`:
*«setuid bit removed. crate(1) runs as the operator and delegates
privileged operations to crated(8)»*).

Властивість «єдиний домен довіри» **не зникла** — вона переїхала.
Міркувати про ізоляцію на 1.1.33 — це міркувати про те, хто має доступ
до **privops**, а не хто може запустити `crate(1)`.

---

## Площина 1 — privops, привілейоване виконання (єдиний домен довіри)

`crate(1)` встановлюється `-m 0755` (`Makefile`; setuid знято в 1.0.0).
`crated` працює від root (rc.d) і є єдиним привілейованим бінарником.
Він виконує root-операції лише у відповідь на закритий набір **privops-
вербів** (`create_jail`, `destroy_jail`, `attach_zfs`, `set_rctl`,
`configure_iface`, `add_pf_rule`, `signal_jail`, `apply_devfs_ruleset`,
… — `lib/privops_pure.h`). До нього ведуть два транспорти:

- **HTTP — `POST /api/v1/privops/<verb>`.** Gated **лише admin**:
  `isAuthorized(req, config, "admin")` (`handlePrivOp()`, `daemon/routes.cpp`).
  Коментар обробника прямо фіксує задум — *«Privops touch host-wide
  state … so per-container scope from the F2 surface doesn't apply»*
  (`handlePrivOp()`, `daemon/routes.cpp`). На цьому шляху uid оператора лишається
  `0` (cpp-httplib не віддає fd зʼєднання для `getpeereid`), тож
  per-user audit — no-op (`handlePrivOp()`, `daemon/routes.cpp`).
- **libnv `AF_UNIX` сокет (0.9.14).** Gated по групі: лістенер робить
  `chmod` сокета до його mode і `chown` на `root:<group>`
  (`openListener()`, `daemon/privops_listener.cpp`; типовий mode `0660`,
  `Config::privopsSocketMode`, `daemon/config.h`). `getpeereid(2)` дістає uid піра
  (`handleConnection()`, `daemon/privops_listener.cpp`) і живить як гачок per-user audit /
  namespacing, **так і** authorize-before-dispatch гейт нижче.

Диспетчеризація вербів — це `parse → validate → handle` (`dispatchPrivOp`
/ `dispatchPrivOpFromMap`, `daemon/privops_handlers.cpp`). Авторизація
різна за транспортом:

- **HTTP:** перевірки за ресурсом немає — лише `admin`, host-wide за
  задумом (`handlePrivOp()`, `daemon/routes.cpp`).
- **libnv (реальний uid піра):** з 1.1.12 діє authorize-before-dispatch
  гейт (`dispatchPrivOpFromMap` → `PrivOpsAuthzPure::authorize`,
  `lib/privops_authz_pure.cpp`), що enforce-ить пер-user власність для
  вербів із надійним сигналом власності, за `composeForUid`-env:
  `attach_zfs`/`detach_zfs` (`dataset` має бути в межах ZFS-префікса
  викликача `<master>/<uid>`) та
  `set_loginclass_rctl`/`clear_loginclass_rctl` (`loginclass` має бути
  `crate-<uid>` викликача). Чужа ціль → `403` ще до handler'а (fail
  closed). 1.1.13 поширює цей самий гейт на **jid- та name-scoped
  верби**: `set_rctl`, `clear_rctl`, `set_jail_cpuset`, `query_jail_rctl`,
  `signal_jail`, `destroy_jail` (1.1.40: і `exec_in_jail` — суворо:
  *незареєстрований* jid також відбивається, бо exec від root у jail —
  саме те, що реєстр і має обмежувати; bootstrap-поблажка «невідомий →
  allow» для інших jid-вербів тут не діє). З 1.1.72 ім'я лише з цифр у
  `destroy_jail` / `reclaim_iface_from_vnet` гейтиться суворо як jid,
  яким його читає jail(8); раніше реєстр імен його не знав, і будь-який
  jail можна було прибрати за його jid. Демон веде jid→owner-реєстр
  (`lib/jid_owner_registry.*`), фіксує uid оператора в момент
  `create_jail`; наступні верби від іншого оператора відбиваються `403`
  за тим самим реєстром. 1.1.14 додає до того ж реєстру longest-prefix
  `byPath`-резолвер і поширює гейт на **path-scoped верби** —
  `mount_nullfs` / `unmount_nullfs` / `mount_tmpfs` / `mount_devfs` (за `target`) та
  `apply_devfs_ruleset` / `add_devfs_unhide_rule` / `apply_devfs_rules` (за `mount_path`).
  Шлях, що лежить у jail, який в реєстрі належить іншому оператору,
  відбивається `403` (`DenyForeignPath`). 1.1.70 додає сам ruleset:
  `apply_devfs_rules` видаляє і наново заповнює названий набір, тож
  пер-user викликач може назвати лише приватний (10000..59999), яким не
  користується живий jail іншого оператора чи root
  (`DenyForeignDevfsRuleset`; раніше можна було переписати ruleset 4 або
  набір сусіда), а `add_devfs_unhide_rule`, що пише в той набір, який
  використовує mount, пер-user викликачам заборонено повністю
  (`DenyDevfsSharedRuleset`; crate(1) не надсилає його з 1.1.62).
  1.1.93 не дає тенанту захопити ці номери: claim скасовується, якщо
  обробник не вдався, один mount тримає один claim (перенаправлення
  звільняє й видаляє попередній набір), пер-user uid тримає щонайбільше
  256 живих claim-ів, а root більше не перезаписує живий claim іншого
  uid (`DevfsClaimsPure`). `crate run` відмовляється запускати jail, якому
  не вдалося застосувати приватний набір, замість запуску з
  нефільтрованим /dev.
  1.1.15 закриває останній
  вузький залишок: новенький `path`-аргумент `create_jail` зіставляється
  з пер-user `pathPrefix` викликача (виводиться з `path_master_prefix:`
  у crated.conf); чужа ціль → `403` (`DenyForeignCreatePath`). 1.1.17
  закриває останні крос-тенантні діри: **source**-кінець `mount_nullfs`
  (source усередині `path_master_prefix/<uid>` іншого тенанта → `403`
  `DenyForeignSource`; з 1.1.71 так само source, що *містить*
  `path_master_prefix` — `/`, `/var`, `/var/run`, — бо раніше через нього
  кожен тенантський слайс був на відстані одного монтування; а з 1.1.86
  source дозволений лише коли він власний — слайс jail викликача, його
  дім або запис `rootless.share_source_prefixes`, — тож довільний
  host-шлях на кшталт `/etc` відхиляється, а не монтується) і
  два interface-верби, що оперують **конкретним** jail, а не спільним
  host-станом — `configure_iface` (`jexec`-иться в названий `jid` і
  переносить iface у його vnet → гейт за `jid`) та
  `reclaim_iface_from_vnet` (виштовхує iface з названого jail → гейт за
  `jail_name`).

- *1.1.36:* `add_pf_rule` / `remove_pf_rule` / `flush_pf_anchor` —
  `anchor` це per-jail `crate/<kernel-ім'я jail-у>`, тож гейтується як
  `name` у `destroy_jail` (`DenyForeignAnchor` для jail-у іншого
  тенанта, для кореневого якоря `crate` і для будь-якого не-crate
  якоря). *1.1.122:* per-user викликачу лишився тільки `flush_pf_anchor`;
  верби з текстом — `DenyHostFirewall` (див. 3 нижче). `attach_zfs` /
  `detach_zfs` гейтують і `jid`, не лише датасет. jid→owner-реєстр **звіряється** з живим ядром на старті та
  при кожному влучанні лукапу (jid, якого вже нема або який носить
  інше ім'я, скидає свій рядок), а `destroy_jail` забуває за jid,
  розв'язаним до видалення.

Решта вербів проходить гейт: **справді host-global** верби
(`set_iface_up`, `create_epair`) діють на спільний host-стан без
тенант-специфічної цілі — їх не розпулити, лишаються host-wide за
задумом. *1.1.121:* ipfw-верби з вільним текстом (`add_ipfw_rule`,
`remove_ipfw_rule`, `configure_ipfw_nat`, `delete_ipfw_nat`) серед них
більше немає: per-user викликач отримує `403` (`DenyHostFirewall`) і
натомість просить правила свого jail через `set_jail_fw` (див. 3 нижче);
*1.1.122:* так само `add_pf_rule` / `remove_pf_rule`, замість яких —
`set_jail_pf`. **Інтерфейсно-іменовані**
верби (`ifname` у `configure_iface`, `teardown_iface`, `member` у
`bridge_add_member` / `bridge_del_member`, iface у
`reclaim_iface_from_vnet`, `set_iface_up`, `disable_iface_offload`,
`set_iface_inet_addr`, `set_iface_mac`) теж несуть тенант-сигнал —
epair-половинка належить тому, чий `create_epair` її створив, — і з
1.1.43 демон розв'язує його через **iface→owner-реєстр**
(`lib/iface_owner_registry.*`, persist у `/var/db/crate/iface_owners.tsv`):
обидві половинки записуються при `create_epair` на uid піра,
забуваються при `teardown_iface`, звіряються з живим списком
інтерфейсів хоста. Per-user викликач може називати лише epair-половинки:
чужа половинка → `403` (`DenyForeignIface`), хостовий інтерфейс за
іменем (`em0`, `bridge0`, `vlan…`) → `403` (`DenyHostIface`) — дірка
«перенести будь-який NIC хоста у свій vnet» закрита, — а незареєстрована
половинка отримує ту ж bootstrap-поступку, що й невідомий jid. Міст у
`bridge_add_member` / `configure_iface` з 1.1.123 теж перевіряється (див.
3 нижче); `bridge_del_member` лише виймає власну половинку викликача.
Усе інше, що несе operator-controlled ownership-сигнал, гейтується. Обробники лишаються uid-сліпими; гейт іде
попереду них.

> Наслідок: **будь-хто, хто має доступ до privops (`admin`
> bearer-токен або членство в групі privops-сокета), — root на хості.**
> Справа не лише в спільних host-global вербах (фаєрвол,
> host-плюмбінг інтерфейсів). Самі гейтнуті верби залишають прямі шляхи
> до root на хості, бо так задумано («єдиний домен довіри щодо хоста»).
> Відомі шляхи:
>
> 1. **`mount_nullfs` з host-шляху.** *Закрито для per-user-поділу в
>    1.1.86*: source тепер має бути власним — під слайсом jail викликача,
>    під його домом або під записом `rootless.share_source_prefixes`, — а
>    кожне privops-монтування nosuid/nodev. `/etc` на запис у jail
>    відхиляється. У single-trust-розгортанні (без `path_master_prefix`)
>    старе правило «будь-який host-шлях» лишається за задумом.
> 2. **`apply_devfs_rules` на власному приватному ruleset.** *Закрито для
>    per-user-поділу в 1.1.86*: правило може відкрити лише ті globи, що їх
>    емітить сам crate (базові ноди, `bpf*`, класи `devices:`), тож
>    `path kmem unhide` / `path * unhide` / сирий диск відхиляються; а
>    `mount_devfs` застосовує штатний jail-ruleset під час монтування, тож
>    `/dev` жодної миті не є всім деревом пристроїв хоста.
> 3. **Host-global верби.** `add_ipfw_rule`, `configure_ipfw_nat`,
>    `delete_ipfw_nat` і `remove_ipfw_rule` працюють з усім ipfw-набором
>    хоста (будь-який номер правила, будь-який NAT-інстанс). *Закрито для
>    per-user-поділу в 1.1.121*: вони відхиляються (`DenyHostFirewall`), а
>    правила jail складає сам crated (`set_jail_fw`, `lib/ipfw_jail_pure`)
>    зі структурованого запиту: слот — з оренди jail, адреса jail — з
>    його власного epair (або з його блоку `network_pool`), інтерфейс,
>    адреса, LAN і резолвер хоста — з того, що бачить сам crated. Правила
>    належать оренді: звільнення, `destroy_jail` і reconcile мертвого jail
>    знімають їх до того, як слот вільний, а спільний NAT crated піднімає
>    з першим користувачем і знімає з останнім. Проброшений порт хоста
>    має бути в `rootless.inbound_ports` з crated.conf (типово — жодного)
>    і ще не проброшений до іншого jail. *pf-бік закрито в 1.1.122*:
>    `add_pf_rule` і `remove_pf_rule` теж відхиляються, а якір jail
>    `crate/<jail>` складає сам crated (`set_jail_pf`,
>    `AutoFwPure::composeJailAnchor`) зі значень: адреса bridge-jail у
>    пулі (звірена з `network_pool` і блоком викликача в ньому), epair
>    NAT-режиму (IPv6 jail — ULA його пари), політика `firewall:` на
>    власних половинах epair викликача, block-ip — лише адреси. Ім'я
>    якоря — kernel-ім'я jid, зовнішній інтерфейс і IPv6-адреса хоста —
>    з того, що бачить сам crated, host-порт rdr6 проходить через
>    `rootless.inbound_ports`, як і ipfw-проброс, а якір належить оренді
>    (скидається при звільненні, `destroy_jail` і reconcile мертвого
>    jail). Жодна частина запиту не потрапляє в pf як текст, і жодне
>    ім'я хоста не доходить до pfctl.
>    `create_epair` і `create_bridge` додають інтерфейси хоста.
>    (`create_bridge` приймає ім'я виду `bridge<N>` або, з 1.1.82,
>    `crate<N>`; з `pool_gateway` демон ставить на новий міст адресу
>    шлюзу власного `network_pool` — у запиті адреси немає. З 1.1.83
>    `bridge_del_member` прибирає міст із позначкою crate, щойно з нього
>    вийшов останній учасник; verb-а, що видаляє міст за іменем, немає.)
>
> Гейти 1.1.12 → 1.1.71 закривають на libnv-шляху крос-тенантний доступ
> до ZFS-датасетів, RCTL-umbrella, а також до jid-, name-, path-scoped,
> create-jail-path, mount-source та per-jail-interface поверхні. 1.1.86
> для per-user-поділу йде далі: закриває 1 і 2 вище, робить невідомий
> jid/ім'я/інтерфейс відмовою замість bootstrap-allow (тож тенант уже не
> сигналить, не знищує, не rctl-ить і не переплюмблює власні jail-и
> хоста), звужує `create_jail` (без `enforce_statfs=0`) і прив'язує
> `set_iface_inet_addr` до point-to-point-префікса.
>
> **Відомі шляхи пункту 3 для per-user-поділу закрито з 1.1.125; це ще
> не твердження про повну межу проти ворожого оператора** — свіжого
> аудиту кожного верба відтоді не було (TODO §1). 1.1.125 закрив data
> plane між тенантами: NAT-jail per-user викликача шле лише зі своєї
> адреси й не пересилається в epair іншого jail (правила crated, перед
> усіма слотами), а його epair — `private`-член спільного мосту
> `network_pool` і мосту зі списку, тож jail-и тенантів не зустрічаються
> там на L2. (1.1.124 додав per-uid-квоти — `rootless.quotas` у crated.conf: живі
> пари epair, мости, створені викликачем, слоти фаєрвола його jail-ів,
> типово 64 / 8 / 64, понад них — 429, — тож один тенант уже не забирає
> всі fw-слоти й не засипає хост інтерфейсами.) (1.1.123 закрив частину з мостами:
> `bridge_add_member` і `configure_iface` ставлять epair per-user
> викликача лише в міст зі списку `rootless.bridges` у crated.conf або
> в міст, який зробив crate, — спільний міст `network_pool` чи міст,
> створений тим самим викликачем, який crated позначає його uid. LAN- і
> VM-мости хоста відхиляються, доки їх не внесено до списку.) (1.1.121 закрив ipfw-частину: ipfw-правила
> з вільним текстом, спільний NAT, який створював клієнт, і правила
> звільненого слота, що жили довше за нього; 1.1.122 — pf-частину:
> вільний текст якоря — `block drop quick all`, `rdr` host-порту,
> `route-to` / `dup-to`.) До цих релізів кожен із них вів на хост, а
> через нього до кожного тенанта.
>
> До того аудиту видати оператору privops вважається тим самим, що
> видати старий setuid `crate(1)`. Взаємно недовірливі оператори
> отримують лише pool-scoped control-сокет або bearer-токен (Площина 2).
> Аудит і LOW-залишки data plane (маршрут через шлюз мосту пулу, NAT-jail
> до jail на мосту пулу через хост) — у TODO §1.

### Per-user namespacing — це зручність, а не межа

Rootless-режим виводить пер-операторні шляхи, ZFS-префікси, мережеві
sub-CIDR та RCTL-umbrella-клас з uid оператора, що під'єднався
(`lib/per_user_*`, `lib/runtime_paths_pure.*`; див.
[`rootless-migration.md`](rootless-migration.md)). Це чисто розділяє
**чесних** операторів — jail'и `web` від alice і bob осідають у різних
ZFS-піддеревах і CIDR.

> Нотатка про розмір (1.1.18): мережевий sub-CIDR кладе кожен uid у slot
> з `subPrefix − masterPrefix` біт. Master-CIDR / sub-prefix треба
> розмірити під діапазон uid операторів — `/16` master з `/24` subs
> вміщає лише uid 0–255, тож реальні uid (≥ 1000) потребують ширшого
> master (напр. `/8` → `/24` = 16 slot-біт). uid поза діапазоном тепер
> **дає помилку** на етапі compose, а не тихо аліасить чужий sub-CIDR
> (до 1.1.18 був wrap, два чесні оператори могли колізнути).

Це **не** ворожостійка межа на privops-площині. Пер-uid-префікс
рахується **на боці клієнта** (в `crate(1)`) і передається в запиті;
`crated` **не** перевиводить і не валідує `jid` / `dataset` / `path`
із запиту проти uid піра. Ворожий член privops-групи може зібрати сирий
nvlist-запит, що називає префікс іншого оператора, і `crated` його
виконає. Тож «bob can't run a jail in alice's ZFS prefix»
([`rootless-migration.md`](rootless-migration.md)) тримається для чесних
клієнтів через чесний `crate(1)`; це не межа, яку enforce-ить демон.
Enforce-нута ворожостійка ізоляція живе на Площині 2.

---

## Площина 2 — спостереження / контроль з пулами (ізольовано)

Непривілейована поверхня `crated`. Потенантна ізоляція enforce-иться на
точках входу, що несуть ідентичність викликача.

### 2a. Виділені control-сокети (0.7.10) — ізольовано

Пер-групові `AF_UNIX` сокети під `/var/run/crate/control/`, з трьома
рівнями захисту:

1. **Права ФС (ядро).** Сокет `chmod`-нуто до spec-mode і `chown`-нуто
   `root:<group>`, тож тільки члени групи можуть `connect(2)` —
   `bindSocketOrThrow()`, `daemon/control_socket.cpp`.
2. **`getpeereid(2)` re-check gid.** Навіть якщо mode послаблять, пір
   має належати до очікуваного gid сокета — за ефективним gid або
   (1.1.90) за додатковою групою (`getgrouplist(2)`, звичний випадок
   `pw groupmod <група> -m <користувач>`), щоб легітимного члена групи
   не відхилили, хоч права групи на сокет його впустили —
   `handleConnection()`, `daemon/control_socket.cpp`, що живить `ControlSocketPure::authorize`
   (`ControlSocketPure::authorize()`, `daemon/control_socket_pure.cpp`, `Decision::DenyGidMismatch`).
3. **Pool ACL.** Для пер-контейнерних дій пул контейнера
   (`PoolPure::inferPool`, `ControlSocketPure::authorize()`) має бути
   видимим у списку `pools` сокета — `poolVisibleOnSocket` (`authorize()`,
   визначено `daemon/control_socket_pure.cpp`). Мутуючі дії (`PATCH resources`,
   `POST start`/`stop`/`restart`) додатково вимагають роль `admin`
   (`authorize()` → `DenyRoleMismatch`, 0.8.13). `restart` запускає
   `.crate` за іменем *контейнера*, яке для jail, чиє ім'я ядра його не
   містить, береться з каталогу jail, а його обирає privops-тенант; з
   1.1.94 пул цього імені теж має бути видимим (`restartTargetVisible()`;
   HTTP-маршрут так само звіряє з ним токен).

Результат: сокет alice (`pools: ["alice"]`) не може спостерігати,
патчити чи стартувати/спиняти jail у пулі bob. Це механізм, на який
покладається мультитенантне розгортання. Зауважте: ці сокети покривають
лише *control*-поверхню — вони **не** експонують `create_jail` /
`attach_zfs`, які є privops (Площина 1). Pool ACL обмежує, *якими*
jail-ами сокет може керувати, а не те, що зможе зробити запущений
контейнер: `start` з `admin`-сокета виконує записаний `.crate` цього
контейнера від root — з усіма host-share'ами та скриптами з його
spec. Видавайте `admin`-сокети лише тим операторам, яким довірили б і
сам spec.

### 2b. Віддалені bearer-токени (0.7.1 scope, 0.7.4 pools) — ізольовано

HTTP-клієнти автентифікуються bearer-токеном, що несе термін дії
(`AuthToken::expiresAt`, `daemon/config.h`; `0` == ніколи), scope-глоби шляхів
(`AuthToken::scope`, `daemon/config.h`; матчить `AuthPure::pathInScope`,
`lib/auth_pure.cpp`), роль і pool ACL (`AuthToken::pools`, `daemon/config.h`).
`checkBearerAuthFull` гейтить термін + scope + роль
(`lib/auth_pure.cpp`); пер-контейнерний pool-гейт —
`isAuthorizedForContainer` → `PoolPure::tokenAllowsContainer`
(`daemon/auth.cpp`).

> Застереження: **`admin`**-bearer-токен також відмикає privops HTTP-
> площину (2a вище gated по ролі, privops gated по `admin`). Тож
> admin-токен — host-wide, **не** обмежений пулом. Лише
> `viewer`/pool-scoped токени несуть ізоляцію.

### 2c. ws-консоль, інтерактивний шелл — ізольовано (bearer + pool)

Websocket-консоль дає інтерактивний `jexec`-шелл усередині jail, тож її
гейт навантажений. Вона вимагає `admin` bearer-токен
(`handleClient()`, `daemon/ws_console.cpp`) **і** щоб пул jail був дозволений токеном
(`PoolPure::inferPool` / `tokenAllowsContainer`,
`handleClient()`, `daemon/ws_console.cpp`).

Без `console_ws.tls` (1.1.99; типово вимкнено) лісенер працює відкритим
текстом, і цей admin-токен іде мережею незашифрованим, якщо консоль не
прив'язана до loopback (типово, `console_ws.bind: 127.0.0.1`) і не
доступна через тунель; `crated` попереджає при старті про такий bind не
до loopback. З ним консоль обслуговує `wss://` із `tls.cert` /
`tls.key` HTTP-лісенера (TLS 1.2+), а з `tls.ca` вимагає клієнтський
сертифікат, підписаний ним; TLS-handshake рахується в той самий дедлайн
до автентифікації, що й заголовок (`tlsAccept()`, `Conn`). До автентифікації
handshake має сумарний дедлайн 15 с, а одна адреса піра може тримати
щонайбільше 4 незавершені handshake (`readHttpHeaders()`,
`acceptLoop()`, `WsPure::PeerSlots`), тож повільний чи бездіяльний
клієнт не займе 64 слоти сесій.

### 2d. Локальний Unix-сокет до головного HTTP API — НЕ ізольовано

Головний HTTP API `crated` також доступний через локальний Unix-сокет.
На цьому шляху cpp-httplib не віддає fd піра, тож `getpeereid(2)` не
підключено. **Unix-сокет-пірам довіряють цілком:**

- `isAuthorized` одразу повертає `true` для Unix-пірів, оминаючи
  bearer-auth — `isAuthorized()`, `daemon/auth.cpp`.
- `isAuthorizedForContainer` так само оминає pool ACL для Unix-пірів —
  `isAuthorizedForContainer()`, `daemon/auth.cpp`.

**Як визначається «Unix-пір» (1.1.23).** `crated` запускає два окремі
екземпляри `httplib::Server` — один на TCP, другий на Unix-сокеті
(`Server::start()`, `daemon/server.cpp`). `registerRoutes()` знає, який
із них налаштовує, і встановлює pre-routing обробник, що на кожному
запиті **стирає будь-який заголовок `X-Crated-Listener`, надісланий
клієнтом, і проставляє авторитетне значення** (`unix` / `tcp`) для
сервера, який прийняв з'єднання (`registerRoutes()`, `daemon/routes.cpp`).
`isUnixSocketPeer()` читає лише цей маркер. Тож TCP-клієнт не може
видати себе за сокет-пір, а відсутній маркер трактується як недовірений
TCP (fail-closed). До 1.1.23 локальність виводилася з порожнього
заголовка `REMOTE_ADDR` — TCP-клієнт міг перекрити його власним
порожнім заголовком, що давало потенційний обхід токена за увімкненого
TCP-слухача.

Тому mode файлу сокета (типово `0660 root:wheel`,
`Config::unixSocketMode`, `daemon/config.h`) — *єдиний* гейт на те, хто
може дістатися довіреного слухача. Тож локальний доступ до головного
API — це, як і privops, **єдиний домен довіри**. Auth на основі
`getpeereid` тут ще попереду (roadmap §5.3). Лише виділені
control-сокети (2a) несуть пер-пул ідентичність локально.

---

## Інваріант, сформульований для імплементаторів

> **Міжтенантна ізоляція = pool ACL (control-сокет `pools`, токен
> `pools`) + scope токена, enforce-нуті на кожен запит, прив'язані до
> пулу цільового jail. Вона існує лише на точках входу, що несуть
> ідентичність викликача (Площина 2a/2b/2c). Privops-площина та
> Unix-сокет головного API — єдині домени довіри.**

Це контракт, який успадковує будь-яка нова привілейована поверхня.

---

## Відкритий розрив і guardrail для його закриття

1.1.12 почав закривати цей розрив: libnv-шлях тепер авторизує
`attach_zfs`/`detach_zfs` (за ZFS-префіксом) і loginclass-RCTL верби (за
`crate-<uid>`) перед диспетчеризацією. Решта Площини 1 — досі єдиний
домен довіри: host-wide `admin`-токен на HTTP, host-wide членство в групі
на libnv-сокеті для кожного не-гейтнутого верба. Це прийнятно **доки
доступ до privops трактується як еквівалент видачі старого setuid
`crate(1)`** — тобто видається лише цілком довіреним операторам.

Невирішене напруження: rootless-модель *вимагає*, щоб `crate(1)` мав
доступ до privops, аби взагалі створити jail, тоді як per-user
namespacing (вище) подається як мультитенантна ізоляція. Щоб зробити сам
privops безпечним для **взаємно недовірливих** операторів, для *кожного*
верба мусить виконуватись таке — інакше per-user-розділення є гігієною
для чесних операторів, а не межею безпеки:

1. **Авторизуй до диспетчеризації.** uid/gid від `getpeereid`
   *ідентифікує* викликача; він **не** *авторизує* операцію. Кожен
   привілейований верб має проганяти ownership-перевірку — тієї ж форми,
   що `poolVisibleOnSocket` / `tokenAllowsContainer` — прив'язану до
   **цільового** jail/пулу/датасета, *перед* виконанням операції.
   *Зроблено (1.1.12):* dataset- і loginclass-верби
   (`lib/privops_authz_pure.cpp`).
   *Зроблено (1.1.13):* jid- та name-scoped верби — `set_rctl`,
   `clear_rctl`, `set_jail_cpuset`, `query_jail_rctl`, `signal_jail`
   (за `jid`) і `destroy_jail` (за `name`). Демон веде
   **jid→owner-реєстр** (`lib/jid_owner_registry.*`, persist у
   `/var/db/crate/jid_owners.tsv`); uid оператора записується у момент
   `create_jail`; наступні jid/name-scoped верби від іншого оператора
   відбиваються `403` ще до handler'а. Jail-и, створені до 1.1.13, у
   реєстрі відсутні — bootstrap-поступка пропускає їх, щоб не зламати
   upgrade-шлях.
   *Зроблено (1.1.14):* path-scoped верби — `mount_nullfs` /
   `unmount_nullfs` / `mount_tmpfs` / `mount_devfs` (за `target`) та `apply_devfs_ruleset` / `apply_devfs_rules` /
   `add_devfs_unhide_rule` (за `mount_path`). Реєстр віддає
   longest-prefix `byPath`-лукап; шлях у jail, що належить іншому
   uid'ові, відбивається `403` (`DenyForeignPath`); шлях поза будь-яким
   зареєстрованим jail-ом проходить за тією ж bootstrap-поступкою —
   *звужено в 1.1.35:* якщо налаштовано `path_master_prefix`,
   незареєстрований `target` / `mount_path` дозволений лише всередині
   власного зрізу викликача `<master>/<uid>` (інакше
   `DenyUnownedPath`), тож каталоги хоста, файл реєстру, хостовий
   `/dev` і *зупинений* rootfs іншого тенанта (забутий `destroy_jail`)
   більше не досяжні через `mount_nullfs` / `unmount_nullfs` / devfs.
   Без спліту поведінка єдиного домену довіри не змінилась.
   *Зроблено (1.1.15):* останній вузький залишок — `path`-аргумент
   `create_jail`. `PerUserEnvPure::Config` отримав `pathMasterPrefix`
   (конфіг у crated.conf через `path_master_prefix:`); `composeForUid()`
   виводить `env.pathPrefix = <master>/<uid>`. Гейт виконує
   `PrivOpsAuthzPure::pathOwned(req.path, env.pathPrefix)` —
   slash-anchored prefix-match тієї ж форми, що `datasetOwned` для ZFS.
   Чужа ціль → `403` (`DenyForeignCreatePath`). Порожній
   `pathMasterPrefix` зберігає легасі-форму (Allow), щоб існуючим
   deployment-ам не доводилось переконфігуруватись на апгрейді.
   *Зроблено (1.1.35):* поле `parameters` у `create_jail`. Раніше воно
   перевірялось лише на перенос рядка та shell-метасимволи і далі
   розбивалось прямо в argv `jail -c`, тож будь-який член privops-групи
   міг передати `exec.prestart=…` (виконується **на хості як root**),
   `mount.fstab=`, `allow.mount.*`, `devfs_ruleset`, `ip4.addr` або
   другий `name=` / `path=`, що перекриває гейтовані.
   `PrivOpsPure::validateJailParameters` тепер пропускає лише
   whitelist `key=value`: дев'ять булевих `allow.*`, які crate сам
   виставляє, `enforce_statfs` (0–2), `securelevel` (−1–3) та
   `children.max`; усе інше — `400`.

2. **Пер-операторний namespacing — це зручність, а не межа.** Будь-який
   аргумент `path` / `jid` / `dataset`, що перетинає privops-сокет, має
   бути перевиведений або зваліджований **на боці демона** проти
   uid-префікса викликача — ніколи не братись на віру. *Зроблено* для
   `dataset` (1.1.12), для `jid` / `name` jail-у (1.1.13, через реєстр),
   для path-scoped runtime-вербів (1.1.14, longest-prefix `byPath` на
   тому ж реєстрі) та для новенького шляху `create_jail` (1.1.15,
   slash-anchored prefix проти `env.pathPrefix`).
   *Зроблено (1.1.35):* рядкові перевірки вище підкріплено
   канонізацією — `crated` робить `realpath()` для кожного
   шлях-аргумента (`target`, `source`, `mount_path`, `path` у
   `create_jail`) перед дією handler'а і відбиває той, що не
   резолвиться сам у себе (`400 path_not_canonical`). Тенант контролює
   вміст свого jail root, тож підкинутий там symlink інакше давав би
   рядок, що проходить перевірки реєстру/префікса, тоді як ядро
   монтує чи створює деінде. Клієнтська сторона (`lib/run_gui.cpp`)
   так само робить `lstat()` кожної цілі nullfs-монтування всередині
   jail-у і приймає лише порожній звичайний файл, який створила сама.
   *Зроблено (1.1.119):* перевірка і syscall більше не зустрічаються
   через шлях. Обробники відкривають `target`, `source`, `mount_path` і
   `path` у `create_jail` від `/` без переходу за symlink-ами й тримають
   дескриптор (`lib/mount_at`). Вони роблять nmount з дочірнього процесу,
   що стоїть у цілі (`fspath` "."), запускають `devfs -m .` і
   `jail -c path=.` звідти ж, після монтування звіряють inode і generation
   джерела nullfs (і відмонтовують при розбіжності), а відмонтовують за
   fsid, перевіривши, що змонтовано саме там. Компонент, підмінений
   symlink-ом після перевірки, нічого не змінює. У VM з FreeBSD 14.5
   тенант, що ганяв 400 запитів `mount_nullfs` і 150 `create_jail`, з
   1.1.118 поклав 16 монтувань і 14 коренів jail на каталог хоста, з
   1.1.119 — жодного. Залишок: nullfs-монтування на *файл*
   (`files/share` між файловими системами) досі називає свій листок;
   його перевіряють до і після монтування й відкочують, якщо листок
   став symlink-ом, але на цю мить воно існує.

3. **Fail closed при втраті ідентичності.** На будь-якому шляху, що
   авторизує, збій `getpeereid` має давати deny. *Зроблено (1.1.19):*
   libnv-лістенер відбиває з'єднання `403`, коли `getpeereid` падає, а
   `rootless_per_user` увімкнено, замість деградації до `peerUid = 0`
   (що диспетчер трактував би як admin/host-wide шлях і пропустив би
   кожен пер-тенант гейт). Деградує до no-op лише коли пер-user
   enforcement вимкнено — там `peerUid` живив тільки audit-хвіст, не
   рішення доступу.

Те, що лишається host-wide після (1)–(3), — це **задум**, а не
відкладений гейт: справді host-глобальні верби (`set_iface_up`,
`create_epair`, `create_bridge` — спільний стан хоста без тенант-цілі;
інтерфейсно-іменовані верби гейтуються з 1.1.43, ipfw-верби з вільним
текстом per-user викликач з 1.1.121 не отримує (`set_jail_fw` складає
правила його jail), pf-верби з вільним текстом — з 1.1.122
(`set_jail_pf` складає його якір), а спільний *стан* фаєрвола — слот ipfw і лічильник посилань на
forwarding — з 1.1.57 веде сам демон через пару `acquire_fw_lease` /
`release_fw_lease` з перевіркою jid, тож тенант бере слот лише для
власного jail і сам sysctl не перемикає; з 1.1.85 оренда може просити
ще й два bridge-pfil sysctl, потрібні політиці `firewall:`
(`bridge_pfil`), і crated зважає на це лише тоді, коли у його власному
`crate.yml` стоїть `firewall_bridge_pfil: true` — чи фільтрує pf мости
хоста, вирішує оператор, а не викликач), `admin`-only HTTP-транспорт
(без uid піра) і bootstrap-
поступка, що пропускає jid-и / імена, відсутні в реєстрі (для шляхів
з 1.1.35 вона обмежена власним префіксом викликача). Мультитенантне
розгортання, яке має тримати операторів подалі від цієї поверхні, досі
потребує довіреного брокера, а не видачі операторам сирого доступу до
privops-сокета.

---

## Рекомендації для розгортання (взаємно недовірливі тенанти)

- **Видавайте недовіреним операторам:** лише pool-scoped виділений
  control-сокет (2a) та/або `viewer`/pool-scoped bearer-токен (2b).
- **Не видавайте недовіреним операторам:** доступ до privops-сокета (по
  групі), `admin`-bearer-токен, Unix-сокет головного API чи `crate(1)`,
  якому потрібен privops для створення jail'ів.
- Розділення чесних операторів (per-user шляхи/датасети/CIDR) та
  enforce-нута ворожостійка ізоляція (pool-ACL'нута Площина 2) — це різні
  гарантії; не плутайте їх.

### Експозиція GUI-пристроїв (`gui.mode: compositor`)

Запуск Wayland-композитора всередині jail може відкрити вузли
пристроїв хоста, які типовий devfs-ruleset ховає:

- **`gui.backend: headless`** (за замовчуванням) — рендер офскрін,
  віддається через VNC (`wayvnc`). **Не відкриває input-пристроїв**;
  торкається `/dev/dri/*` лише за наявності render-вузла (GPU-
  прискорення). Безпечно для напівдовіреного навантаження.
- **`gui.backend: drm`** — jail напряму керує фізичним GPU та input.
  crate робить unhide **`/dev/dri/*` та `/dev/input/*`** у devfs-
  в'юшці jail'а і прокидає хостовий `seatd`-сокет. Це справжня
  привілейована поверхня: процес у такому jail може читати **всі**
  події вводу по всьому хосту (кожне натискання клавіш, кожен рух
  вказівника) і працювати з GPU на рівні KMS. Вважайте jail з
  бекендом `drm` частиною довіреного дисплейного домену хоста — **не**
  видавайте його взаємно недовірливому тенанту. Він opt-in саме тому,
  що дефолт (`headless`) цієї експозиції уникає.

### Спільний дисплейний план (`gui: auto`, `gui.mode: wayland`, `x11` shared)

Окремо від експозиції пристроїв вище, **спільний** GUI-шлях — дефолт
для простої опції `x11`, і те, у що розгортається `gui: auto`, коли в
хоста є досяжний дисплей — дає jail вхід у **дисплейну сесію самого
оператора хоста**:

- **X11 shared** монтує сокет дисплея, названого в `DISPLAY`, і ставить
  `DISPLAY`. Будь-який X-клієнт у jail читає кожне натискання клавіш і
  керує кожним вікном на тому X-сервері (X не має ізоляції між
  клієнтами). crate друкує голосне попередження
  (`CRATE_X11_SHARED_ACK=1`, щоб приглушити). З 1.1.78 це лише той один
  сокет, тільки для читання — а не весь хостовий `/tmp/.X11-unix`, де
  лежали й усі інші X-сервери хоста і де jail міг створювати записи.
- **Wayland** (`gui: auto` на Wayland-хості або `gui.mode: wayland`).
  Wayland ізолює звичайних клієнтів один від одного, але власний сокет
  компонувальника несе й його привілейовані протоколи:
  `virtual_keyboard` / `virtual_pointer` (інжект вводу в будь-яке
  вікно), `screencopy` / `export_dmabuf` (знімок будь-якого виводу чи
  вікна), `data_control` (читання й запис буфера обміну),
  `foreign_toplevel` (перелік і дії над вікнами інших клієнтів),
  `layer_shell`, session-lock та input-inhibit. З 1.1.78 crate **не**
  монтує цей сокет, коли може цього уникнути: він просить у
  компонувальника **security context** (`wp_security_context_v1`) —
  власний слухаючий сокет crate, позначений sandbox-рушієм
  `io.github.click0.crate` та іменем jail, на якому компонувальник
  обслуговує клієнтів без привілейованих протоколів, — і монтує в jail
  саме його. Виміряно на sway 1.9: обмежений сокет віддає 29 із 44
  глобалів; 15 притриманих — перелічені вище плюс керування виводами,
  гама, input-method, keyboard-shortcuts-inhibit і сам менеджер
  security context (контексти не вкладаються). Які саме протоколи
  притримати — політика компонувальника, а не crate.
  `crate doctor` каже, чи вміє це компонувальник (wlroots 0.17 /
  sway 1.9, KWin 6, Mutter 46 і новіші).

  `gui/wayland_security_context` визначає, що буде інакше: `auto`
  (дефолт) повертається до власного сокета компонувальника і друкує
  попередження з 1.1.77 (`CRATE_WAYLAND_SHARED_ACK=1`, щоб приглушити);
  `require` відмовляється запускатись; `off` свідомо монтує власний
  сокет компонувальника — для jail, якому привілейовані протоколи й
  призначені (панель, запис екрана).

Чого security context **не** змінює: вікна jail усе одно на екрані
оператора, в його сесії. Звичайний обмін буфером із вікном у фокусі
працює, що дозволено клієнтові з пісочниці — вирішує компонувальник, а
баг компонувальника — це баг хоста. Jail у режимі X11 shared нічого з
цього не має — він повністю всередині сесії. Тож спільний дисплейний
план і далі — **одна дисплейна сесія, а не межа між тенантами**: з X11
shared або з власним Wayland-сокетом компонувальника (`off` чи
fallback) тенант в одному такому jail може інжектити ввід, знімати
екран і керувати GUI кожного іншого jail на тому самому дисплеї та
самого хоста. Взаємно недовірливому тенанту давайте `gui.mode:
headless`, `nested` чи `compositor` (кожен отримує власний дисплейний
сервер) або щонайменше `gui/wayland_security_context: require`.
Аудіо-сокети, що монтуються поряд (PipeWire / PulseAudio), — одна
спільна шина: клієнт у jail може записувати потоки інших тенантів.

`headless` / `nested` / `gpu` — це окремі дисплеї, а з 1.1.78 ще й
запечатані. Кожен запуск створює 16-байтовий `MIT-MAGIC-COOKIE-1` і
стартує свій X-сервер із `-auth` (Xvfb запускався з `-ac`, Xephyr і
Xorg — без `-auth`, що для X-сервера означає «ласкаво просимо кожного
локального клієнта»); cookie потрапляє в jail як
`/var/run/crate-Xauthority` (`XAUTHORITY`), до x11vnc і до `crate gui
screenshot`. Сокет сервера й далі лежить у хостовому `/tmp/.X11-unix`,
але інший локальний користувач чи інший jail отримує там
«Authorization required». Сам jail бачить лише власний сокет (1.1.74).

`vnc: true` — окрема експозиція. x11vnc і — з 1.1.78 — websockify
(`novnc: true`) слухають на `gui/vnc_bind`, за замовчуванням loopback
(раніше websockify слухав на всіх інтерфейсах). Пароль не встановлено,
доки не задано `gui/vnc_password`: із не-loopback `gui/vnc_bind`
задавайте його і закривайте порт фаєрволом. На IPv6 ніщо не слухає,
доки `gui/vnc_bind6` не назве адресу (1.1.79; раніше x11vnc і
вбудований сервер відповідали на кожній IPv6-адресі хоста, навіть коли
`gui/vnc_bind` лишався на loopback — хост зі старішою версією,
`vnc: true` і маршрутизованою IPv6-адресою віддавав цей дисплей у
мережу, якщо цього не перекривав фаєрвол).

---

## Див. також

- [`rootless-migration.md`](rootless-migration.md) — міграція
  setuid → privops (0.9.0–1.0.0) і per-user-модель.
- [`security-command-paths.md`](security-command-paths.md) — абсолютні
  шляхи команд / санітизація env (CWE-426). Тепер найрелевантніше для
  `crated`, бо саме цей процес запускає host-інструменти від root.
- [`implementation-roadmap.md`](implementation-roadmap.md) §5.1
  (високорівневі REST write-ендпоінти), §5.3 (`getpeereid`-auth на
  головному API).
