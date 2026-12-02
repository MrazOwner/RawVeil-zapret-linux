> **Исторический документ.** Это прежний README (до перехода на nftables +
> NFQUEUE). Описанная здесь архитектура (eBPF TC, ring buffer, AF_PACKET)
> **устарела** и не соответствует текущему коду — актуальное описание см.
> `README.md`.

# RawVeil

RawVeil — экспериментальный демон для Linux, который перехватывает исходящий
трафик через nftables + NFQUEUE, разбирает TLS/QUIC/STUN/RTP, применяет стратегии
фрагментации и переотправляет изменённые L3-пакеты через `IPPROTO_RAW` +
`sendmmsg` с `SO_MARK`. Проект не использует NFQUEUE и не является форком
zapret, GoodbyeDPI или аналогичных проектов.

Основная задача — исследовать и воспроизводить поведение DPI на уровне
L2–L4: разрезать TLS ClientHello, менять порядок сегментов, добавлять
fake-пакеты, управлять TCP window и проверять реакцию серверов.

> **Статус:** инженерный прототип, не production-ready. Поведение зависит от
> конкретного DPI, сети и удалённого endpoint. Успешный TLS handshake не
> гарантирует нормальную передачу данных.

## Последние изменения

- **Шаг 2: `strategies.c` разбит на модули без изменения логики.** `src/engine.c`
  — машина стадий, выбор профиля/стадии, RX-анализ (ServerHello/RST/ICMP),
  SNI-кэш, Auto-TTL; `src/actions/{split,fake,tls,quic,udp}.c` — действия;
  общий внутренний интерфейс и прототипы вынесены в
  `include/actions_internal.h` (бывшие `static`-функции стали linkable, код
  перенесён дословно, поведение не менялось). `Makefile` собирает
  `src/actions/*.c` отдельным правилом в `build/actions`.
- **Ctrl+C больше не оставляет процесс.** В начало `cleanup` установлен
  watchdog (`alarm(5)` + `SIGALRM` → `_exit(1)`), каждый шаг завершения пишется
  в debug-лог (`cleanup: stopping DNS proxy`, `closing capture queue`,
  `removing nftables table`), а внешние вызовы `nft` ограничены `wait_child()`
  с таймаутом 3 с и `SIGKILL`.
- **`rawveil --help` переписан** под текущую архитектуру (nftables + NFQUEUE,
  zero-config флаги, QUIC/DNS quick flags, примеры) и добавлен флаг
  `--queue-num N`, чтобы выбирать NFQUEUE без правки конфига.

- **Шаг 4: захват переведён с eBPF TC на `nftables` + `NFQUEUE`.**
  `src/ebpf/`, `include/ebpf_common.h`, `tools/bin2c.py` и вся BPF-сборка
  удалены; вместо них `src/capture.c` ставит таблицу `inet rawveil`
  (`output`/`prerouting`, priority mangle) и читает очередь
  `libnetfilter_queue` (`[global] queue_num`, по умолчанию 200). Правила
  очереди: DNS при `intercept_plain`, первые 25 пакетов conntrack для портов
  профилей и входящие reply-пакеты (`ct reply packets < 10`) для RX-анализа
  ServerHello/RST/ICMP. Исходящие пакеты получают `NF_DROP` только если
  стратегия отправила свои сегменты, иначе `NF_ACCEPT`; входящие — всегда
  `NF_ACCEPT`. Сокет очереди: rcvbuf 4 МБ, `NFQA_CFG_F_FAIL_OPEN` + GSO,
  правила с `bypass` — `kill -9` демона не роняет интернет. Требования
  изменились: нужны `nftables` и `libnetfilter_queue`, `CAP_BPF` больше не
  нужен. Добавлен пресет `etc/presets/youtube.conf` (multisplit +
  `split_sni=middle` + `split_reverse`). Тесты eBPF/netns удалены, остальные
  12 наборов проходят.

- **`--no-config` / `--zero-config`: полный отказ от файлов конфигурации.**
  Флаг заставляет демон игнорировать `/etc/rawveil/rawveil.conf` и любой
  `--config` (с предупреждением `--no-config overrides --config '...'`):
  конфигурация собирается только из встроенных значений
  (`interface=auto`, `tx_mark=0x5256`, `auto_ttl=true`) и CLI-флагов, а
  относительные пути (`--fake-blob`, списки) разрешаются от текущего каталога.
  `reload`/`SIGHUP` в этом режиме пересобирает конфигурацию из флагов, а не из
  файла. Пример: `sudo rawveil on --no-config --desync=fakedsplit -f 2 --dns-dot`.
- **Запуск на старых конфигах больше не падает из-за `required_caps`.** Если в
  `[security]` задан `drop_privileges_to`, а `required_caps` не содержит
  `CAP_NET_RAW`/`CAP_NET_ADMIN`/`CAP_BPF` (типичный конфиг, написанный до
  появления CAP_BPF), недостающие capabilities теперь **добавляются
  автоматически** с предупреждением в лог вместо фатальной ошибки
  `config: CAP_BPF ... is required for eBPF`. `CAP_SYS_ADMIN` по-прежнему
  считается заменой `CAP_BPF` для старых ядер.
- **`-f N` = число фейков.** `-f` остаётся коротким `--foreground`, но если за
  ним стоит число (`-f 5`) или оно приклеено (`-f5`), флаг трактуется как
  `--fake-count`, поэтому привычная запись в стиле zapret работает; `-f` без
  числа по-прежнему означает «не демонизироваться».
- **Zero-config CLI режим (`rawveil on` без файла конфигурации).** Все
  стратегические флаги собраны в одну строку `args` и прогоняются через тот же
  гибридный парсер, что и конфиг: `--desync`, `--args "..."`, `--fake-count`,
  `--ttl`, `--ttl-min/--ttl-max`, `--fake-sni`, `--fake-sni-rotate`,
  `--fake-blob`, `--fake-order`, `--fooling`, `--split-pos`, `--split-rev`,
  `--splits`, `--seqovl`, `--seqovl-sni`, `--sni-push`, `--rec-split`, `--pad`,
  `--jitter`, `--post-hello-split`, `--wssize`, `--wssize-min`, `--wssize-max`.
  Создаётся профиль `cli_tls` (`tcp/443`, `l7=tls`, `on_verified=bypass`,
  `on_rst=next`, `on_timeout=bypass`) и по умолчанию `cli_quic`
  (`udp/443`, `l7=quic`, `--desync=quic_block`) — браузер сразу переходит на
  TCP; `--quic-args "..."` заменяет его кастомным QUIC-профилем. DNS-прокси
  включается одним флагом: `--dns-doh` / `--dns-dot` (`enabled=true`,
  `intercept_plain=true`, bootstrap `1.1.1.1,1.0.0.1`) или `--dns-off`.
  Отсутствующий `/etc/rawveil/rawveil.conf` больше не ошибка: конфигурация
  собирается в памяти (`interface=auto`, `tx_mark=0x5256`, `auto_ttl=true`).
  Оба CLI-профиля получают `priority=1000` и перекрывают профили из файла.
- **Гибридный формат профилей + расширенный конструктор фейков + `grab-hello`.**
  В `[profile.*]` появился ключ `args = ...` в zapret-стиле: строка флагов
  (`--desync`, `--ttl`, `--fake-*`, `--split-*`, `--wssize-*`, QUIC/UDP-флаги)
  раскрывается в обычные INI-ключи при загрузке, поэтому старые конфиги
  продолжают работать, а неизвестный флаг даёт
  `file:line: unknown flag ...`. Разделитель `||` внутри `args` разворачивается
  в цепочку стадий (`profile`, `profile__2`, …) с автоматическим
  `next_on_fail` и `stage = 1,2,3`. Конструктор фейков получил
  `--fake-blob`, `--fake-payload=tls|http|random|zero` (валидный TLS 1.3
  ClientHello со случайными Random/KeyShare), `--fake-sni-rotate`
  (allow-list доменов), `--fake-ts-offset` (PAWS, сдвиг TSopt + пересчёт
  checksum в `rv_tcp_shift_timestamp`), `--fake-flags`, `--fake-order`
  (`before|between|after|interleave`), вилку `--ttl-min/--ttl-max` для
  auto-TTL, диапазон `--wssize-min/--wssize-max`, `--fake-quic-initial`
  (decoy QUIC Initial с разрешённым SNI), `--udp-fake-blob` и
  `--udp-fake-len=MIN-MAX`. Добавлена подкоманда `rawveil grab-hello
  <domain> -o file.bin` (без root и без демона) — OpenSSL через memory BIO
  собирает настоящий ClientHello, первый TLS Record сохраняется для
  `--fake-blob`. `etc/rawveil.conf` переписан на новый формат
  (`youtube_main`, `youtube_nuclear`, `googlevideo`, `discord_tls`,
  `quic_h3`, `discord_voice`, `default_tls` + SoundCloud) и добавлены
  тесты `tests/config_test.c`, `tests/strategies_test.c`.
- **Bypass Scenario Engine, phase 1 (MVP поверх профилей).** Политика обхода
  стала явной: у профиля появились `stage`, `timeout_ms`, `on_verified`,
  `on_rst`, `on_timeout` и `next_on_fail` (алиас `fallback`). Решение
  `CAPTURE/BYPASS/BLOCK` принимает только движок (`rv_engine_on_packet` /
  `rv_engine_on_rx`), `capture.c` стал чистым транспортом. Зашитая
  «2 секунды без ServerHello» эвристика и неявная цепочка fallback удалены;
  таймеры стадий работают по `CLOCK_MONOTONIC` и обслуживаются из
  ring-buffer цикла (`rv_engine_service`), поэтому поллинг укорачивается до
  ближайшего дедлайна. Переходы логируются (`policy: rst -> stage 2 …`), а в
  stats-файл добавлены `policy_*` счётчики и строки `profile.<name> stage=…
  attempts=… success=… rst=… timeout=…`.
- **Исправления (bugfix-набор):**
  - `interface = auto` действительно находит uplink: раньше запрос
    `RTM_GETROUTE` с `dst 0.0.0.0/::` возвращал **local-маршрут** `0.0.0.0 dev
    lo` (dst_len=32/128, type=local), код отбрасывал его как loopback и падал
    с «no default route» на любой обычной машине. Теперь lookup идёт по
    реальному адресу (1.1.1.1 / 2001:4860:4860::8888), затем dump
    default-маршрутов main-таблицы с выбором по метрике, затем fallback на
    `/proc/net/route` и `/proc/net/ipv6_route`. Добавлен
    `tests/netlink_test.c`, который падает, если в системе есть default
    route, а автодетект его не нашёл.
  - `fake_sni` на больших ClientHello: Chrome отправляет ClientHello ~1.9 КБ,
    он не влезает в один TCP-сегмент, поэтому захваченный TLS-record неполный
    и `rv_tls_replace_sni()` отказывался собирать fake (`cannot rebuild
    fake_sni` в логе) — стадии с `fake_*`/`fakedsplit` фактически работали без
    fake-пакетов. Добавлена same-length замена SNI
    (`rv_tls_replace_sni_inplace`): все TLS-длины остаются валидными,
    перезаписывается только host_name; fake теперь отправляется и для
    неполного record.
  - Шторм ретрансмитов: `arm_stage()` не сохранял `attempt_seq` в tracker,
    поэтому каждый ретрансмит ClientHello заново взводил дедлайн стадии
    (таймаут можно было отодвигать бесконечно) и обнулял бюджет ре-сплитов.
    Теперь попытка фиксируется, а число ре-сплитов на стадию ограничено
    (`RV_MAX_RESPLITS = 2`); после этого отправляется оригинальный
    ClientHello, и медленный handshake не превращается в многосекундную
    лавину (`policy_resplit_capped` в статистике).
  - SNI-кэш больше не переписывается на каждый ServerHello: изменения
    помечаются dirty и сбрасываются на диск не чаще раза в 5 с (и
    принудительно при остановке/reload).
  - Поток больше не остаётся в `CAPTURE` после исчерпания одного из двух
    data-бюджетов: движок режет данные только пока позволяют **оба** окна
    (`desync_data_packets` и `desync_data_bytes`), поэтому CAPTURE теперь
    снимается, как только резать больше нельзя. Это убирает лишний
    userspace-round-trip на долгоживущих потоках (Discord gateway, медиа).
  - `random_split` режет строго внутри SNI: раньше `sni_offset` (относительный
    к TCP payload) смешивался с `payload_off` (абсолютное смещение в кадре) и
    разрез уезжал до hostname.
  - TC ingress теперь, как и egress, распознаёт L3-интерфейсы (TUN/WireGuard):
    RST/ServerHello/ICMP-события и `rx_stats` работают и там; IPv6 extension
    headers в ingress явно fail-open.
  - Anti-shaping больше не «залипает»: `wssize` снимается, когда скорость
    data-фазы восстанавливается выше гистерезисного порога (128 КиБ/с).
  - `negative_ttl` действительно работает: NXDOMAIN/SERVFAIL кэшируются на
    `negative_ttl` секунд, успешные ответы — на `cache_ttl`.
  - `fallback_to_system` / `strict` / `block_plain` управляют plain-DNS
    fallback: при `fallback_to_system=true`, `strict=false`,
    `block_plain=false` запрос уходит в системный resolver помеченным
    (`SO_MARK=tx_mark`) сокетом, поэтому TC egress его пропускает и fallback
    не зацикливается. По умолчанию fallback выключен — поведение прежнее
    (SERVFAIL).
  - `format` для DoH: реализован только `wire`; иное значение даёт
    предупреждение и wire-формат.
  - Дубликаты портов больше не занимают 64-слотовую BPF port map.
  - `make` не перезаписывает существующую eBPF-сборку stub-версией без
    явного `RV_ALLOW_STUB=1` или `make clean`.
  - `install.sh reset` возвращает resolver на всех default-route интерфейсах,
    а не только на захардкоженном `wlan0`.
- **Шаг 2 (историческое; заменено шагом 4):** захват переведён на eBPF TC
  egress + ring buffer. Оригинал
  подавляется в ядре через `TC_ACT_SHOT`; dummy-интерфейс, nftables-таблицы и
  `capture_mode=direct|redirect` удалены.
- Добавлены `egress.bpf.c`, встраивание eBPF-объекта в C-заголовок,
  heartbeat fail-open (500 мс), flow map BYPASS и автоопределение
  интерфейса по default route через Netlink.
- TX остаётся на L3 `IPPROTO_RAW` + `SO_MARK`; TC bypass для собственных
  пакетов работает по `skb->mark`.
- **Шаг 3 (историческое; заменено шагом 4):** `intercept_plain` зеркалит
  non-loopback UDP/TCP DNS в ring buffer,
  резолвит через DoH/DoT, кэширует ответы и инжектирует ответ приложению.
  Strict-режим никогда не отправляет plain DNS upstream.
- **Шаг 4:** TC ingress только читает RX-заголовки (`RST`, `ServerHello`,
  `ICMP Time Exceeded`) и возвращает `TC_ACT_OK`; добавлены Auto-TTL,
  состояния потока `SENT_DESYNC/VERIFIED_OK/FAILED_*` и SNI-кэш стратегий
  с автоматическим fallback.
- **Шаг 5:** `quic_crypto_split` расшифровывает Initial v1/v2 и делит CRYPTO
  на два padded UDP Initial без IP-фрагментации; RX-счётчики включают
  anti-shaping в data-фазе, SNI-кэш сохраняется в JSON атомарно.
- **R&D TLS/TCP:** GREASE flood, TLS record split, fake RST/FIN/decoy SYN,
  TCP URG OOB, seqovl SNI poison, random split/padding и jitter между
  сегментами. Для YouTube сначала используйте `etc/rawveil.youtube-safe.conf`.
- Добавлен безопасный `tools/strategy_probe.py` и `make probe` для проверки
  TLS-сегментации на реальных endpoint без изменения сети.

## Содержание

- [Последние изменения](#последние-изменения)
- [Что реализовано](#что-реализовано)
- [Архитектура](#архитектура)
- [Что обходит и что не обходит](#что-обходит-и-что-не-обходит)
- [Известные проблемы](#известные-проблемы)
- [Требования](#требования)
- [Сборка](#сборка)
- [Установка](#установка)
- [CLI](#cli)
- [Конфигурация](#конфигурация)
- [Профили стратегий](#профили-стратегий)
- [Тестирование](#тестирование)
- [Безопасность](#безопасность)
- [Диагностика](#диагностика)
- [Структура](#структура)
- [Планы](#планы)

## Что реализовано

- Демон на C11 с командами `on`, `off`, `status`, `reload`, `--help`,
  `--version`.
- INI-подобный конфиг. Приоритет значений:
  `CLI > файл конфигурации > defaults`.
- Демонизация, pid-файл с `flock`, защита от второго экземпляра,
  readiness-канал: `rawveil on` возвращает ошибку, если демон не стартовал.
- Graceful shutdown по `SIGTERM`/`SIGINT`, перечитывание конфига по
  `SIGHUP`, запись статистики по `SIGUSR1`.
- Drop privileges после установки nftables-таблицы и открытия сокетов;
  сохраняются `CAP_NET_RAW`/`CAP_NET_ADMIN` (список настраивается).
- Захват: таблица `inet rawveil` (nftables) отправляет целевые пакеты в
  `NFQUEUE` (по умолчанию 200), очередь читается `libnetfilter_queue`.
- Пакеты из очереди возвращаются с `NF_ACCEPT` (bypass/side-effect) или
  `NF_DROP` (оригинал заменён нашими сегментами); `bypass` в правилах и
  `NFQA_CFG_F_FAIL_OPEN` гарантируют, что падение демона не ломает сеть.
- Безопасный разбор Ethernet/VLAN/IPv4/IPv6/TCP/UDP с проверкой длин;
  L3-интерфейсы TUN/WireGuard поддерживаются через synthetic L2 header.
- Разбор TLS ClientHello и SNI, QUIC long/short header, STUN magic cookie,
  RTP.
- Connection tracking с таймаутами, лимитом записей, data-счётчиками и
  freeze для UDP.
- L3 packet builders для IPv4/IPv6 TCP/UDP и фрагментов: буфер начинается
  с IP-заголовка, без Ethernet/VLAN; длины и checksums пересчитываются.
- IPv4 ID и IPv6 Flow Label сохраняются из оригинала; L3-сборщик не
  использует магический `0x5256`.
- IP-фрагментация UDP для IPv4 и IPv6 (QUIC/HTTP3).
- L3 TX через `AF_INET`/`AF_INET6` + `IPPROTO_RAW` и `sendmmsg`; адрес
  назначения берётся из IP-заголовка, `sin_port`/`sin6_port` всегда `0`.
- `SO_MARK` (default `0x5256`) и необязательный `SO_BINDTODEVICE` для
  `send_interface`; оба применяются до сброса privileges.
- Целевые пакеты всегда подавляются в ядре; RawVeil переотправляет
  необработанные L3-пакеты, чтобы не создавать чёрную дыру.
- Стратегии `multisplit`, `fake`, `fakedsplit`, `fake_session`,
  `fake_quic_initial`, `quic_fragment`, `quic_crypto_split`, `quic_block`,
  `none` и fallback-профиль.
- `tools/strategy_probe.py`: безопасная проверка baseline/TCP-chunks/SNI-
  сегментации/TLS-record split на реальных endpoint без root и без изменения
  сети.
- Per-SNI профили (`filter_sni`, `filter_sni_exclude`, `priority`) с
  фиксацией выбранного профиля за потоком.
- Fake TCP с произвольной длиной SNI: пересобираются TLS record/handshake/
  extension/SNI length-поля; при невозможности fake пропускается, реальный
  SNI не утекает.
- Встроенный DNS-прокси: локальный UDP/TCP listener, DoT (OpenSSL) и DoH
  (libcurl), кеш, strict-режим без plaintext fallback.
- eBPF config map содержит `intercept_dns`; при `intercept_plain=true`
  non-loopback UDP/TCP 53 подавляется, получает `PKT_FLAG_DNS` и
  обрабатывается DoH/DoT-resolver'ом асинхронно.
- Host helper только запускает/останавливает демон; eBPF TC hook и его
  автоматическое отцепление принадлежат процессу RawVeil.
- Unit-тесты и root-only netns/veth тест eBPF TC.

## Архитектура

Схема с host helper:

```text
application
    |
    | outgoing packet
    v
nftables: table inet rawveil (output, priority mangle)
    |   meta mark 0x5256 accept      (наш собственный L3 TX)
    |   oifname "lo" accept
    |   udp/tcp dport 53  -> NFQUEUE  (intercept_plain)
    |   tcp/udp dport {target ports} ct original packets < 25 -> NFQUEUE
    |
    +--> NFQUEUE 200 (libnetfilter_queue, FAIL_OPEN + GSO)
            |
            v
RawVeil: parse -> tracker/RX state -> SNI cache -> Auto-TTL -> strategy
    |
    | verdict: NF_DROP если стратегия отправила свои сегменты, иначе NF_ACCEPT
    | L3 raw TX (IPPROTO_RAW) + sendmmsg + SO_MARK 0x5256
    v
uplink interface
```

Обратное направление:

```text
nftables prerouting (priority mangle)
    |   iifname != "lo" ct reply packets < 10 -> NFQUEUE
    v
NFQUEUE -> RX-анализ (ServerHello / RST / ICMP Time Exceeded) -> NF_ACCEPT
```

Ключевые свойства:

- Очередь наполняют только нужные пакеты: DNS (если включён перехват) и
  первые 25 пакетов conntrack для портов из профилей. Всё остальное ядро
  обрабатывает как обычно.
- Каждое правило очереди несёт `bypass`, а очередь включает
  `NFQA_CFG_F_FAIL_OPEN`: при падении/`kill -9`/перегрузке демона ядро
  продолжает пропускать трафик.
- `SO_MARK=0x5256` на L3 TX-пакетах совпадает с `meta mark ... accept`, поэтому
  наши собственные сегменты не попадают обратно в очередь.
- Входящие пакеты (`nfq_get_indev() != 0`) только анализируются и всегда
  получают `NF_ACCEPT`; RX-события (RST/ServerHello/ICMP) идут в движок.
- Политику `CAPTURE/BYPASS/BLOCK` по-прежнему выбирает движок стадий;
  `capture.c` лишь транслирует её в вердикт очереди.
- После `VERIFIED_OK` падение входящей скорости ниже порога включает
  динамический `wssize` и мягкую повторную сегментацию data-фазы.
- Если демон не обновляет heartbeat дольше 500 мс, eBPF возвращает
  `TC_ACT_OK`: сеть остаётся рабочей после зависания/падения.
- `SO_MARK=0x5256` на L3 TX-пакетах bypass-ит TC и не попадает в
  IP-заголовок; IPv4 ID и IPv6 Flow Label сохраняются.
- `replace_original=true` означает, что стратегия отправляет
  изменённую/исходную полезную нагрузку; при этом оригинал уже подавлен
  ядром.
- Политику `CAPTURE/BYPASS/BLOCK` выбирает движок стадий, а не транспорт:
  `capture.c` только применяет возвращённый disposition к BPF flow map.
  Пока handshake не подтверждён (нет ServerHello), поток остаётся в
  `CAPTURE`, чтобы повторный ClientHello увидела следующая стадия, а дедлайн
  стадии успел сработать; после подтверждения действует `on_verified`.
- `BLOCK` (например `quic_block` или `on_rst=block`) держит поток в
  `CAPTURE`, но пакеты не переотправляются — поток остаётся подавленным.
- Таймеры стадий (`timeout_ms`) хранятся как монотонные миллисекунды в
  tracker; `rv_engine_service()` вызывается из ring-buffer цикла и
  укорачивает `poll` до ближайшего дедлайна (точность ≤ шага heartbeat,
  100 мс).
- DNS-события получают флаг `PKT_FLAG_DNS`, не попадают в обычные стратегии
  и резолвятся отдельным worker'ом, чтобы DoH/DoT-трафик самого resolver'а
  не блокировал ring-buffer consumer.

## Что обходит и что не обходит

### Обходит или пытается обходить

| Механизм | Поддержка | Комментарий |
|---|---|---|
| DPI по SNI в TLS ClientHello | частично | split, reverse order, extra split; зависит от TCP reassembly |
| Простой DPI по первому пакету | частично | multisplit/fakedsplit |
| DPI, чувствительный к TTL | экспериментально | fake-пакеты с `fake_ttl` |
| DPI, проверяющий TCP checksum/ACK | экспериментально | `fake_bad_checksum`, `tcp_ack_offset`, `fake_seq_offset` |
| DPI, проверяющий TCP options | экспериментально | `fake_md5sig` |
| DPI, ограничивающий размер TCP window | экспериментально | `wssize` |
| DPI на media-портах | частично | порты из BPF и профиля |
| UDP/STUN/RTP/QUIC Initial | fake, IP-фрагментация, block | QUIC crypto/handshake не реализован |
| QUIC/HTTP3, если DPI не reassembling-ит IP | частично | `quic_fragment`, IPv4/IPv6 |
| QUIC, если DPI блокирует UDP/443 | частично | `quic_block`/strategy → TCP fallback |
| Блокировки по IP/CDN/географии | нет | нужен туннель или другой маршрут |
| ECH/ESNI и зашифрованный SNI | нет | SNI отсутствует в открытом виде |
| Ответы сервера и server-to-client DPI | только анализ | RX-пакеты идут в NFQUEUE через `prerouting`, но не модифицируются |
| HTTP/3 и полноценный QUIC | нет | есть только `fake_quic_initial` |
| IPv6 extension headers | нет | базовый IPv6 поддерживается |
| Фрагментированный TCP/реассемблирование | нет | рассчитано на обычные сегменты |
| Автоматический подбор стратегии под домен | нет | фильтры только по proto/port/L7 |

### Практические ограничения

- Один и тот же профиль применяется ко всем потокам, подходящим по
  `filter_proto`/`filter_ports`/`filter_l7`. Отдельного фильтра по SNI или
  домену нет.
- `split_all=true` и `fake_bad_checksum=true` могут приводить к нулевой
  передаче данных на некоторых потоках. Эти параметры не включены в
  базовый профиль.
- `fake_md5sig`, `wssize`, `fake_seq_offset` и `fake_ttl` меняют поведение
  fake-пакетов и требуют проверки на конкретной сети. Они не гарантируют
  улучшение и могут ломать handshake.
- `desync_data_packets` ограничивает число data-пакетов, к которым
  применяется split/disorder. После достижения cutoff трафик идёт без
  изменения; при DPI, который начинает throttling позже, этого может быть
  недостаточно.
- SNI splitting не помогает, если DPI reassembling-ит TCP или анализирует
  TLS record целиком.
- Смена стратегии не помогает при блокировке по IP, ASN, геолокации или при
  фильтрации на стороне CDN.

## Известные проблемы

1. **Нет универсальной стратегии.** Результат зависит от ISP, DPI, CDN и
   версии TLS. Конфигурация, работающая для одного сервиса, может ухудшать
   другой.
2. **Discord и часть CDN нестабильны.** TLS handshake и HTTP/2 могут
   проходить, но API, WebSocket, gateway или загрузка assets — таймаутиться.
   По внешнему ответу нельзя однозначно отличить SNI-DPI от блокировки по
   IP/flow.
3. **SoundCloud и большие ответы.** HTML может загружаться частично, а
   передача assets останавливаться после первых килобайт. Это похоже на
   throttling в data-фазе; параметр `desync_data_packets` требует подбора.
4. **Ответы сервера только наблюдаются.** TC ingress читает RST/ServerHello
   для auto-fallback, но не пересобирает server-to-client TCP state, ACK или
   ServerHello.
5. **Fake-пакеты эвристические.** Нет полноценной эмуляции TLS/QUIC
   handshake. `fake_sni` пересобирает ClientHello с новой длиной, но fake
   всё равно должен быть отброшен сервером по seq/checksum/TTL.
6. **TCP egress/ingress не разбирают IPv6 extension headers.** Такие пакеты
   (и non-first fragments) пока fail-open и в egress, и в ingress; IPv4/IPv6
   без extension headers обрабатываются.
7. **DNS TCP:** перехватывается только UDP/53 (запрос уходит в DNS-прокси и
   получает `NF_DROP`). TCP/53 остаётся прозрачным: очередь его видит, но
   вердикт — `NF_ACCEPT`.
8. **SNI-кэш стратегий хранится в памяти.** После рестарта он пересобирается
   по первым RX-событиям; файловое сохранение пока не включено.
9. **Per-domain профили есть, но SNI недоступен для ECH/QUIC.** Для
   списков нужен `SIGHUP`/`reload`.
10. **Тесты не воспроизводят реальный DPI.** Unit/smoke-тесты проверяют
    сборку, разбор и инъекции, но не качество обхода у конкретного
    провайдера.

## Требования

- Linux с nftables (`nft`) и `nfnetlink_queue` в ядре (практически везде).
- C11 compiler, `make`, libc с pthreads.
- libnetfilter_queue (заголовки + библиотека): на Arch
  `pacman -S nftables libnetfilter_queue libmnl`, на Debian/Ubuntu
  `apt install nftables libnetfilter-queue-dev`, на Fedora
  `dnf install nftables libnetfilter_queue-devel`.
- root или capabilities `CAP_NET_RAW` + `CAP_NET_ADMIN` (nftables, NFQUEUE,
  raw TX). `CAP_BPF` больше не нужен.

## Сборка

```sh
make              # build/rawveil (nftables + NFQUEUE backend)
make debug        # ASan/UBSan build в build-debug/
make test         # unit + smoke tests
make debug-test   # тесты с ASan/UBSan
make probe        # TLS-сегментация SoundCloud/Discord/YouTube (без root)
```

Если заголовков libnetfilter_queue нет, host-часть собирается с диагностическим
capture-stub: `make` и offline-тесты проходят, но захват пакетов выключен
(демон пишет об этом warning при старте).

Если в `build/` уже лежит рабочая NFQUEUE-сборка, а заголовки пропали, `make`
**откажется** перезаписывать её stub-версией и завершится с объяснением:
поставьте `clang` с BPF backend, либо сделайте `make clean` (осознанно
stub-only), либо запустите `make RV_ALLOW_STUB=1`. Смена режима сборки
(eBPF ↔ stub) автоматически перекомпилирует `capture.o`.

Быстрый запуск без установки:

```sh
sudo ./build/rawveil on --foreground \
  --config etc/rawveil.conf \
  --interface wlan0 \
  --send-interface wlan0 \
  --log-level debug
```

Для прямого capture на реальном интерфейсе RawVeil переотправляет кадры, но
не подавляет оригинал. Если оригинальный пакет продолжает уходить, DPI может
увидеть его; для чистой замены нужен drop/redirect hook (см. ограничения).

## Установка

```sh
sudo ./install.sh install
sudo ./install.sh start
sudo ./install.sh restart
sudo ./install.sh status
sudo ./install.sh stop
sudo ./install.sh uninstall
sudo ./install.sh reset
```

`install` собирает бинарник, устанавливает:

- `/usr/local/bin/rawveil`;
- `/usr/local/sbin/rawveil-host`;
- `/etc/rawveil/rawveil.conf`;
- `/etc/rawveil/lists/*.txt` — списки доменов для профилей;
- `/etc/default/rawveil-host` (необязательные env-переменные helper-а);
- `/etc/systemd/system/rawveil-host.service`.

Если `/etc/rawveil/rawveil.conf` уже существует, `install` не перезаписывает
его: изменения профилей нужно вносить вручную или предварительно сохранить
старый файл.

Сервис **не включается в автозапуск**. `install` сохраняет существующий
конфиг в `/var/lib/rawveil/backups/`; `uninstall` восстанавливает его.

Host helper:

- запускает/останавливает RawVeil и хранит pid/stats;
- не создаёт dummy-интерфейс и не пишет nftables-правила;
- eBPF TC clsact hook создаётся и отцепляется самим демоном;
- при `SIGKILL` hook остаётся до следующего запуска, но heartbeat 500 мс
  переводит трафик в fail-open до повторного attach.

Переменные окружения helper-а: `RAWVEIL_IFACE` (`auto` — default route),
`RAWVEIL_CONFIG`, `RAWVEIL_TX_MARK`, `RAWVEIL_QUIC_MODE`,
`RAWVEIL_DNS_MODE`, `RAWVEIL_DNS_PORT`, `RAWVEIL_LOG_LEVEL`,
`RAWVEIL_STATE_DIR`.

`RAWVEIL_QUIC_MODE`: `pass`, `block`, `fragment`, `fake` (profiles передаются
демону; агрессивное блокирование/redirect на уровне nftables удалено).
`RAWVEIL_DNS_MODE=dot|doh` оставлен для DNS-прокси; прозрачный перехват
включается в `[dns]` как `intercept_plain = true` и обрабатывается eBPF.

## CLI

```text
rawveil on [OPTIONS]        запустить демон
rawveil start [OPTIONS]     алиас для on
rawveil off [OPTIONS]       остановить демон и удалить TC hooks
rawveil stop [OPTIONS]      алиас для off
rawveil cleanup [OPTIONS]   принудительно остановить и убрать stale TC state
rawveil status [--pid-file P]
rawveil reload [--pid-file P]
rawveil grab-hello <domain> -o <file.bin> [--connect-ip IP] [--port N]
rawveil --help | --version
```

`grab-hello` — встроенная утилита без root и без демона: OpenSSL собирает
настоящий TLS 1.3 ClientHello (через memory BIO), первый TLS Record
сохраняется в файл для `--fake-blob`. Соединение с сетью не требуется, поэтому
утилита работает и когда домен заблокирован; `--connect-ip` лишь дополнительно
проверяет достижимость узла.

```sh
./build/rawveil grab-hello www.wikipedia.org -o /tmp/hello.bin
# grab-hello: www.wikipedia.org -> /tmp/hello.bin (1566 bytes, ClientHello record)
# => args = --desync=fake --fake-blob=/tmp/hello.bin
```

Для остановки достаточно:

```sh
sudo ./build/rawveil stop
```

Если демон был убит через `kill -9` или остался stale `clsact`:

```sh
sudo ./build/rawveil cleanup --interface wlan0
```

Опции `on`:

| Опция | Назначение |
|---|---|
| `--config PATH` | файл конфигурации |
| `--no-config`, `--zero-config` | не читать ни одного `.conf`; только defaults + CLI-флаги |
| `--interface IFACE` | TC egress interface; `auto` = default route |
| `--send-interface IFACE` | uplink для `SO_BINDTODEVICE`; пусто = kernel route table |
| `--tx-mark VALUE` | `SO_MARK` L3 TX / TC loop guard (default `0x5256`) |
| `--foreground` | не демонизироваться |
| `--doh-mode MODE` | `off`, `system`, `dot`, `doh` |
| `--doh-endpoint URL` | DoH endpoint |
| `--doh-bootstrap LIST` | bootstrap IPs для DoH |
| `--dns-listen ADDR` | локальный адрес DNS-прокси |
| `--dns-servers LIST` | DoT-серверы `ip#hostname,...` |
| `--profile P.K=V` | переопределить ключ профиля на один запуск |
| `--log-level LEVEL` | `debug`, `info`, `warn`, `error` |

| `--pid-file PATH` | pid-файл |
| `--stats-file PATH` | файл статистики |

Примеры:

```sh
sudo ./build/rawveil on --foreground \
  --config /etc/rawveil/rawveil.conf \
  --profile discord_tls.strategy=multisplit \
  --profile discord_tls.split_sni=true \
  --profile discord_tls.split_reverse=true \
  --profile discord_tls.desync_data_packets=64 \
  --profile discord_tls.segments=2
```

```sh
sudo ./build/rawveil reload
sudo ./build/rawveil status
sudo ./build/rawveil off
```

### Zero-config режим (запуск одной командой)

Чтобы **гарантированно** не читать ни одного `.conf` (даже если
`/etc/rawveil/rawveil.conf` существует), есть явный флаг `--no-config`
(алиас `--zero-config`):

```sh
sudo rawveil on --no-config --desync=fakedsplit -f 2 --ttl=3 --dns-dot
```

Конфигурация строится только из встроенных значений
(`interface = auto`, `tx_mark = 0x5256`, `auto_ttl = true`) и CLI-флагов;
относительные пути (`--fake-blob`, списки) разрешаются от текущего каталога.
Если вместе с ним передан `--config`, файл игнорируется с предупреждением
`--no-config overrides --config '...'`. `SIGHUP`/`reload` в этом режиме также
пересобирает конфигурацию из флагов, а не из файла.

Файл конфигурации не обязателен и без флага: если
`/etc/rawveil/rawveil.conf` отсутствует (или `--config` просто не указан),
используются встроенные значения, а переданные флаги стратегии складываются в
одну строку `args` и разбираются тем же гибридным парсером, что и файл.

```sh
sudo rawveil on --desync=fakedsplit --fake-count=2 --ttl=3 \
  --fake-sni-rotate --fooling=ts --split-pos=middle --split-rev
```

Создаются профили:

| профиль | фильтр | политика |
|---|---|---|
| `cli_tls` | `tcp`, `443`, `l7=tls` | `on_verified=bypass`, `on_rst=next`, `on_timeout=bypass` |
| `cli_quic` | `udp`, `443`, `l7=quic` | `--desync=quic_block` — браузер сразу уходит в TCP |

Оба профиля получают `priority = 1000`, поэтому перекрывают профили из файла:
CLI-флаги можно использовать и как разовый эксперимент поверх готового конфига.

Флаги (полный список — `rawveil --help`): `--desync`, `--args "..."`,
`--fake-count`, `--ttl`, `--ttl-min`, `--ttl-max`, `--fake-sni`,
`--fake-sni-rotate`, `--fake-blob`, `--fake-order`, `--fooling`, `--split-pos`,
`--split-rev`, `--splits`, `--seqovl`, `--seqovl-sni`, `--sni-push`,
`--rec-split`, `--pad`, `--jitter`, `--post-hello-split`, `--wssize`,
`--wssize-min`, `--wssize-max`.

QUIC и DNS — одним флагом:

```sh
sudo rawveil on --desync=fakedsplit --quic-block --dns-dot
sudo rawveil on --desync=fakedsplit --quic-args="--desync=quic_crypto --fake-quic-initial"
sudo rawveil on --desync=fakedsplit --dns-doh   # enabled=true, intercept_plain=true, bootstrap
sudo rawveil on --desync=fakedsplit --dns-off   # выключить встроенный DNS-прокси
```

`--quic-block` включён по умолчанию, как только появились флаги стратегии;
`--quic-args` его заменяет кастомным QUIC-профилем. `-f` исторически означает
`--foreground`, но числовой аргумент делает его числом фейков: `-f 5` и `-f5`
работают как `--fake-count=5`, а `-f` без числа по-прежнему уводит в foreground.

Значения проверяет тот же парсер, что и файл: например
`--desync=bogus` даёт `<cli zero-config>:0: unknown --desync 'bogus'` и
запуск отменяется, а ошибки в `--args` указывают на конкретный флаг.

## Конфигурация

Формат — INI-подобные секции и пары `ключ = значение`. Комментарии начинаются
с `#` или `;`. Полный пример находится в [`etc/rawveil.conf`](etc/rawveil.conf);
списки доменов для профилей — в `etc/lists/`.

### `[global]`

| Ключ | Назначение | Пример/default |
|---|---|---|
| `interface` | TC egress/ingress interface; `auto`/пусто = default route | `auto` |
| `send_interface` | uplink для `SO_BINDTODEVICE`; пусто = kernel route table | пусто |
| `tx_mark` | `SO_MARK` L3 TX-сокетов; по нему nftables не пускает наши же пакеты в очередь | `0x5256` |
| `queue_num` | номер NFQUEUE в таблице `inet rawveil`; `1..65535` | `200` |
| `auto_ttl` | TTL-пробы и автоматический `hop_ttl` для fake | `true` |
| `auto_ttl_targets` | числовые IP для TTL-проб | `1.1.1.1,8.8.8.8` |
| `auto_ttl_max` | максимальный TTL пробы | `10` |
| `sni_cache_file` | JSON-кэш проверенных SNI-стратегий | `/var/lib/rawveil/sni_cache.json` |
| `log_level` | `debug`, `info`, `warn`, `error` | `info` |
| `pid_file` | pid-файл | `/var/run/rawveil.pid` |
| `stats_file` | файл статистики | `/var/run/rawveil.stats` |

`send_interface` нужен, если TC hook висит на одном интерфейсе, а raw TX
должен уходить в другой uplink через `SO_BINDTODEVICE`. Если параметр пуст,
raw-сокеты используют таблицу маршрутизации ядра. `tx_mark` должен совпадать
со значением `RAWVEIL_TX_MARK` helper-а; eBPF проверяет `skb->mark` первым
быстрым путём.

### `[tracking]`

| Ключ | Назначение | Пример |
|---|---|---|
| `tcp_timeout` | idle timeout TCP-потока, секунд | `300` |
| `udp_timeout` | idle timeout UDP-потока, секунд | `30` |
| `max_entries` | максимум записей tracker | `65536` |

### `[doh]`

| Ключ | Назначение |
|---|---|
| `enabled` | включает хранение настроек DoH |
| `mode` | `system`, `dot`, `doh` |
| `endpoint` | URL DoH endpoint |
| `format` | `wire` (`application/dns-message`); другие значения дают warning и wire |
| `cache_ttl` | TTL кеша положительных ответов DNS-прокси, секунд |
| `negative_ttl` | TTL кеша отрицательных ответов (NXDOMAIN/SERVFAIL), секунд |
| `fallback_to_system` | разрешает plain-DNS fallback (нужны `strict=false` и `block_plain=false`) |
| `bootstrap_ips` | IP для bootstrap DoH |
| `listen` | локальный адрес прокси, например `127.0.0.1:5353` |
| `servers` | DoT-серверы `ip#hostname,...` |
| `strict` | при ошибке DoT/DoH отдавать SERVFAIL и не выпускать plain DNS |
| `block_plain` | запрещает plain fallback (перекрывает `fallback_to_system`) |
| `block_other_dot` | зарезервировано |
| `intercept_plain` | eBPF TC перехватывает non-loopback внешний UDP/TCP 53 |

Секция `[dns]` — алиас `[doh]` для нового конфига. Пример:

```ini
[dns]
enabled = true
mode = doh
intercept_plain = true
listen = 127.0.0.1:5353
servers = 1.1.1.1#cloudflare-dns.com,9.9.9.9#dns.quad9.net
strict = true
block_plain = true
cache_ttl = 300
bootstrap_ips = 1.1.1.1,1.0.0.1
```

DNS-прокси не меняет `/etc/resolv.conf` и `systemd-resolved`. При
`intercept_plain=true` eBPF TC egress зеркалит non-loopback UDP/TCP 53 в
ring buffer; оригинал уничтожается, RawVeil отвечает приложению через
raw-инъекцию с TXID/seq исходного запроса. Loopback (`127.0.0.0/8`, `::1`)
исключён, чтобы stub systemd-resolved продолжал работать. Локальный
listener `listen` остаётся доступен для ручной настройки resolver.

Для DoT нужны OpenSSL (`libssl`, `libcrypto`), для DoH — libcurl. Соединения
самого resolver'а к DoH (443) и DoT (853) намеренно **не получают**
`tx_mark`, поэтому проходят через обычные стратегии DPI-движка; порт 853
включён в active-port map. Bootstrap выполняется по числовым
`bootstrap_ips`, поэтому резолв DoH-домена не создаёт plain DNS-запрос и
не зацикливается. Браузерный DoH/DoT может обходить этот proxy; для строгой
защиты его нужно отключать в браузере или блокировать известные DoH-SNI
отдельно.

Plain-DNS fallback — отдельный, явно включаемый режим. Он работает только при
`fallback_to_system=true`, `strict=false` и `block_plain=false`; иначе
поведение прежнее (SERVFAIL, plaintext-запрос не уходит). Список upstream'ов
берётся из `nameserver` в `/etc/resolv.conf`. Fallback-сокет помечается
`SO_MARK=tx_mark`, поэтому egress-хук пропускает его пакеты по `skb->mark` и
запрос не перехватывается повторно. Если `SO_MARK` недоступен (нет
`CAP_NET_ADMIN`), fallback отключается с warning, что исключает цикл.
Отрицательные ответы (NXDOMAIN/SERVFAIL), включая локально собранный
SERVFAIL, кэшируются на `negative_ttl`. Plain-DNS fallback по определению не
аутентифицирован (как любой plain DNS), поэтому включайте его только осознанно
и предпочитайте DoT/DoH.

### Ответы сервера

eBPF TC hook работает на egress и не видит server-to-client пакеты. Поэтому
`capture_incoming` удалён; server-side TCP state — следующий этап.

### `[security]`

| Ключ | Назначение |
|---|---|
| `drop_privileges_to` | пользователь после открытия сокетов; пусто = остаться root |
| `required_caps` | capabilities, которые сохраняются после drop |

Если `drop_privileges_to` задан, а в `required_caps` не хватает
`CAP_NET_RAW`/`CAP_NET_ADMIN`/`CAP_BPF` (например, конфиг написан до появления
`CAP_BPF`), RawVeil добавляет их сам с предупреждением в лог: без этих
capabilities демон не работает после сброса привилегий. `CAP_SYS_ADMIN`
считается заменой `CAP_BPF` для старых ядер.

Пользователь должен существовать до запуска. Для capture и `IPPROTO_RAW`
нужен как минимум `CAP_NET_RAW`; установка `SO_MARK`/`SO_BINDTODEVICE`
может требовать `CAP_NET_ADMIN` до сброса privileges. Для маршрутов/правил —
пользователю после drop, иначе `SIGHUP`/reload не сможет их перечитать.

## Профили стратегий

Профиль описывается секцией `[profile.NAME]`. `enabled` по умолчанию
выключен. Обязателен `strategy`; остальные значения имеют defaults.

### Фильтры

| Ключ | Значение |
|---|---|
| `enabled` | `true`/`false`; без этого профиль не компилируется |
| `filter_proto` | `tcp`, `udp`, `any` |
| `filter_ports` | порты и диапазоны: `443`, `50000-50099`, `2053,2083` |
| `filter_l7` | `tls`, `quic`, `quic_initial`, `stun`, `discord`, список через запятую |
| `filter_sni` | exact/suffix список доменов через запятую |
| `lists` | файлы списков доменов через запятую; путь относительно каталога конфига |
| `filter_lists` | алиас `lists` |
| `ip_lists` | файлы IP/CIDR-списков через запятую |
| `filter_ips` | алиас `ip_lists` |
| `filter_sni_exclude` | домены-исключения |
| `priority` | целое; больший приоритет выигрывает при пересечении профилей |

`filter_l7` — это L7-детекция. Пустое значение означает любой L7. `discord`
включает RTP и STUN. Профиль с `filter_sni`/`lists` имеет более высокий score,
чем профиль только по порту; после первого ClientHello выбранный профиль
фиксируется за потоком.

Списки доменов:

```ini
[profile.soundcloud]
lists = lists/soundcloud.txt, lists/soundcloud-extra.txt
```

Файл списка — по одному домену на строку, `#` начинает комментарий. Пути
относительны каталогу конфига, абсолютные пути тоже поддерживаются. Записи
сравниваются без учёта регистра. Поддерживаются:

- точное совпадение: `soundcloud.com`;
- suffix: `sndcdn.com` (совпадает с `i1.sndcdn.com`);
- glob: `*.soundcloud.com`, `soundcloud.*`, `*sndcdn*`, `?` для одного
  символа.

`*.soundcloud.com` не совпадает с самим `soundcloud.com` — для этого держите в
списке обе строки. Один профиль может ссылаться на несколько файлов.
Отсутствующий файл — ошибка загрузки профиля. `filter_sni` и `lists`
объединяются (достаточно совпадения одного).

IP/CIDR-списки:

```ini
[profile.discord_media]
ip_lists = lists/discord-ips.txt
```

Формат — по одному IP или CIDR на строку (`162.159.128.0/18`, `2001:db8::/32`).
IP-фильтр проверяет destination address пакета. Если в профиле одновременно
заданы доменный и IP-фильтр, должны совпасть оба условия. Это удобно для QUIC,
voice и случаев, когда SNI уже недоступен.

### Гибридный формат `args`

Стратегию можно описать одной строкой в zapret-стиле вместо набора INI-ключей.
Строка `args = ...` расширяется в обычные ключи профиля при загрузке, поэтому
оба формата можно смешивать: фильтры и политика остаются INI-ключами, а
`--desync`/`--fake-*` описывают саму стратегию.

```ini
[profile.youtube_main]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = lists/youtube.txt
args = --desync=fakedsplit -f 2 --ttl-min=3 --ttl-max=7 \
       --fake-sni=www.wikipedia.org --split-pos=middle --split-rev
on_verified = bypass
on_rst = next
on_timeout = next
```

Разделитель `||` превращает одну строку в цепочку стадий:
`profile`, `profile__2`, `profile__3` … со `stage = 1, 2, 3` и автоматическим
`next_on_fail` следующей стадии. Явный `next_on_fail` профиля используется
последней стадией цепочки.

```ini
args = --desync=fakedsplit -f 2 --ttl=3 || --desync=multisplit --split-rev
```

Флаги `args` (значение можно писать через `=` или пробелом, `-f 3` — тоже):

| Флаг | Ключ профиля |
|---|---|
| `--desync=<kind>` | `strategy` (`multisplit`, `fakedsplit`, `fake`, `disorder` = multisplit + reverse, `fake_session`, `quic_crypto`, `quic_fragment`, `quic_block`, `fake_quic_initial`) |
| `-f N`, `--fake-count=N` | `fake_count` |
| `--ttl=<auto\|N>` | `fake_ttl` |
| `--ttl-min=N`, `--ttl-max=N` | `ttl_min`, `ttl_max` (вилка для auto-TTL) |
| `--fake-sni=<domain>` / `--fake-sni-rotate` (алиас `--fake-repeats-sni`) | `fake_sni` / `fake_sni_rotate` |
| `--fake-blob=<path>` | `fake_blob` (готовый ClientHello, см. `grab-hello`) |
| `--fake-payload=<tls\|http\|random\|zero>` | `fake_payload_type` |
| `--fake-len=N` | `fake_len` |
| `--fake-seq-offset=N` | `fake_seq_offset` |
| `--fake-ts-offset=N` | `fake_ts_offset` (PAWS; при `--fooling=ts` по умолчанию `-100000`) |
| `--fake-flags=<PA\|A\|FA\|R\|S>` | `fake_flags` |
| `--fake-order=<before\|between\|after\|interleave>` | `fake_order` |
| `--fooling=a,b,c` | `fake_bad_checksum` (`badsum`), `fake_md5sig` (`md5sig`), `fake_ts_offset` (`ts`), `fake_seq_offset` (`seq`), `fake_rst`, `fake_fin`, `decoy_syn`, `tcp_urg_oob` (`urg`) |
| `--split-pos=<N\|middle\|midsld\|random>` | `split_pos` / `split_sni=middle\|midsld` / `random_split` |
| `--split-rev` | `split_reverse` |
| `--splits=N` | `segments` |
| `--seqovl=N`, `--seqovl-sni=<domain>` | `seqovl`, `seqovl_sni` |
| `--sni-push=N` (алиас `--grease=N`) | `grease_flood` |
| `--rec-split=N` | `tls_record_split` |
| `--pad=N`, `--jitter=<us>` | `random_padding`, `split_jitter_us` |
| `--post-hello-split=N` (алиас `--data-pkts=N`) | `desync_data_packets` |
| `--wssize=N`, `--wssize-min=N`, `--wssize-max=N` | `wssize`, `wssize_min`, `wssize_max` |
| `--fake-quic-initial`, `--quic-ttl=N` | `fake_quic_initial`, `quic_ttl` |
| `--udp-fake-blob=<path>`, `--udp-fake-len=<MIN-MAX>` | `udp_fake_blob`, `udp_fake_len_min/max` |

Неизвестный флаг — ошибка загрузки с точной позицией:
`/etc/rawveil/rawveil.conf:37: unknown flag '--bogus'`. Ключи `args` из CLI
(`--profile name.args="..."`) раскрываются тем же парсером.

### Стратегии

| `strategy` | Требуемый proto | Поведение |
|---|---|---|
| `multisplit` | TCP | режет payload на `segments` сегментов |
| `fake` | любой | отправляет fake-пакеты и/или оригинал |
| `fakedsplit` | TCP | fake + multisplit |
| `fake_session` | UDP | fake-пакеты на первых пакетах потока |
| `fake_quic_initial` | UDP | fake-пакеты с QUIC Initial-like payload |
| `quic_fragment` | UDP | IP-фрагментация UDP/QUIC на IPv4/IPv6 |
| `quic_crypto_split` | UDP | расшифровка QUIC Initial, CRYPTO split, два padded Initial без IP-фрагментации |
| `quic_block` | UDP | не переотправлять QUIC; в helper дополнительно ICMP reject |
| `none` | любой | passthrough: переотправить оригинал без изменений |

### Политика обхода (stage machine)

Профиль — это не только действие, но и **стадия сценария**: что делать, если
стадия не сработала. Политика описана явно, без зашитых таймеров.

| Ключ | Default | Значение |
|---|---|---|
| `stage` | `1` | номер стадии (1..1000); используется для порядка при неявном `next` |
| `timeout_ms` | `2000` | сколько ждать ServerHello после отправки ClientHello; `0` = таймер выключен |
| `on_verified` | авто | `capture` — держать поток в TC после ServerHello (нужно для data-phase); `bypass` — отдать ядру. Авто = `capture` при `split_all`/`desync_data_*`, иначе `bypass` |
| `on_rst` | `next` | `next` \| `bypass` \| `block` — что делать при RST до подтверждения handshake |
| `on_timeout` | `next` | `next` \| `bypass` \| `block` — что делать, если `timeout_ms` истёк |
| `next_on_fail` | пусто | имя профиля следующей стадии (алиас `fallback`; сам `fallback` продолжает работать) |

Семантика переходов:

- `next` — пометить текущий профиль failed для этого потока и SNI, затем
  перейти на `next_on_fail`. Если он не задан или не подходит — выбирается
  профиль с **наименьшим `stage` больше текущего**, и только затем старый
  выбор по score. Если подходящих нет — поток уходит в `bypass`.
- `bypass` — снять перехват: дальнейшие пакеты идут нативно.
- `block` — оставить поток перехваченным и **дропать** пакеты (полезно для
  `quic_block` и «жёстких» политик).
- Ошибка сборки замены (`strategy build failed`) трактуется как провал
  стадии: применяется та же политика (`next`/`bypass`/`block`).

Таймер стадии взводится при отправке ClientHello; повторный ClientHello с тем
же TCP `seq` **не** продлевает дедлайн (иначе цикл ретрансмитов мог бы вечно
откладывать переход). Таймер снимается при ServerHello или при переходе.
Для UDP стадийные таймеры не используются: `fake_session` живёт по
`session_freeze_after`, после чего поток уходит в `bypass`.

Пример явной цепочки:

```ini
[profile.youtube_tls]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = lists/youtube.txt
priority = 60
strategy = multisplit
split_sni = middle
split_reverse = true
segments = 2
desync_data_packets = 64
desync_data_bytes = 262144
replace_original = true
stage = 1
timeout_ms = 2000
on_verified = capture
on_rst = next
on_timeout = next
next_on_fail = youtube_alt
```

Переходы видны в логе:

```text
policy: rst -> stage 2 profile=youtube_alt (from youtube_tls) sni=www.youtube.com
policy: timeout -> bypass (no further stage ... last profile yt_server_name)
policy: server_hello -> verified (profile=googlevideo_tls stage=1 sni=...) -> bypass
```

### Параметры split/disorder

| Ключ | Default | Диапазон | Назначение |
|---|---:|---:|---|
| `split_pos` | `1` | 0..65535 | позиция разреза в payload |
| `seqovl` | `0` | 0..65535 | overlap второго сегмента |
| `segments` | `2` | 2..8 | число TCP-сегментов |
| `split_sni` | `false` | `false|start|middle|end` | где резать SNI; перекрывает `split_pos` |
| `desync_data_bytes` | `0` | 0..INT_MAX | desync только первых N байт data-фазы |
| `desync_data_start` | `0` | 0..INT_MAX | начать data-desync после N байт |
| `frag_pos` | `24` | 8..65535, кратно 8 | размер первой L4-части при `quic_fragment` |
| `frag_count` | `2` | только `2` | число IP-фрагментов |
| `frag_reverse` | `false` | bool | отправить второй фрагмент первым |
| `split_reverse` | `false` | bool | отправлять сегменты в обратном порядке |
| `split_all` | `false` | bool | применять split ко всем data-пакетам |
| `split_extra_one` | `false` | bool | дополнительный разрез на байте 1 |
| `desync_data_packets` | `0` | 0..1000000 | desync только первых N data-пакетов |
| `wssize` | `0` | 0..65535 | TCP window в исходящих пакетах; 0 = не менять |

`split_all` и `split_extra_one` агрессивны: первый может ломать потоки с
большим объёмом данных, второй меняет форму первого сегмента. Оба параметра
следует включать только после проверки на конкретном сервисе.

### Продвинутые TLS/TCP-техники

| Ключ | Default | Назначение |
|---|---:|---|
| `grease_flood` | `0` | число GREASE-расширений перед SNI (0..128) |
| `tls_record_split` | `0` | число TLS-record'ов для ClientHello |
| `tls_record_chunk_size` | `0` | размер TLS-record chunk вместо фиксированного числа |
| `fake_rst` | `false` | fake RST перед ClientHello |
| `fake_fin` | `false` | fake FIN\|ACK перед ClientHello |
| `decoy_syn` | `false` | decoy SYN со сдвинутым seq |
| `tcp_urg_oob` | `false` | OOB-байт внутри SNI + TCP URG |
| `seqovl_sni` | пусто | «ядовитый» SNI в первом перекрывающемся сегменте |
| `random_split` | `false` | случайная точка разреза внутри SNI |
| `random_padding` | `0` | максимальная длина RFC 7685 TLS Padding (0..4096) |
| `split_jitter_us` | `0` | задержка между TCP-сегментами, микросекунды |

GREASE/padding/record split пересобирают длины TLS Record, Handshake и
Extensions. Если ClientHello больше MSS, он безопасно режется на TCP-сегменты.

### Параметры fake-пакетов

| Ключ | Default | Назначение |
|---|---:|---|
| `fake_count` | `1` | число fake-пакетов, 1..16 |
| `fake_ttl` | `0` | TTL/hop limit fake; `auto` или `0` + `auto_ttl=true` = вычисленный hop |
| `fake_before` | `true` | fake до (`true`) или после (`false`) реальных |
| `tcp_ack_offset` | `0` | сдвиг ACK fake-пакета |
| `fake_seq_offset` | `0` | сдвиг sequence fake-пакета; при другом payload автоматически `-10000` |
| `fake_bad_checksum` | `false` | заведомо неверная TCP/UDP checksum |
| `fake_md5sig` | `false` | TCP MD5 option в fake-пакете |
| `fake_sni` | пусто | benign SNI для fake; длина может отличаться от реальной |
| `fake_sni_rotate` | `false` | подставлять в каждый fake свой домен из allow-list (`vk.com`, `ya.ru`, `ok.ru`, `ozon.ru`, `gosuslugi.ru`) |
| `fake_blob` | пусто | файл с готовым TLS ClientHello (удобнее всего `rawveil grab-hello`) |
| `fake_payload` | пусто | payload/fake ClientHello относительно каталога конфига |
| `fake_payload_type` | `auto` | `tls` (валидный TLS 1.3 ClientHello со случайными Random/KeyShare), `http` (`GET /`), `random`, `zero`; `auto` = пересборка реального ClientHello |
| `fake_len` | `0` | длина генерируемого fake (`0` = естественная длина) |
| `fake_ts_offset` | `0` | сдвиг TCP timestamp (TSopt) в мс; отрицательное значение включает PAWS-отсечение на сервере |
| `fake_flags` | пусто | TCP-флаги fake (`PA`, `A`, `FA`, `R`, `S`); пусто = флаги оригинала |
| `fake_order` | `before` | порядок отправки: `before`, `between` (segment1 → fakes → segment2), `after`, `interleave` (fake → seg1 → fake → seg2) |
| `ttl_min` / `ttl_max` | `0` / `0` | вилка для auto-TTL: не даёт «прижаться» к домашнему роутеру (`hop 2`) и покрывает GGC внутри сети провайдера |
| `wssize_min` / `wssize_max` | `0` / `0` | случайное TCP-окно в диапазоне (против адаптивного шейпера) |
| `fake_quic_initial` | `false` | перед реальным QUIC Initial отправить корректно собранный decoy-Initial с разрешённым SNI |
| `quic_ttl` | `0` | TTL для decoy-QUIC-Initial (`0` = fake_ttl) |
| `udp_fake_blob` | пусто | готовый UDP-payload для fake (QUIC/STUN/RTP) |
| `udp_fake_len_min` / `_max` | `0` / `0` | случайная длина UDP-fake в диапазоне, байт |
| `session_freeze_after` | `1` | сколько первых UDP-пакетов обрабатывать |
| `fallback` | пусто | алиас `next_on_fail` (оставлен для совместимости) |
| `replace_original` | `true` | переотправлять исходный payload стратегией |

`fake_payload` для UDP: если файл отсутствует, используется built-in
QUIC/STUN/RTP payload. Для TCP: если файл задан, он используется как готовый
fake ClientHello; иначе `fake_sni` пересобирает реальный ClientHello с новой
длиной SNI. Если пересборка невозможна, fake пропускается — реальный SNI в
fake не отправляется.

### Пример базового TCP-профиля

```ini
[profile.discord_tls]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = multisplit
split_sni = true
split_reverse = true
segments = 2
desync_data_packets = 64
replace_original = true
fallback = discord_tls_alt
```

Этот профиль режет ClientHello по SNI, отправляет сегменты в обратном
порядке и повторяет desync для первых 64 data-пакетов. Значение 64 — не
универсальный default, а параметр для подбора: при throttling после cutoff
его увеличивают, при поломке data-фазы — уменьшают или отключают.

### Пример fake-профиля

```ini
[profile.discord_tls_alt]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = fakedsplit
split_sni = true
split_reverse = true
segments = 2
fake_count = 1
fake_ttl = 2
fake_before = true
fake_sni = example.com
fake_seq_offset = -10000
replace_original = true
```

Fake-параметры экспериментальные. Если handshake перестаёт проходить,
сначала отключают `fake_md5sig`/`fake_bad_checksum`/`fake_seq_offset`, затем
уменьшают `fake_count`, и только после этого меняют split.

### Пример UDP-профиля

```ini
[profile.discord_voice]
enabled = true
filter_proto = udp
filter_ports = 50000-50099
filter_l7 = discord,stun
strategy = fake_session
fake_count = 6
fake_ttl = 1
session_freeze_after = 3
replace_original = true
```

### QUIC/HTTP3

`quic_fragment` режет UDP-датаграмм на два IP-фрагмента. Первый содержит UDP
заголовок и `frag_pos - 8` байт QUIC; `frag_pos` должен быть кратен 8.
UDP checksum не пересчитывается: он покрывает весь датаграмм. Для IPv6
добавляется Fragment extension header.

`quic_crypto_split` работает иначе: он расшифровывает QUIC Initial v1/v2
ключами RFC 9001, делит внутренний CRYPTO-фрейм на две части, собирает два
валидных padded Initial по 1200 байт и отправляет их обычными UDP datagrams
без IP-фрагментации. При неизвестной версии/ошибке парсинга автоматически
используется `quic_fragment`, затем обычный original datagram.

```ini
[profile.quic_fragment]
enabled = true
filter_proto = udp
filter_ports = 443
filter_l7 = quic_initial
strategy = quic_fragment
frag_pos = 24
frag_count = 2
replace_original = true
```

```ini
[profile.quic_crypto]
enabled = true
filter_proto = udp
filter_ports = 443
filter_l7 = quic_initial
strategy = quic_crypto_split
replace_original = true
```

`quic_block` не переотправляет QUIC и заставляет клиент уйти на TCP. В host
helper для этого есть `RAWVEIL_QUIC_MODE=block`, который ставит `inet`-правило
`reject with icmp/icmpv6 port-unreachable` (не NFQUEUE). Если нужно наоборот
пропускать QUIC напрямую, используйте `RAWVEIL_QUIC_MODE=pass` (default).

### Готовый агрессивный конфиг для проверки обхода

`etc/rawveil.bypass-test.conf` — готовый сценарий из четырёх стадий для ручной
проверки обхода (интерфейс закреплён: `interface = enp7s0`):

| Стадия | Действие | Против чего |
|---|---|---|
| 1 | `multisplit`, SNI middle, reverse | stateless DPI по первому сегменту |
| 2 | `fakedsplit`, 3 fake, `fake_ttl = 7`, benign `fake_sni` | DPI, проверяющий TTL/seq |
| 3 | multidisorder (байт 1 + случайный разрез SNI) + jitter 1 мс | pattern-matching DPI |
| 4 | `tls_record_split = 3` + `grease_flood = 8` + padding | DPI на уровне TLS-записей |
| — | `bypass` | чтобы поток никогда не «чёрная дыра» |

Особенности, которые важно понимать:

- `auto_ttl` **выключен**: на реальных сетях проба часто упирается в домашний
  роутер (`hop_ttl = 2`), а не в DPI. Для fake-пакетов задаётся явный
  `fake_ttl` (подбирайте 3..12: должен долететь до DPI и умереть до сервера).
- Стадия 2 действительно отправляет fake-пакеты, в том числе для больших
  ClientHello (Chrome): если TLS-record неполный (ClientHello разбит на
  несколько TCP-сегментов), применяется same-length замена SNI, поэтому
  `fake_ttl` начинает влиять на результат. В отладке это видно как
  `fake_sni applied in-place (partial ClientHello record, …)`.
- Провал стадии запоминается в SNI-кэше, поэтому **первое** соединение к хосту
  может «повисеть», а следующее начнётся сразу со следующей стадии. Это
  ожидаемое поведение: смотрите `timed out -> stage N` и строки
  `profile.* stage=… attempts=… success=… timeout=…` в статистике.
- `timeout_ms = 800` — компромисс; на каналах с RTT > 300 мс поднимите до
  1500–2500, иначе стадия будет «проваливаться» раньше, чем ServerHello успеет
  прийти.
- Ре-сплиты ретрансмитов ограничены (2 на попытку): после этого отправляется
  оригинальный ClientHello, чтобы сервер смог ACK-нуть поток. Счётчик в
  статистике — `policy_resplit_capped`: если он быстро растёт, DPI режет и
  сплиты, поэтому нужно менять стадию/`fake_ttl`, а не ждать.
- Для `googlevideo.com`/`*-ytimg`/`*-ggpht` отдельная цепочка с
  `on_verified = bypass` (медиапоток не режем), а QUIC обрабатывается
  `quic_crypto_split`, чтобы не терять latency на TCP-fallback.
- Порты/списки можно сузить: сейчас стадия 1 матчит весь TLS/443, чтобы
  «учить» SNI-кэш по любому хосту, на котором вы тестируете.

Запуск и проверка:

```sh
sudo ./build/rawveil on --foreground --config etc/rawveil.bypass-test.conf \
  --log-level debug
# в другом терминале:
curl -sS -o /dev/null -w '%{http_code} %{time_total}s\n' https://www.youtube.com/
sudo ./build/rawveil status \
  --pid-file /run/rawveil-bypass.pid --stats-file /run/rawveil-bypass.stats
```

Если после всех стадий сайт не открывается — это уже не SNI-DPI (или DPI с
полным TCP-reassembly и state): проверьте `ip route`, DNS, доступность IP
(`curl --resolve`/`nc`) и логи перехода стадий.

### Discord (app + voice) и SoundCloud

`etc/rawveil.discord-soundcloud.conf` — отдельный сценарий под эти сервисы
(`interface = enp7s0`, pid/stats в `/run/rawveil-ds.*`):

| Цепочка | Матч | Поведение |
|---|---|---|
| `ds_discord_cdn_1/2` | `cdn.discordapp.com`, `*.discordapp.net`, `*.discordcdn.com` (priority 95) | только handshake, затем `bypass` |
| `ds_discord_1/2/3` | `lists/discord.txt` (priority 90) | split → fake(TTL 4) → multidisorder; bounded data-phase 64 пакета / 256 КиБ |
| `ds_sc_1/2/3` | `lists/soundcloud.txt` (priority 70) | split → fake(TTL 4) → TLS-record split; bounded data-phase 128 пакетов / 1 МиБ |
| `ds_sc_media_1/2` | `*.sndcdn.com`, `cf-hls-*-media`, `*.soundcloud.cloud` (priority 75) | только handshake (аудио не режем) |

Ключевые решения:

- **Голос Discord не перехватывается.** RTP/SRTP идёт на динамические IP и UDP
  50000-65535; userspace-переотправка добавляет джиттер, а против блокировки по
  IP/UDP split/fake бесполезны. Порты голоса просто не попадают в BPF port map,
  поэтому голос работает нативно. Блок `ds_voice_stun` в файле есть, но
  выключен — только для эксперимента, когда известно, что режется L7/порты.
- **Гейтвей — долгоживущий WebSocket**, поэтому data-phase ограничен бюджетом:
  после него поток уходит в `bypass` (иначе каждый heartbeat/фрейм идёт через
  userspace).
- **CDN и медиа — только handshake**: крупные загрузки не дробим, чтобы не
  терять скорость.
- `fake_ttl = 4` — стартовое значение; подбирайте 2..10 как в
  `bypass-test.conf`. Провал стадии запоминается в SNI-кэше, поэтому второе
  соединение к тому же хосту начнётся со следующей стадии.

Запуск и проверка:

```sh
sudo ./build/rawveil on --foreground \
  --config etc/rawveil.discord-soundcloud.conf --log-level debug

# Discord: приложение должно открыть список чатов, голос — подключиться
# SoundCloud: страница и воспроизведение трека
curl -sS -o /dev/null -w '%{http_code} %{time_total}s\n' https://soundcloud.com/
curl -sS -o /dev/null -w '%{http_code} %{time_total}s\n' https://discord.com/

sudo ./build/rawveil status \
  --pid-file /run/rawveil-ds.pid --stats-file /run/rawveil-ds.stats
```

В логе смотреть `strategy … profile=ds_discord_2`, `policy: … -> stage N` и
строки `profile.ds_discord_* stage=… success=… timeout=…` в статистике. Если для
голоса нужен диагноз: во время звонка `ss -uanp | grep -i discord` покажет
порты/IP; при выключенном перехвате голоса в логе RawVeil не должно быть
UDP-событий на этих портах.

Пример per-SNI профиля:

```ini
[profile.youtube_tls]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
filter_sni = youtube.com,googlevideo.com,ytimg.com,ggpht.com
strategy = multisplit
split_sni = start
split_reverse = false
desync_data_bytes = 65536
replace_original = true
```

При `split_sni=start` используйте `split_reverse=false`, иначе первым уйдёт
сегмент, начинающийся с hostname. `split_sni=middle` можно сочетать с
`split_reverse=true`.

`track_connections` в примерах конфигурации зарезервирован и в текущей
версии не влияет на engine.

## Тестирование

```sh
make test
make debug-test
```

### Проверка сегментации TLS на реальных endpoints

Безопасный вспомогательный тест не меняет маршруты, TC hooks или DNS. Он
поднимает локальный TCP-relay, получает настоящий ClientHello от `openssl`
и отправляет его в нескольких вариантах сегментации:

```sh
python3 tools/strategy_probe.py soundcloud.com discord.com www.youtube.com
python3 tools/strategy_probe.py --json api-v2.soundcloud.com
```

Режимы: `baseline`, `tcp_chunks`, `sni_start`, `sni_middle`, `sni_end`,
`record_split`. Тест показывает, принимает ли endpoint конкретный вариант;
он не определяет DPI провайдера и не заменяет проверку приложения.

Локальный прогон на тестовом маршруте показал:

- SoundCloud и Discord: все варианты проходят;
- YouTube: `sni_start` и `record_split` зависали, а `sni_middle`,
  `sni_end` и обычная отправка проходили;
- `youtubei.googleapis.com` не устанавливал TCP-соединение — это
  IP/сетевой блок, для него TLS-фрагментация не поможет и нужен отдельный
  fallback/маршрут, если он разрешён.

Поэтому для YouTube в примере конфигурации включён отдельный
`youtube_tls` с `split_sni = middle`.

- `tests/tls_test.c` — ClientHello/SNI, пересборка SNI с другой длиной,
  same-length замена SNI для неполного record (fake на больших ClientHello),
  application data, отсутствие extensions, некорректные длины.
- `tests/quic_test.c` — QUIC Initial/Version Negotiation/short header,
  RFC 9001 decrypt/encrypt round-trip, CRYPTO split v1/v2.
- `tests/netbuild_test.c` — только L3: IPv4/TCP, IPv6/UDP, IPv6 Fragment
  Header, TCP window, checksum/length и отсутствие служебного маркера.
- `tests/sender_test.c` — извлечение destination из IPv4/IPv6-заголовка и
  обязательный нулевой `sin_port`/`sin6_port` для `IPPROTO_RAW`.
- `tests/netns_ebpf_test.sh` — root-only netns/veth test: TC attach,
  `TC_ACT_SHOT`, `tx_mark` pass-through и heartbeat fail-open.
- `tests/dns_test.c` — SERVFAIL/TXID/query flags.
- `tests/dns_cache_test.c` — DoH stub, положительный кэш и повторный ответ,
  негативный кэш недоступного резолвера (`negative_ttl`).
- `tests/netns_dns_ebpf_test.sh` — root-only DNS eBPF тест:
  `dig @8.8.8.8` → eBPF → DoH stub → инъекция ответа.
- `tests/auto_rx_test.c` — RX states, сценарийные переходы (RST → следующая
  стадия, истечение `timeout_ms` → следующая стадия → `bypass`), Auto-TTL из
  ICMP, anti-shaping detector и сохранение/загрузка SNI-кэша.
- `tests/netns_rx_autotune_test.sh` — root-only ingress test: RST первой
  стратегии → fallback на вторую → ServerHello → VERIFIED_OK.
- `tests/live_curl_smoke.sh` — короткий HTTP/1.1, HTTP/2 и опциональный
  HTTP/3 smoke-тест для уже запущенного RawVeil.
- `tests/tracker_test.c` — создание/повтор потока, flags, timeouts, лимит
  записей, очистка, детект anti-shaping throttling и его снятие после
  восстановления скорости.
- `tests/netlink_test.c` — автоопределение default-route интерфейса; падает,
  если в системе есть default route, а `interface = auto` его не нашёл
  (регрессия на local-маршрут `0.0.0.0 dev lo`).
- `tests/engine_test.c` — offline-движок без root/eBPF: профили,
  multisplit, повторная переотправка с бюджетом ре-сплитов, fake_sni на
  неполном ClientHello, UDP fake_session/freeze, счётчики.

`tests/smoke_test.sh` выполняет безопасные CLI/config-проверки. eBPF-тест
запускается отдельно и требует root:

```sh
sudo RV_TEST_NETNS=1 ./tests/netns_ebpf_test.sh
sudo RV_TEST_NETNS=1 ./tests/netns_dns_ebpf_test.sh
sudo RV_TEST_NETNS=1 ./tests/netns_rx_autotune_test.sh
```

Тест не запускается на реальном интерфейсе и не является проверкой обхода
DPI; при отсутствии `clang`, `libbpf`, `ip`, `tc` или eBPF-объекта он
завершается с `SKIP`.

### Текущее состояние проверки

- `make test`: unit-тесты и безопасные CLI/config-проверки проходят; smoke
  capture-часть выполняется только при доступных private netns.
- Offline engine-тесты не требуют root и не трогают сеть.
- Реальный обход DPI не входит в автоматические тесты: результат зависит от
  ISP, DPI, CDN и endpoint. Успешный handshake, HTTP/2-ответ или загрузка
  одного файла не означают, что сервис работает полностью.
- Проверка «работает/не работает» для конкретного сервиса должна включать
  TLS handshake, API/WebSocket, assets и data-фазу, а не только HTTP-код
  главной страницы.

## Безопасность

RawVeil работает с raw-сокетами и меняет сетевые правила. Запуск выполняется
только от root или с явно выданными capabilities.

- После открытия сокетов и загрузки/привязки eBPF процесс может сбросить
  privileges до `drop_privileges_to` и сохранить только `required_caps`.
- TC/clsact hook принадлежит процессу RawVeil и отцепляется при остановке.
  После `SIGKILL` heartbeat 500 мс переводит трафик в fail-open; следующий
  запуск очищает stale hook через `bpf_tc_hook_destroy`.
- eBPF программа не пишет пакеты и не меняет маршруты; она только пропускает
  или подавляет кадры и копирует target-пакеты в ring buffer.
- Конфигурация и списки доменов должны быть доступны только доверенным
  пользователям: они влияют на содержимое отправляемых пакетов.
- Проект не является средством обхода каких-либо ограничений сам по себе;
  применение должно соответствовать правилам сети и законодательству.

## Диагностика

Проверить состояние:

```sh
sudo ./install.sh status
sudo rawveil status --pid-file /run/rawveil-host/rawveil.pid
sudo tc filter show dev eth0 egress
```

Логи:

```sh
sudo journalctl -u rawveil-host -f
```

Признаки в логах:

- `profile ...: strategy=...` — профиль скомпилирован;
- `profile ...: policy stage=... timeout_ms=... on_verified=...` —
  скомпилированная политика стадии;
- `strategy multisplit ...` — стратегия применена;
- `policy: rst|timeout|build -> stage N profile=...` — переход на следующую
  стадию; `policy: ... -> bypass` — поток отдан ядру; `policy: ... -> block` —
  поток заблокирован;
- `policy: server_hello -> verified (...) -> capture|bypass` — handshake
  подтверждён и выбрано поведение data-фазы;
- `strategy send failed` / `strategy build failed` — проблема сборки или TX.

В statistics-файле (`rawveil status`) добавлены `policy_stage_advances`,
`policy_stage_timeouts`, `policy_stage_blocks`, `policy_flow_bypasses`,
`policy_verified_flows`, `policy_blocked_packets` и строки
`profile.NAME stage=N attempts=… success=… rst=… timeout=…` — по ним видно,
какая стадия реально работала в конкретной сети.

Типичные причины отсутствия эффекта:

1. Профиль не совпал по `filter_proto`, `filter_ports` или `filter_l7`.
2. TC hook не привязан: проверьте `tc filter show dev <iface> egress`;
   eBPF загружается до drop privileges.
3. `interface = auto` не нашёл маршрут (нет default route в main-таблице, либо
   он есть только в policy-routing таблице): проверьте `ip route show default`
   и при необходимости укажите `--interface <ifname>`. Сообщение
   `no default … route found; pass --interface <ifname>` печатается в stderr
   до старта демона.
4. Стратегия применилась, но DPI reassembling-ит TCP.
5. Heartbeat истёк и eBPF перешёл в fail-open; проверьте статистику
   `heartbeat_updates` и загрузку процесса.
6. Блокировка происходит по IP/CDN, а не по SNI.
7. `fake_*`/`split_*` параметры ломают handshake; нужен откат к базовому
   `multisplit + split_sni + split_reverse`.
8. Стадия «проваливается» слишком быстро (`timeout_ms` меньше реального RTT
   до ServerHello) — в логе будет `policy: timeout -> stage …`; увеличьте
   `timeout_ms`.

## Структура

```text
include/          публичные заголовки модулей
src/main.c        CLI, команды, сигналы, основной цикл, reload, stats
src/config.c      INI-парсер, профили, defaults/validation
src/daemon.c      daemonize, drop privileges, pid-файл, stats-файл
src/packet.c      разбор Ethernet/VLAN/IP/TCP/UDP
src/ebpf/egress.bpf.c  TC egress, heartbeat, flow/ring buffer
src/ebpf/ingress.bpf.c TC ingress, RST/ServerHello/ICMP RX events
src/netlink.c     автоопределение default-route interface
src/l7.c          TLS/QUIC/STUN/RTP detection
src/tls_parser.c  ClientHello + SNI
src/tracker.c     connection tracking, таймауты, freeze
src/netbuild.c    L3 IPv4/IPv6 builders + checksum
src/sender.c      L3 raw TX (IPPROTO_RAW) + SO_MARK + sendmmsg
src/engine.c       машина стадий, выбор профиля, RX-анализ, SNI-кэш, Auto-TTL
include/actions_internal.h  внутренний интерфейс engine <-> actions
src/actions/split.c   multisplit/disorder, split-pos, split-rev, seqovl
src/actions/fake.c    fake/fakedsplit, fooling, fake-blob, fake-sni-rotate
src/actions/tls.c     GREASE/rec-split/pad/urg OOB
src/actions/quic.c    quic_crypto_split, fake-quic-initial, quic_fragment
src/actions/udp.c     fake_session, UDP/STUN/RTP фейки
src/capture.c     embedded libbpf object, TC attach, ring-buffer consumer
src/dns.c         локальный DNS proxy/DoT/DoH
src/log.c         уровни, stderr/syslog, потокобезопасность
scripts/          host helper
tools/            strategy_probe.py (безопасный live-probe TLS-сегментации)
```

## Планы

1. Использовать server-to-client пакеты в TCP state (retransmit/ACK/ServerHello).
2. Периодический refresh DNS-кеша без `SIGHUP`; negative cache и
   DoH HTTP/2 fallback.
3. Пул strategy workers и affinity поверх одного ring-buffer consumer.
4. IPv6 extension headers/fragments в eBPF fast path.
5. QUIC Initial с валидным TLS-фрагментом, более точные fake-пакеты.
6. Расширенные стратегии: disorder, oob, TLS record fragmentation,
   per-connection state machine.
7. Автоматическая проверка набора стратегий на тестовом endpoint с
   сохранением рабочей конфигурации; базовый `tools/strategy_probe.py` уже
   добавлен.
