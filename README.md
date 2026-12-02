# RawVeil

Обход DPI для Linux: перехват через **nftables + NFQUEUE**, стратегии на сырых
L3-сокетах. Работает на уровне TLS/QUIC, без прокси и без туннеля.

> Длинная история изменений переехала в [`docs/HISTORY.md`](docs/HISTORY.md).
> Текущая очередь работ — [`docs/KNOWN_ISSUES.md`](docs/KNOWN_ISSUES.md).

## Как это работает

```
приложение -> nftables (table inet rawveil) -> NFQUEUE 200 -> RawVeil
                                                               |  стратегия
                                                               v
                                                  raw L3 TX (SO_MARK 0x5256)
```

* `output` (priority mangle): пакеты DNS (если включён перехват DNS) и первые
  25 пакетов conntrack для портов из профилей уходят в очередь; всё остальное
  ядро обрабатывает как обычно.
* `prerouting`: входящие reply-пакеты (ServerHello/RST/ICMP) — только для
  анализа, всегда `NF_ACCEPT`.
* Исходящий пакет получает `NF_DROP` только если стратегия отправила свои
  сегменты/фейки, иначе `NF_ACCEPT` (bypass).
* Каждое правило очереди несёт `bypass`, очередь включает
  `NFQA_CFG_F_FAIL_OPEN`: падение или `kill -9` демона **не ломает сеть**.
* Таблица и очередь живут в network namespace, где запущен демон: тесты можно
  гонять изолированно (`tools/soak.sh`).

## Требования

* Linux с `nftables` и `nfnetlink_queue` в ядре.
* `libnetfilter_queue`, `libnfnetlink`, `libmnl` (заголовки + библиотеки).
* root или `CAP_NET_RAW` + `CAP_NET_ADMIN` (nftables, NFQUEUE, raw TX).

```sh
# Arch
sudo pacman -S --needed nftables libnetfilter_queue libmnl conntrack-tools
# Debian/Ubuntu
sudo apt install nftables libnetfilter-queue-dev libnfnetlink-dev libmnl-dev conntrack
# Fedora
sudo dnf install nftables libnetfilter_queue-devel libnfnetlink-devel libmnl-devel conntrack-tools
```

## Установка

Одной командой из GitHub (без ручного скачивания исходников):

```sh
curl -fsSL https://github.com/MrazOwner/RawVeil-zapret-linux/archive/refs/heads/main.tar.gz \
  | tar xz -C /tmp && sudo /tmp/RawVeil-zapret-linux-main/install.sh install
```

Или через git:

```sh
git clone https://github.com/MrazOwner/RawVeil-zapret-linux.git
cd RawVeil-zapret-linux && sudo ./install.sh install
```

`install.sh` собирает бинарь, кладёт его в `/usr/local/bin/rawveil`, ставит
`rawveil-host` и systemd-юнит, копирует конфиг в `/etc/rawveil/rawveil.conf`
(существующий конфиг не перезаписывается) и списки доменов. Дальше:

```sh
sudo ./install.sh start|stop|restart|status|uninstall
```

Сборка из исходников без установки:

```sh
make -j"$(nproc)"        # build/rawveil
make test                # юнит-тесты
make check               # clean + release + debug + test + debug-test
```

## Быстрый старт

Готовый пресет для YouTube:

```sh
sudo ./build/rawveil on --foreground --config etc/presets/youtube.conf --log-level debug
```

Одной строкой без файла конфигурации (zero-config):

```sh
sudo ./build/rawveil on --no-config --desync=fakedsplit -f 2 --ttl=3 \
     --fake-sni-rotate --quic-block --dns-doh
```

Остановка / проверка / уборка:

```sh
sudo ./build/rawveil status
sudo ./build/rawveil off          # снимает таблицу inet rawveil
sudo ./build/rawveil cleanup      # если предыдущий инстанс упал
```

## Конфигурация

Системные секции остаются обычным INI (`[global]`, `[dns]`, `[tracking]`,
`[security]`). Стратегия профиля описывается либо обычными ключами, либо
строкой `args` в стиле zapret:

```ini
[profile.youtube_main]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
args = --desync=fakedsplit -f 2 --ttl-min=3 --ttl-max=7 \
       --fake-sni-rotate --split-pos=middle --split-rev
on_verified = bypass
on_rst = next
on_timeout = next
```

* `||` внутри `args` разворачивается в цепочку стадий (`profile`, `profile__2`).
* Неизвестный флаг — ошибка загрузки: `файл:строка: unknown flag ...`.
* Политика: `stage`, `timeout_ms`, `on_verified` (bypass|capture),
  `on_rst`/`on_timeout` (next|bypass|block), `next_on_fail`.

Основные флаги `args`:

| Флаг | Что делает |
|---|---|
| `--desync=KIND` | multisplit, fakedsplit, fake, hostfakesplit, disorder, fake_session, quic_crypto, quic_fragment, quic_block |
| `-f N` / `--fake-count=N` | число фейков (1..16) |
| `--ttl=auto\|N`, `--ttl-min`, `--ttl-max` | TTL фейков и вилка авто-подбора |
| `--fake-sni=DOM`, `--fake-sni-rotate`, `--fake-sni-auto` | домен для фейка, ротация по allow-list, авто-исключение заблокированных |
| `--fake-blob=PATH` | готовый TLS ClientHello (см. `grab-hello`) |
| `--fake-payload=tls\|http\|random\|zero`, `--fake-len=N` | содержимое фейка |
| `--fake-flags=PA`, `--fake-order=before\|between\|after\|interleave` | флаги и порядок фейков |
| `--fake-seq-offset`, `--fake-ts-offset` | сдвиг seq и TCP timestamp (PAWS) |
| `--fooling=badsum,md5sig,ts,seq,rst,fin,decoy_syn,urg` | ловушки отсечения |
| `--split-pos=N\|middle\|midsld\|random`, `--split-rev`, `--splits=N` | геометрия разреза |
| `--seqovl=N`, `--seqovl-sni=DOM`, `--seqovl-fake[=N]` | перекрытие и fake-префикс |
| `--sni-push=N`, `--rec-split=N`, `--pad=N`, `--jitter=US` | модификации ClientHello |
| `--post-hello-split=N`, `--wssize[-min/-max]=N` | data-фаза и TCP-окно |
| `--fake-quic-initial`, `--quic-ttl`, `--fake-quic-repeats`, `--quic-crypto-split=half\|sni` | QUIC |
| `--udp-fake-blob`, `--udp-fake-len=MIN-MAX` | UDP-фейки |

Полный список — `rawveil --help` и гибридные профили в `etc/`.

## DNS

```sh
--dns-doh   # принудительно DoH: intercept_plain + strict + block_plain
--dns-dot   # то же через DoT
--dns-off   # выключить встроенный прокси
```

Plain DNS при этом не отдаётся приложению вообще — это закрывает DNS-подмену
(частый источник «сайт не открывается» и подменных сертификатов).

## Инструменты

| Инструмент | Назначение |
|---|---|
| `tools/rvcheck.py` | проверка сайтов: DNS → TCP → TLS с валидацией сертификата; статусы `ok/dns_fail/tcp_fail/tls_fail/cert_mismatch/timeout`, метка `HIJACK` |
| `tools/rvbench.sh` | прогон **всех** конфигов: старт → проверка сайтов → стоп → уборка; потоковый вывод по каждому конфигу |
| `tools/soak.sh` | 20×(старт/стоп) в изолированном netns: нет остатков, сеть жива |
| `rawveil grab-hello` | снять TLS ClientHello в файл для `--fake-blob` (без root) |

```sh
./tools/rvcheck.py -d soundcloud.com -t 3
sudo ./tools/rvbench.sh --baseline
sudo ./tools/soak.sh -n 50 --keep
```

## Стратегии

| `strategy` | proto | Поведение |
|---|---|---|
| `multisplit` | tcp | режет payload на `segments` сегментов, `split-rev` меняет порядок |
| `fakedsplit` | tcp | фейки + разрез (`fake-order` задаёт порядок) |
| `hostfakesplit` | tcp | fake ClientHello с SNI той же длины, затем реальный/разрезанный |
| `fake` | any | только фейки, оригинал по `replace_original` |
| `disorder` | tcp | `multisplit` + `split-rev` (сегменты в обратном порядке) |
| `fake_session` | udp | фейки на первых пакетах потока |
| `quic_crypto_split` | udp | расшифровка QUIC Initial, разрез CRYPTO, два валидных Initial |
| `quic_fragment` | udp | IP-фрагментация UDP/QUIC |
| `quic_block` | udp | не переотправлять QUIC (браузер уходит в TCP) |
| `none` | any | passthrough |

## Стадии и политика

Профиль — это стадия сценария. Ключи: `stage` (номер), `timeout_ms`,
`on_verified` (`bypass` — отпустить поток после ServerHello, `capture` —
держать и десинхронизировать data-фазу), `on_rst` / `on_timeout` (`next` /
`bypass` / `block`), `next_on_fail` (явная следующая стадия; алиас `fallback`).
Цепочка `||` в `args` создаёт стадии автоматически (`p`, `p__2`, …).

Успешные пары «SNI → профиль/стадия» складываются в SNI-кэш, поэтому повторное
соединение к тому же домену сразу начинается с рабочей стадии.

## Примеры сервисов

```ini
# Discord: разрезать первый байт, затем fake-разрез; после handshake отпустить
[profile.discord_tls]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = lists/discord.txt
args = --desync=multisplit --split-pos=1 --splits=2 || \
       --desync=fakedsplit -f 2 --ttl-min=3 --ttl-max=7 --fake-sni-rotate
on_verified = bypass
on_rst = next
on_timeout = next

# SoundCloud: только handshake, HTTP/2 media не трогаем
[profile.soundcloud]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = lists/soundcloud.txt
args = --desync=multisplit --split-pos=middle --split-rev --splits=2 --seqovl=652
on_verified = bypass
```

### Быстрый старт: autohostlist за 5 строк

```ini
[global]
auto_hostlist = true
auto_hostlist_profile = auto_tls

[profile.auto_tls]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
args = --desync=multisplit --split-pos=1 --splits=2
on_verified = bypass
on_rst = next
on_timeout = bypass
```

Провал всех стадий для домена -> запись в `auto_hostlist.txt` -> следующее
соединение к этому SNI сразу идёт в `auto_tls`. Профили с `lists` матчатся
первыми, так что ручная настройка всегда приоритетнее выученного.

## Auto hostlist

`[global] auto_hostlist = true` включает обучение: домены, на которых
десинхронизация провалилась (`RST`/timeout на терминальной стадии), попадают в
`auto_hostlist.txt` (`домен <unix_ts>`), успешный `ServerHello` обновляет метку.
Список живёт `auto_hostlist_ttl` секунд (по умолчанию 7 дней), ограничен 4096
записями (вытесняются самые старые), пишется атомарно. Выученный родительский
домен покрывает поддомены по границе метки: `youtube.com` → `www.youtube.com`,
но не `evilyoutube.com`. В профилях `hostlist = ...` — синоним `lists =`; `[global]`
`auto_hostlist_profile = <имя профиля>` направляет выученные домены в этот
профиль (он выбирается для SNI из списка, даже если у него нет `lists`).

## Автоподбор пресета

```sh
sudo ./tools/rvbench.sh --baseline --save-best
```

**копирует лучший по числу рабочих сайтов конфиг** в `etc/presets/best.conf`,
a ранжирование — в `etc/presets/best-ranking.txt`. Пишется только когда

## Где какой приём работает

| Приём | TLS (ClientHello) | HTTP (plain) | Data-фаза |
|---|---|---|---|
| `--split-pos=1/2/half/end-10` | да | да | да |
| `--split-pos=sni/sni-mid/midsld` | да | нет (нет SNI) | нет |
| `--split-pos=method+2` | нет (нет метода) | да | да |
| `disorder_order`, `psh_disorder` | да | да | да |
| `ack_disorder`, `badseq` | да | да | да |
| `--fake-*`, `--fake-blob` | да (фейк = ClientHello) | частично | нет |
| `data_escalate` | да (после handshake) | нет | да |
| `quic_*` | нет | нет | только QUIC/UDP |

`disorder_order=custom:` валидируется при загрузке: длина должна совпадать с
`segments`, индексы уникальны и в диапазоне `0..segments-1`, иначе профиль не
`--fooling=badsum` включает badsum автоматически.

## Что обходит и что нет

| Сценарий | Обход | Комментарий |
|---|---|---|
| Блокировка по SNI (TLS) | да | разрез/фейки ClientHello |
| Блокировка по SNI (QUIC) | частично | `quic_crypto_split`, decoy Initial, блок QUIC → TCP |
| Фильтрация по домену (DNS) | да | `--dns-doh` / `--dns-dot` + `intercept_plain` |
| RST-инъекция после ClientHello | да | стадия с `on_rst=next` уходит на другую тактику |
| Throttling data-фазы | частично | `--post-hello-split`, `--wssize`, стадии с `capture` |
| TLS-hijack (чужой сертификат) | нет | нужен DoH/DoT, при перехвате по IP — только туннель |
| Блокировка по IP | нет | нужен туннель/VPN |

## Диагностика

* `sudo nft list table inet rawveil` — таблица должна исчезать после `off`.
* `kill -9` демона: таблицу снимет привилегированный helper, а правила с
  `bypass`/`FAIL_OPEN` не дадут трафику встать.
* `cert_mismatch` в чекере = TLS-hijack (подмена сертификата). Сплиты и фейки
  тут не помогают: нужен DoH/DoT (`--dns-doh`), а при перехвате по IP — туннель.
* `rawveil` из PATH может быть старым бинарём — проверяй `rawveil --help`
  (должно быть «nftables + NFQUEUE») или запускай `./build/rawveil`.
* Подробный лог: `--log-level debug`.

## Разработка

```sh
make check     # единый gate: clean + release + debug + test + debug-test
```

Правила: один коммит — одна мысль, каждый фикс приходит с регрессионным тестом,
`make check` зелёный до коммита. Очередь работ — `docs/KNOWN_ISSUES.md`.

Структура: `src/capture.c` (nftables+NFQUEUE), `src/engine.c` (стадии, выбор
профиля, RX, SNI-кэш), `src/actions/*` (split/fake/tls/quic/udp),
`src/dns.c`, `src/netbuild.c`, `src/quic.c`, `src/tls_parser.c`,
`include/actions_internal.h`.

## Лицензия

См. `LICENSE` (если файл отсутствует — добавьте его перед публикацией).
