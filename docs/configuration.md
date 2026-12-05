# Конфигурация и флаги RawVeil

Практический справочник: как читается конфиг, какие секции и ключи есть,
что значат флаги CLI и как собрать свой профиль. Внутреннее устройство
описано в [how-it-works.md](how-it-works.md); это не нужно для обычной
установки — там же карта файлов.

Справочник составлен по реальному парсеру (`src/config.c`, `src/engine.c`,
`src/main.c`) и выводу `rawveil --help`. Значения по умолчанию — из
`rv_config_defaults()` и `compile_one_profile()`.

## 1. Как читается конфиг

Формат INI-подобный:

```ini
# комментарий (или ;, если отделён пробелом)
[global]
interface = auto

[profile.base]
enabled = true
strategy = multisplit
```

- Секция: `[имя]` на отдельной строке; `[profile.NAME]`, `[route.NAME]`,
  `[pipeline.NAME]` — параметрические. Значения после `=`; кавычки вокруг
  всего значения снимаются; `#`/`;` внутри значения допустимы.
- Неизвестная секция — предупреждение, секция игнорируется. Неизвестный
  ключ `[global]`/`[tracking]`/`[dns]` — предупреждение; неизвестный ключ
  **профиля молча игнорируется**, поэтому эффективные значения проверяйте
  по логу `profile 'X': strategy=...` при старте.
- Путь к конфигу по умолчанию: `/etc/rawveil/rawveil.conf`.
  `--config PATH` / `--conf PATH|default|agr|stealth`; `default` — это
  `/etc/rawveil/rawveil.conf`, `agr`/`stealth` — `/etc/rawveil/agr.conf` и
  `/etc/rawveil/stealth.conf`. Относительные пути (pid/stats/lists/blobs)
  разрешаются от каталога конфига.
- `--no-config` (alias `--zero-config`) не читает ни один `.conf`:
  только встроенные значения + флаги CLI. Если задан и `--config`, он
  игнорируется с предупреждением.
- Перечитывание: `SIGHUP` (или `rawveil reload`) перечитывает файл и
  применяет CLI-флаги заново. Смена `interface`/`send_interface`/`tx_mark`
  требует рестарта; при ошибке перечитывания остаётся старый конфиг.

Приоритет (слабый → сильный):

1. встроенные значения;
2. файл конфига (позже = важнее);
3. флаги CLI: `--interface`, `--tx-mark`, `--queue-num`, DNS-флаги,
   `--log-level` и т.п.;
4. профили из CLI-флагов стратегий (`cli_tls`, `cli_quic`, priority 1000);
5. `--profile P.K=V` (после файла и после CLI-профилей), затем повторное
   разворачивание `args`.

`--profile name.key=value` меняет один ключ уже существующего профиля
(или добавляет её), например:

```sh
sudo rawveil on --config etc/presets/best.conf \
  --profile base.segments=4 --profile base.split_reverse=true
```

## 2. Секции

### `[global]`

| Ключ | Значение по умолчанию | Смысл |
| --- | --- | --- |
| `interface` | `auto` | uplink: `auto` = интерфейс маршрута по умолчанию |
| `send_interface` | пусто | `SO_BINDTODEVICE` для сырой отправки; пусто = по маршруту |
| `tx_mark` | `0x5256` | `SO_MARK`; nftables пропускает такие пакеты мимо очереди |
| `queue_num` | `200` (1..65535) | номер NFQUEUE |
| `auto_ttl` | `true` | калибровать TTL fake-пакетов по пробам |
| `auto_ttl_targets` | `1.1.1.1,8.8.8.8` | адреса TTL-проб |
| `auto_ttl_max` | `10` (1..32) | верхняя граница TTL |
| `auto_hostlist` | `false` | учить домены по неудачным handshake |
| `auto_hostlist_file` | `auto_hostlist.txt` | файл выученных доменов |
| `auto_hostlist_ttl` | `604800` (10..31536000) | срок жизни записи, сек |
| `auto_hostlist_profile` | пусто | профиль для выученных доменов |
| `sni_cache_file` | `/var/lib/rawveil/sni_cache.json` | кэш подтверждённых стратегий |
| `log_level` | `info` | `debug`, `info`, `warn`, `error` |
| `pid_file` | `/var/run/rawveil.pid` | pid-файл |
| `stats_file` | `/var/run/rawveil.stats` | статистика (её же читает `status`) |
| `default_profile` | пусто | профиль-фолбэк для SNI, не попавших в `[route.*]` |
| `mss` | `0` | clamp MSS на SYN (0 = выкл., иначе >= 536) |
| `intercept_dns` | — | устаревший alias для `[dns] intercept_plain` |
| `threads`, `buffer_size` | — | принимаются, но игнорируются (устарели) |

### `[tracking]`

| Ключ | По умолчанию | Смысл |
| --- | --- | --- |
| `tcp_timeout` | `300` (1..86400) | таймаут TCP-потока, сек |
| `udp_timeout` | `30` (1..86400) | таймаут UDP-потока, сек |
| `max_entries` | `65536` (1..10000000) | размер таблицы потоков |

### `[dns]` / `[doh]`

Обе секции — синонимы, ключи одинаковые. Встроенный DNS-прокси —
**опциональная экспериментальная** часть: нужен, только если провайдер
подменяет DNS. Фактически прокси поднимается при `enabled=true` и
`mode=dot|doh`; по умолчанию `mode=system`, то есть он выключен.

| Ключ | По умолчанию | Смысл |
| --- | --- | --- |
| `enabled` | `true` | включить DNS-подсистему |
| `mode` | `system` | `off`, `system`, `dot`, `doh` |
| `endpoint` | `https://cloudflare-dns.com/dns-query` | DoH-endpoint |
| `format` | `json` | формат DoH-ответа |
| `listen` | `127.0.0.1:5353` | локальный адрес прокси |
| `servers` | `1.1.1.1#cloudflare-dns.com,9.9.9.9#dns.quad9.net` | DoT-серверы |
| `strict` | `true` | не откатываться на системный резолвер |
| `block_plain` | `true` | блокировать plaintext DNS при `dot`/`doh` |
| `block_other_dot` | `false` | блокировать сторонние DoT |
| `intercept_plain` | `false` | перехватывать обычный UDP/53 (требует `dot`/`doh`) |
| `bootstrap_ips` | `1.1.1.1, 1.0.0.1` | IP для bootstrap |
| `cache_ttl` | `300` (0..30 дней) | TTL кэша |
| `negative_ttl` | `60` (0..86400) | TTL отрицательного кэша |
| `fallback_to_system` | `false` | разрешить откат на системный DNS |

### `[security]`

| Ключ | По умолчанию | Смысл |
| --- | --- | --- |
| `drop_privileges_to` | `rawveil` | пользователь после открытия сокетов; пусто = не сбрасывать |
| `required_caps` | `CAP_NET_RAW,CAP_NET_ADMIN` | capabilities; недостающие добавляются автоматически |

### `[profile.NAME]`

Профиль = условия совпадения + стратегия + политика. Имя — буквы/цифры,
`_`, `-`. Профили участвуют в выборе по score (см. ниже), пока не сработал
`[route.*]`. `strategy` обязателен для включённого профиля.

Как выбирается профиль для пакета:

1. `[route.*]` — если SNI совпал, берётся указанный профиль (в порядке
   файла); после них `[global] default_profile`;
2. иначе профиль с наибольшим score среди подходящих:
   `priority*1000 + (SNI/список: +100) + (ip_lists: +100) +
   (L7: +50) + (proto: +10) + (ports: +5)`.
3. SNI-кэш и «закреплённый» профиль потока могут подсказать выбор, но не
   перебивают более специфичный профиль.

Условия: `filter_proto` (`any`/`tcp`/`udp`), `filter_ports` (`443`,
`50000-50100, 443`), `filter_l7` (`tls`, `quic`, `quic_initial`, `stun`,
`rtp`, `discord` — можно списком), `filter_sni` (список через запятую:
точное имя или поддомен-суффикс; `*`/`?` — glob), `filter_sni_exclude`,
`lists` (файл доменов; alias `hostlist`/`filter_lists`), `ip_lists`
(CIDR-списки; alias `filter_ips`). Пути списков относительны каталога
конфига; комментарии в файлах — `#`.

### `[route.NAME]`

| Ключ | Смысл |
| --- | --- |
| `sni` | список через запятую: точное имя или поддомен (`youtube.com` ловит `www.youtube.com`), glob `*`/`?` |
| `profile` | имя существующего профиля |

Маршрут — жёсткое правило: он проверяется раньше всех score. Один и тот же
SNI-токен в двух маршрутах — ошибка загрузки. `sni=` и `profile=` обязательны.

### `[pipeline.NAME]`

Сахар над профилем: пайплайн сам является профилем (свои `filter_*`,
`on_*`), но вместо одной стратегии выполняет до 8 шагов по порядку.

```ini
[pipeline.youtube_alt11]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
step1 = alt11_zero4
step2 = alt11_tls
step3 = alt11_split
on_verified = bypass
on_rst = bypass
on_timeout = bypass

[route.youtube_api]
sni = youtubei.googleapis.com, youtube.googleapis.com
profile = youtube_alt11
```

- `stepN = имя_профиля` — ссылка на обычный профиль;
- `step = op:key=value:...` — inline-шаг; парсер сам нумерует его в
  `stepN` и создаёт профиль `NAME__sN` (ops: `fake`, `split`,
  `quic_block`, `pass`; аргументы: `blob`, `pattern`, `count`, `ttl`,
  `pos`, `segments`, `seqovl`, `ip_id`, `tcp_ts`, `reverse`; неизвестный
  аргумент шага — предупреждение). Inline-шаг по умолчанию: `tcp/443/tls`.
- Вложенные пайплайны запрещены; шаг-профиль не участвует в общем выборе
  сам по себе. Политика (`on_verified`/`on_rst`/`on_timeout`/`next_on_fail`)
  задаётся на пайплайне.

## 3. Ключи профиля

### Совпадение и политика

| Ключ | По умолчанию | Смысл |
| --- | --- | --- |
| `enabled` | `false` | включён ли профиль |
| `filter_proto` | `any` | `any`/`tcp`/`udp` |
| `filter_ports` | пусто (все) | порты/диапазоны через запятую |
| `filter_l7` | пусто (любой) | `tls`, `quic`, `quic_initial`, `stun`, `rtp`, `discord` |
| `filter_sni` | пусто | список точных/суффиксных доменов, `*`/`?` |
| `filter_sni_exclude` | пусто | исключения по SNI |
| `lists` (aliases `hostlist`, `filter_lists`) | пусто | файл(ы) доменов |
| `ip_lists` (alias `filter_ips`) | пусто | файл(ы) CIDR |
| `priority` | `0` (-1e6..1e6) | ручной вес при выборе профиля |
| `stage` | `1` (1..1000) | номер стадии для `next` |
| `timeout_ms` | `2000` (0..600000) | таймаут стадии |
| `on_verified` | авто: `capture` для data-phase, иначе `bypass` | `bypass`/`capture` |
| `on_rst` | `next` | `next`/`bypass`/`block` |
| `on_timeout` | `next` | `next`/`bypass`/`block` |
| `next_on_fail` (alias `fallback`) | пусто | профиль следующей стадии; пусто = `stage+1` |

### Стратегия

| Ключ | По умолчанию | Смысл |
| --- | --- | --- |
| `strategy` | обязателен | см. таблицу стратегий |
| `segments` | `2` (2..8) | число сегментов split |
| `split_pos` | `1` (0..65535) | позиция разбиения, если не задан `split_sni`/`split_positions` |
| `split_sni` | `false` | `false`/`start`/`middle`/`end`/`midsld`/`half`/`end-10`/`method+2` |
| `split_positions` | пусто | список позиций: числа, `sld`, `sld+N`, `midsld`, `endhost`, `endhost-N` |
| `split_reverse` | `false` | отправлять сегменты в обратном порядке |
| `split_all` | `false` | разбивать все пакеты с payload, не только ClientHello |
| `split_extra_one` | `false` | дополнительный сегмент в split |
| `random_split` | `false` | случайная позиция разбиения |
| `seqovl` | `0` (0..65535) | перекрытие sequence для второго сегмента |
| `seqovl_pattern` | `zero` | `zero`/`fake` — чем заполнять перекрытие |
| `seqovl_fake` | `0` (0..65535) | fake-префикс с seq-N |
| `seqovl_sni` | пусто | decoy-SNI в перекрытии |
| `disorder_order` | пусто | `reverse`/`rotate`/`custom:0,2,1` — порядок сегментов |
| `ack_disorder` | пусто | `plus:N`/`minus:N`/`alternate[:N]` — сдвиг ACK |
| `psh_disorder` | пусто | `first`/`none` — PSH у первого/последнего сегмента |
| `badseq` | `0` | сдвиг seq (включает badsum автоматически) |
| `replace_original` | `true` | отправлять настоящий пакет после стратегии |
| `split_jitter_us` | `0` (0..1000000) | пауза между сегментами, мкс |
| `tcp_ack_offset` | `0` | ручной сдвиг ACK |

Стратегии: `multisplit`, `fakedsplit`, `fake`, `fake_session`,
`hostfakesplit`, `quic_fragment` (`fragment`), `quic_crypto_split`
(`quic_crypto`), `quic_block` (`force_tcp`), `fake_quic_initial`,
`tls_ip_fragment` (TCP/IP-фрагментация ClientHello, экспериментально),
`none` (`passthrough`). `multisplit`/`fakedsplit`/`tls_ip_fragment` требуют
`tcp`, QUIC-стратегии — `udp`.

### Fakes и fooling

| Ключ | По умолчанию | Смысл |
| --- | --- | --- |
| `fake_count` | `1` (1..16) | число fake-пакетов |
| `fake_blob` | пусто | файл/имя блоба с payload фейка |
| `fake_payload_type` (legacy `fake_payload`) | пусто (auto) | `tls`/`http`/`random`/`zero` |
| `fake_len` | `0` (0..4096) | ограничить длину fake payload |
| `fake_order` | `before` (или `after`, если `fake_before=false`) | `before`/`between`/`after`/`interleave` |
| `fake_before` | `true` | старый переключатель порядка, влияет на default `fake_order` |
| `fake_flags` | пусто | TCP-флаги fake: `P`,`A`,`S`,`F`,`R`,`U` |
| `fake_ttl` | `0` (или `auto`) | TTL фейка; `auto` = калиброванный |
| `ttl_min`/`ttl_max` | `0`/`0` (0..255) | окно auto-TTL |
| `fake_seq_offset` | `0` | сдвиг seq фейка |
| `fake_ts_offset` | `0` | сдвиг TCP timestamp |
| `fake_bad_checksum` | `false` | битая контрольная сумма |
| `fake_md5sig` | `false` | TCP MD5 signature |
| `fake_sni` | пусто | benign SNI для фейка |
| `fake_sni_rotate` | `false` | ротация SNI по allow-list |
| `fake_sni_auto` | `false` | пропускать SNI, дающие RST/timeout |
| `fake_tls_rnd` | `false` | рандомизировать ClientHello random |
| `fake_tls_dupsid` | `false` | переписать session id |
| `fake_rst` | `false` | fake с RST |
| `fake_fin` | `false` | fake с FIN |
| `decoy_syn` | `false` | decoy SYN |
| `tcp_urg_oob` | `false` | OOB-байт в SNI (URG) |
| `ip_id` | `off` | `off`/`zero` — обнулять IP ID |

### TLS

| Ключ | По умолчанию | Смысл |
| --- | --- | --- |
| `grease_flood` | `0` (0..128) | GREASE-расширения перед SNI |
| `random_padding` | `0` (0..4096) | случайный TLS padding |
| `tls_record_split` | `0` (0..16) | разбить ClientHello на N TLS-записей |
| `tls_record_chunk_size` | `0` (0..65535) | размер чанка для `tls_record_split` |
| `sni_mangle` | `off` | `off`/`case` — регистр SNI (см. раздел 7) |

### Data phase

| Ключ | По умолчанию | Смысл |
| --- | --- | --- |
| `desync_data_packets` | `0` (0..1e6) | разбивать первые N data-пакетов |
| `desync_data_bytes` | `0` | разбивать, пока байт < N |
| `desync_data_start` | `0` | начать после N байт |
| `data_escalate` | `false` | эскалация стратегии при деградации |
| `data_slow_kbps` | `32` | порог «медленно», КБ/с |
| `data_min_bytes` | `200000` | минимум байт для решения |
| `wssize` | `0` (0..65535) | TCP window для split-сегментов |
| `wssize_min`/`wssize_max` | `0`/`0` | случайный window в диапазоне |

### UDP/QUIC

| Ключ | По умолчанию | Смысл |
| --- | --- | --- |
| `udp_fake_blob` | пусто | блоб fake-пакета (группа 1) |
| `udp_fake2_blob` | пусто | второй блоб (группа 2) |
| `udp_fake2_count` | `0` (0..64) | число фейков из второго блоба |
| `udp_fake_len_min`/`udp_fake_len_max` | `0`/`0` (0..1472) | обрезка встроенного fake |
| `udp_pad_min`/`udp_pad_max` | `0`/`0` | случайный padding UDP-фейка |
| `quic_ttl` | `0` (0..255) | TTL QUIC-фейков |
| `fake_quic_initial` | `false` | fake QUIC Initial |
| `fake_quic_repeats` | `0` (0..64; при `fake_quic_initial` → 6) | число повторов |
| `quic_crypto_split_sni` | `false` | сплит CRYPTO по SNI (иначе half) |
| `quic_vn` | `off` | `off`/`decoy`/`only` — Version Negotiation |
| `quic_dcid_rotate` | `false` | ротация DCID |
| `quic_fingerprint_rotate` | `false` | ротация fingerprint |
| `quic_crypto_reverse` | `false` | обратный порядок CRYPTO-фрагментов |
| `session_freeze_after` | `0` (0..1e6) | после N пакетов вернуть поток ядру |
| `frag_pos` | `24` (8..65535, кратно 8) | позиция фрагментации QUIC |
| `frag_count` | `2` (реализовано только 2) | число фрагментов QUIC |
| `frag_reverse` | `false` | обратный порядок фрагментов |
| `frag_size` | `256` (24..1400, кратно 8) | размер L4-чанка для `tls_ip_fragment` |

Экспериментальные/редкие: `quic_vn`, `quic_dcid_rotate`,
`quic_fingerprint_rotate`, `quic_crypto_reverse`, `frag_*`,
`tls_ip_fragment`, `data_escalate`, `tcp_ack_offset`, `ack_disorder`,
`psh_disorder`, `badseq`, `split_extra_one`, inline-пайплайны. Меняйте их
только осознанно.

## 4. Флаги CLI

Команды: `on`/`start`, `off`/`stop`, `cleanup`, `status`, `reload`,
`restart`, `grab-hello DOM`, `--help`/`-h`, `--version`/`-V`.

Конфиг и пути:

| Флаг | Смысл |
| --- | --- |
| `--config PATH`, `-c PATH` | файл конфига (по умолчанию `/etc/rawveil/rawveil.conf`) |
| `--conf PATH\|default\|agr\|stealth` | alias `--config`; `agr`/`stealth` — `/etc/rawveil/*.conf` |
| `--no-config`, `--zero-config` | не читать `.conf`; только defaults + CLI |
| `--profile P.K=V` | переопределить ключ профиля (можно несколько) |
| `--pid-file PATH`, `-p PATH` | pid-файл |
| `--stats-file PATH` | файл статистики (его читает `status`) |
| `--log-level LEVEL` | `debug`, `info`, `warn`, `error` |
| `--foreground`, `-f` | не демонизироваться; `-f N` (число) = fake-count |

Захват/TX:

| Флаг | Смысл |
| --- | --- |
| `--interface IFACE`, `-i IFACE` | uplink (по умолчанию `auto`) |
| `--send-interface IFACE` | `SO_BINDTODEVICE` для TX |
| `--tx-mark VALUE` | `SO_MARK` (по умолчанию `0x5256`) |
| `--queue-num N` | номер NFQUEUE (1..65535) |
| `--threads N` | устарел, игнорируется |

Zero-config стратегия (собирается в профиль `cli_tls`):

| Флаг | Смысл |
| --- | --- |
| `--desync KIND` | `multisplit`, `fakedsplit`, `hostfakesplit`, `fake`, `disorder`, `fake_session`, `quic_crypto`, `quic_fragment`, `quic_block`, `fake_quic_initial` |
| `--args "..."` | полная hybrid-строка args (включая `\|\|`) |
| `--fake-count N` | число fake (1..16) |
| `--ttl auto\|N`, `--ttl-min N`, `--ttl-max N` | TTL fake / окно auto-TTL |
| `--fake-sni DOMAIN`, `--fake-sni-rotate` | SNI фейка / ротация |
| `--fake-blob PATH` | готовый ClientHello (см. `grab-hello`) |
| `--fake-order MODE` | `before`/`between`/`after`/`interleave` |
| `--fooling LIST` | `badsum,md5sig,ts,seq,rst,fin,decoy_syn,urg` |
| `--split-pos P` | `N`/`middle`/`midsld`/`random` |
| `--split-rev`, `--splits N` | обратный порядок / число сегментов (2..8) |
| `--seqovl N`, `--seqovl-sni DOMAIN` | перекрытие / decoy-SNI |
| `--sni-push N` | GREASE перед SNI |
| `--rec-split N` | N TLS-записей |
| `--pad N`, `--jitter US` | padding / пауза между сегментами |
| `--post-hello-split N` | разбивать первые N data-пакетов |
| `--wssize N`, `--wssize-min/max N` | TCP window |
| `--seqovl-fake[=N]` | fake-префикс с seq-N (по умолчанию 568) |
| `--fake-sni-auto` | авто-пропуск неудачных SNI |
| `--fake-quic-repeats N` | повторы fake QUIC Initial |
| `--quic-crypto-split half\|sni` | сплит QUIC CRYPTO |

QUIC/DNS:

| Флаг | Смысл |
| --- | --- |
| `--quic-block` | блокировать QUIC (браузер уйдёт в TCP); включается сам при наличии strategy-флагов |
| `--quic-args "..."` | args для профиля `cli_quic` |
| `--dns-doh`, `--dns-dot` | включить встроенный DNS-прокси (`enabled`+`intercept_plain`+bootstrap) |
| `--dns-off` | выключить DNS-прокси |
| `--doh-mode off\|system\|dot\|doh` | режим DNS |
| `--doh-endpoint URL` | DoH endpoint |
| `--doh-bootstrap LIST` | bootstrap-IP |
| `--dns-listen ADDR` | адрес локального прокси |
| `--dns-servers LIST` | DoT-серверы (`ip#hostname,...`) |

Примеры: `rawveil --help`; `rawveil grab-hello www.wikipedia.org -o /tmp/hello.bin`.

## 5. `args` и `||`

`args` — «zapret-совместимая» строка внутри профиля; её парсит тот же код,
что и CLI-флаги стратегий. Неизвестный флаг — **фатальная ошибка**.

```ini
[profile.base]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
args = --desync=multisplit --split-pos=midsld --splits=3 --seqovl=600 --split-rev
```

`||` делит args на стадии: базовая строка остаётся профилем, для каждой
следующей создаётся `NAME__2`, `NAME__3`… с копией условий, `stage`
увеличивается, а `next_on_fail` автоматически указывает на следующую
стадию; последняя стадия наследует `next_on_fail`/`fallback` базового
профиля.

```ini
args = --desync=multisplit --split-pos=midsld --splits=3 || --desync=fake --fake-count=6
```

Поддерживаемые флаги в `args`:

- числа: `--ttl-min`, `--ttl-max`, `--fake-len`, `--fake-seq-offset`,
  `--fake-ts-offset`, `--splits`, `--seqovl`, `--sni-push` (`--grease`),
  `--rec-split`, `--pad`, `--jitter`, `--post-hello-split` (`--data-pkts`),
  `--wssize`, `--wssize-min`, `--wssize-max`, `--quic-ttl`,
  `--fake-quic-repeats`, `--udp-fake-len MIN-MAX`;
- строки: `--fake-sni`, `--disorder-order`, `--fake-blob`, `--seqovl-sni`,
  `--udp-fake-blob`;
- bool: `--fake-sni-rotate` (`--fake-repeats-sni`), `--fake-quic-initial`,
  `--split-rev`, `--fake-sni-auto`;
- спец: `-f`/`--fake-count`, `--desync`, `--ttl`, `--split-pos`,
  `--fake-order`, `--fake-payload`, `--fake-flags`, `--fooling`,
  `--seqovl-fake[=N]`, `--quic-crypto-split`.

`--args "..."` на CLI — та же строка для профиля `cli_tls`.

## 6. Примеры

**Минимальный base-профиль для всех TLS-сайтов:**

```ini
[global]
interface = auto

[profile.base]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = multisplit
split_sni = midsld
segments = 3
split_reverse = true
replace_original = true
on_verified = bypass
on_rst = next
on_timeout = bypass
```

**YouTube ALT11: три профиля + пайплайн + маршрут** (сокращённо от
`etc/presets/best.conf`):

```ini
[profile.alt11_zero4]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = fake
fake_blob = zero4
fake_count = 7
fake_seq_offset = -10000
tcp_ack_offset = -66000
ip_id = zero
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass

[profile.alt11_tls]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = fake
fake_blob = tls_google
fake_count = 6
fake_sni = www.google.com
fake_tls_rnd = true
fake_tls_dupsid = true
fake_seq_offset = -10000
tcp_ack_offset = -66000
ip_id = zero
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass

[profile.alt11_split]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = multisplit
split_positions = sld,sld+3,endhost-1
segments = 4
seqovl = 600
seqovl_pattern = fake
fake_blob = tls_google3
ip_id = zero
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass

[pipeline.youtube_alt11]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
step1 = alt11_zero4
step2 = alt11_tls
step3 = alt11_split
on_verified = bypass
on_rst = bypass
on_timeout = bypass

[route.youtube_api]
sni = youtubei.googleapis.com, youtube.googleapis.com
profile = youtube_alt11
```

**Discord voice (UDP fake, route не нужен — матчинг по портам и L7):**

```ini
[profile.discord_voice]
enabled = true
filter_proto = udp
filter_ports = 19294-19344,50000-50100
filter_l7 = stun,rtp
strategy = fake
udp_fake_blob = active_discord
fake_count = 6
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass
```

**SNI case (экспериментально):**

```ini
[profile.youtube_web_case]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = multisplit
split_sni = midsld
segments = 3
split_reverse = true
replace_original = true
on_verified = bypass
on_rst = next
on_timeout = bypass
sni_mangle = case

[route.youtube_web]
sni = youtube.com, www.youtube.com, m.youtube.com, youtu.be
profile = youtube_web_case
```

Готовый файл — `etc/presets/youtube-case.conf` (копия `best.conf` + этот
профиль/маршрут). `best.conf` по умолчанию `sni_mangle` **не включает**.

**TCP/IP-фрагментация (экспериментально):**

```ini
[profile.tls_ipfrag]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = tls_ip_fragment
frag_size = 256
frag_reverse = false
replace_original = true
on_verified = bypass
on_rst = next
on_timeout = bypass

[route.tls_ipfrag]
sni = soundcloud.com, *.googlevideo.com, youtube.com
profile = tls_ipfrag
```

Готовый файл — `etc/presets/tls-ipfrag-test.conf`. Стратегия режет
TCP-сегмент с ClientHello на IP-фрагменты; сервер собирает его обратно.
Это не замена split/fake: если DPI умеет IP-reassembly или сеть/NAT режет
фрагменты, эффекта не будет. Всегда имейте fallback `on_timeout=bypass`.

## 7. `sni_mangle = off|case`

**Что делает.** В настоящем (полном, распарсенном) TLS ClientHello
случайно меняет регистр ASCII-букв в SNI-хосте: `www.youtube.com` →
`wWw.yOuTuBe.CoM`. Длина не меняется, TLS-длины и TCP seq не трогаются,
меняются только буквы `[A-Za-z]` внутри SNI, минимум одна. Случайность
детерминирована для потока (FNV-хэш flow key XOR `pad_seed`), поэтому
ретрансмит выглядит так же, а разные соединения — по-разному. Применяется
после выбора профиля (кэш/матчинг видят исходный SNI) и до fake/split,
только для реального ClientHello по TCP: фейки, UDP и inline-шаги
пайплайна не мутируются. Значение по умолчанию — `off`.

**Доказательство (живой тест на этом провайдере).** Обычный SNI в нижнем
регистре не проходит, а верхний/смешанный проходит с валидным
сертификатом на то же имя:

- `youtube.com` (lowercase) → таймаут;
- `YOUTUBE.COM` и смешанный регистр → handshake `rc=0`, сертификат
  проверен для `youtube.com`;
- `soundcloud.com` → 52.84.150.35, тот же эффект;
- SNI с точкой на конце (`youtube.com.`) → таймаут, не используйте.

Значит DPI здесь **не** нормализует регистр SNI, и смена регистра обходит
его фильтр.

**Ограничения.**

- Помогает, только если DPI чувствителен к регистру SNI. Если он
  нормализует имена или блокирует иначе — эффекта не будет.
- **Не обходит блокировки по IP**, блокировки CDN/медиа-потоков и
  замедление видео: если видео/CDN режется по IP или по TLS-hijack,
  `sni_mangle` не лечит. Для видео/аудио CDN это не замена split/fake.
- Сервер и CDN обязаны быть case-insensitive (RFC 6066); некоторые
  промежуточные прокси/корпоративные MITM могут капризничать.
- Только opt-in: в `best.conf` не включён, включайте осознанно.
- Работает лишь для полного ClientHello (не для обрезанного снапшотом).

**Как проверить.** Прямой openssl-тест (без RawVeil), три варианта SNI:

```sh
IP=$(getent ahostsv4 youtube.com | awk 'NR==1{print $1}')
for s in youtube.com YOUTUBE.COM youtube.com.; do
  echo "=== $s ==="
  timeout 6 openssl s_client -connect "$IP:443" -servername "$s" \
    -verify_hostname youtube.com -brief </dev/null
  echo "rc=$?"
done
```

Нужно увидеть `rc=124` для обычного SNI и точки, `rc=0` +
`Verification: OK` + `Verified peername: youtube.com` для uppercase.
Сертификат должен проверяться именно по исходному имени (без точки и не
по манглированному регистру).

Проверка с RawVeil:

```sh
sudo systemctl stop rawveil-host
sudo ./build/rawveil on --foreground --config etc/presets/youtube-case.conf --log-level debug
# в другом терминале:
curl -v https://www.youtube.com/ -o /dev/null
# в логе демона: "SNI case-mangled to ..."
```

Либо скопировать `youtube-case.conf` в `/etc/rawveil/rawveil.conf`,
перезапустить сервис и смотреть `journalctl -u rawveil-host -f | grep case-mangled`.
