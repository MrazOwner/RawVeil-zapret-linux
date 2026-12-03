# Как тестировать RawVeil

## 0. Подготовка

```sh
cd ~/RawVeil && make clean && make -j$(nproc) && make test   # 21 набор
sudo ./build/rawveil --help | head -30
```

(для rvbench). Браузер — с выключенным кэшем DNS или с DoH, иначе половина

## 1. Порядок прогонов (от простого к сложному)

| Шаг | Конфиг | Что проверяем |
|---|---|---|
| 1 | `etc/test-start.conf` | базовая работоспособность: сайты открываются, обучение пишет `auto_hostlist.txt` |
| 2 | `etc/test-disorder.conf` | disorder (custom-порядок + PSH + ACK), затем seqovl-стадия |
| 3 | `etc/test-full.conf` | всё вместе: disorder + data-эскалация + QUIC |
| 4 | `etc/presets/quic-aggressive.conf` | только QUIC: VN decoy, ротация DCID/отпечатка |
| 5 | `etc/presets/quic-fragment-lowttl.conf` | QUIC fragment + low TTL |
| 6 | `etc/presets/disorder-*.conf` | отдельные disorder-паттерны |

```sh
sudo ./build/rawveil on --config etc/test-start.conf --foreground
# ... проверить сайты ...
Ctrl+C
sudo nft delete table inet rawveil   # если что-то осталось
```

## 2. Автоматические замеры

```sh
sudo ./tools/rvcheck.py -s tools/check_sites.txt        # один прогон, таблица сайтов
sudo ./tools/rvbench.sh --baseline --save-best          # все конфиги + выбор лучшего
sudo ./tools/soak.sh -n 10                              # 10 циклов старт/стоп в netns
```


## 3. На что смотреть в логах

| Строка | Значение |
|---|---|
| `policy: rst -> stage 2 profile=...` | DPI сбросил соединение, сработала следующая стадия |
| `policy: rst -> bypass (no further stage ...)` | стадии кончились, домен уйдёт в `auto_hostlist.txt` |
| `hostlist: learned <домен>` | домен добавлен в список обучения |
| `auto hostlist: sni=... -> profile=...` | выученный домен направлен в профиль-приёмник |
| `rx: slow data phase -> wssize tightened` | детектор data-фазы поджал окно |
| `rx: data-phase throttling detected` | подтверждённое замедление после handshake |
| `dataphase: enabled profile=...` | у профиля включён `data_escalate` |
| `decoy version negotiation sent` | ушёл VN-пакет (QUIC) |

`Permission denied` после старта (признак потерянных capabilities),
`cannot write auto_hostlist`.

## 4. Что считать успехом

1. `rvcheck` — сайты из `tools/check_sites.txt` дают `ok`, без `cert_mismatch`.
2. `rvbench --save-best` — число рабочих сайтов выше, чем у baseline.
3. `soak.sh -n 10` — 10/10, без остатков `nft list tables`.
4. В логах нет ложных `slow data phase` на обычной загрузке файла 10+ МБ.

## 5. Если сайт не открывается

1. `sudo ./tools/rvcheck.py -s tools/check_sites.txt -j` — понять статус:
   `dns_fail` (DNS), `tcp_fail` (IP/RST), `tls_fail` (handshake), `cert_mismatch`
   (перехват TLS, обходом не лечится).
2. `cert_mismatch` → включить `--dns-doh` (в конфиге `[doh]`), это единственное лечение.
3. `tls_fail` на одном сервисе → попробовать другой профиль из `etc/`.
4. Ничего не помогает → `sudo ./tools/rvbench.sh --save-best` и взять `best.conf`.

## 6. Автоматический подбор (одна команда)

```sh
sudo ./tools/rvauto.sh             # 34 конфига + baseline, ~8 минут
sudo ./tools/rvauto.sh --no-doh    # если DoH ломает сеть
```

Что делает: генерирует `etc/matrix/*.conf` (4 позиции разреза x 2 порядка x 2 сегмента x fake-стадия + 2 варианта с блокировкой QUIC),
прогоняет каждый через `rvcheck` (26 доменов: YouTube, Discord, SoundCloud, соцсети),
ранжирует по числу рабочих сайтов и сохраняет победителя в `etc/presets/best.conf`
(+ `best-ranking.txt`).

```sh
sudo ./build/rawveil on --config etc/presets/best.conf --dns-doh --foreground
```

## 7. Юнит-тесты (без root, без сети)

`make test` собирает и прогоняет 22 набора. Отдельно стоит знать про два,
которые закрывают реальные найденные баги:

* `dns_cache_test` — кэш ответов (TTL, негативный TTL, ключ по qname/qtype).
* `doh_proxy_test` — поднимает внутри себя крошечный HTTP/1.1 DoH-сервер и
  проверяет, что прокси **переиспользует одно соединение** для нескольких
  запросов. Именно регрессия здесь (новый `curl_easy_init()` на каждый запрос,
  то есть полный TCP+TLS-хендшейк на каждый резолв) превращала систему в
  «долгий резольвер».

## 8. Диагностика: «раньше работало, теперь почти нет»

Почти всегда это остатки состояния от убитого демона — осиротевшая таблица
`inet rawveil` (трафик уходит в очередь, которую никто не читает) или
`inet rawveil_dns` (порт 53 перенаправлен в мёртвый прокси).

```sh
sudo ./tools/rvdoctor.sh          # только читает, печатает готовые команды
```

## 9. Стабильность: systemd с автоперезапуском

```sh
sudo ./tools/rvservice.sh install -c etc/presets/best-video-clean.conf
sudo ./tools/rvservice.sh status
sudo ./tools/rvservice.sh uninstall
```

Юнит снимает nft-таблицы перед стартом и после остановки (`ExecStartPre` /
`ExecStopPost`), держит `Restart=on-failure` и `StartLimitIntervalSec=0`, так
что падение демона больше не оставляет систему без обхода и без чистого
состояния.

