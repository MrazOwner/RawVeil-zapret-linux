# KNOWN_ISSUES - RawVeil stability queue

Rule: one item per commit, each fix ships with a regression test and a green
`make check` (clean + make + debug + test + debug-test).

## Done

- [x] **S1 leftover state.** 20x start/stop inside an isolated netns
      (`tools/soak.sh`): no `inet rawveil` table, no stray process, network
      alive after every cycle.
- [x] **S2 privilege-drop hygiene.** The root cleanup helper (forked before the
      drop) now removes `/run/rawveil.interface` and the pid file, so `stop` no
      longer logs `Permission denied` and the next start sees a clean state.
- [x] **Enforce DoH/DoT.** `--dns-doh` / `--dns-dot` set `strict=1` and
      `block_plain=1`: plain DNS is never answered from the ISP resolver
      (that was the TLS-hijack vector for soundcloud/CDN).

## Open

- [ ] **S3 error paths.** Missing `nft`, stub build (no libnetfilter_queue),
      missing/broken config, non-root start, occupied queue number: each case
      must print a clear message, exit non-zero and leave zero kernel state.
- [ ] **S4 parser fuzzing.** `clang -fsanitize=fuzzer` harnesses for
      `rv_tls_parse_client_hello`, `rv_quic_parse`, `rv_packet_parse` and the
      DNS message parser; 10-15 min per target, all findings fixed + tested.
- [ ] **S5 docs/gate.** `make check` + this file (partially landed).

## Known, not bugs

- TLS hijack (a middlebox terminating TLS with its own certificate) cannot be
  defeated by splitting/faking: only encrypted DNS (DoH/DoT) prevents reaching
  the interceptor; if the interception is IP-level, only a tunnel helps.
  `tools/rvcheck.py` reports this as `cert_mismatch` / `HIJACK:`.
- `etc/asd.conf` is a local user config; it is picked up by `rvbench` on
  purpose (add your own sites/configs there freely).
- The old WARP/AmneziaWG binary in `/usr/local/bin/rawveil` must be replaced by
  `build/rawveil`; otherwise stale policy-routing can break single sites until
  a reboot.

## TLS-hijack (перехват сертификата)

Если провайдер подменяет сертификат (наблюдалось на SoundCloud), RawVeil помочь
не может: ни split, ни fake не меняют того, что TLS-сессия завершается чужим
ключом. Лечение только на уровне DNS: `--dns-doh` / `--dns-dot` (включают
`strict=1` и `block_plain=1`), чтобы браузер не попадал на перехватчик. Если
перехват идёт по IP, нужен туннель.

## auto hostlist по умолчанию выключен

`[global] auto_hostlist = false` — сознательное решение: фича пишет файл и
меняет выбор профиля, поэтому включается явно. Для работы нужны все три ключа:
`auto_hostlist`, `auto_hostlist_profile` (имя профиля-приёмника) и права на
запись `auto_hostlist_file`.

## Обучение без применения

`auto_hostlist` запоминает домены на терминальном `RST`/timeout. Сквозной тест
«обучение → выбор профиля» пока отсутствует: модуль (`hostlist_test`, 25
проверок) и стадийная машина покрыты, но связка `flow_advance` + `find_profile`
проверена только по логам.

