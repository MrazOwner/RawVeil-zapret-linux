# Zapret ↔ RawVeil: карта параметров

Источник: `zapret-discord-youtube-main/general (ALT*.txt)`, Windows-версия winws2.
«Аналог» = ключ профиля/глобальный ключ RawVeil.

| Параметр zapret | Аналог в RawVeil | Если нет — где добавить |
|---|---|---|
| `--wf-tcp-out=80,443,2053,2083,2087,2096,8443` | нет одного глобального ключа; `filter_ports` в каждом профиле (диапазоны поддерживаются) | `src/config.c` (`[global] tcp_ports`) + `src/capture.c` |
| `--wf-udp-out=443,19294-19344,50000-50100` | `filter_proto = udp` + `filter_ports = 19294-19344,...` | — |
| `--new` | `[profile.NAME]` | — |
| `--name="Youtube"` | `[profile.youtube]` | — |
| `--filter-tcp=` / `--filter-udp=` | `filter_proto` + `filter_ports` | — |
| `--filter-l7=discord,stun,quic` | `filter_l7 = tls,http,quic,quic_initial,stun,rtp` (частично: нет `discord`, `unknown`) | `src/l7.c` + `src/engine.c` |
| `--payload=tls_client_hello|http_req|quic_initial` | `filter_l7 = tls|http|quic_initial` | — |
| `--payload=stun`, `discord_ip_discovery` | `filter_l7 = stun` (Discord discovery — это STUN) | — |
| `--payload=unknown`, `payload=all` | `filter_l7` не задан = любой трафик профиля | — |
| `--hostlist=`, `--hostlist-user=` | `lists = ../lists/x.txt,../lists/y.txt` | — |
| `--hostlist-domains=discord.media` | `filter_sni = discord.media` | — |
| `--hostlist-exclude=`, `--hostlist-exclude-domains=` | `filter_sni_exclude = ...` | — |
| `--ipset=`, `--ipset-exclude=` | `ip_lists` есть; **exclude нет** | `src/engine.c` (`ip_exclude_lists`) |
| `--out-range=-n4` / `a` | глобально `RV_QUEUE_ORIGINAL_PACKETS` (25) в `src/capture.c`; per-profile нет | `src/capture.c` + `src/engine.c` (`out_range`) |
| `--template=i` / `--import=i` / `--import=h` | нет (нет наследования профилей) | `src/config.c` (`extends =`) |
| `--blob=zero4:0x00000000` (именованные блобы) | нет библиотеки; только `fake_blob = /path/file.bin` | `src/actions/fake.c` + `etc/blobs/` |
| `--lua-init=zapret-lib.lua` и т.п. | N/A (движок на C) | — |
| `--lua-desync=fake:blob=X:repeats=N` | `strategy = fake`, `fake_blob = ...`, `fake_count = N` | — |
| `fake:...:sni=www.google.com` | `fake_sni = www.google.com` | — |
| `fake:...:tls_mod=rnd,dupsid` | частично: `fake_sni_rotate`, `fake_sni_auto`; `rnd`, `dupsid` нет | `src/actions/fake.c` |
| `fake:...:tcp_ts=-600000`, `tcp_ts_up` | **нет** (TCP timestamps не трогаем) | `src/actions/fake.c` + `src/netbuild.c` |
| `fake:...:tcp_seq=1000`, `tcp_ack=-66000` | `fake_seq_offset`, `tcp_ack_offset`, `ack_disorder` | — |
| `fake:...:ip_id=zero` | **нет** (IP ID не меняем) | `src/netbuild.c` + `src/actions/fake.c` |
| `fakedsplit:pos=1` | `strategy = fakedsplit`, `split_pos = 1` | — |
| `fakedsplit:pos=sld+1,midsld+1,endhost-1` | частично: `split_pos` только 1..10, `split_sni = middle|midsld|method+2`; выражений `sld+N` нет | `src/actions/split.c` |
| `fakedsplit:...:nofake4` | **нет** | `src/actions/fake.c` |
| `multisplit:pos=...` | `strategy = multisplit`, `segments`, `split_reverse`, `split_pos`/`split_sni` | — |
| `multisplit:...:seqovl=600` | `seqovl = 600` | — |
| `multisplit:...:seqovl_pattern=tls_google` | **нет** (перекрытие заполняется своим шаблоном) | `src/actions/split.c` |
| `multidisorder:pos=1,midsld` | `disorder_order`, `psh_disorder`, `ack_disorder`, `badseq` | — |
| `hostfakesplit:host=www.google.com` | `strategy = hostfakesplit` | — |
| `hostfakesplit:midhost=midsld-1` | **нет** | `src/actions/split.c` |
| `send:repeats=1:dir=out` | `replace_original = true` (частично) | `src/engine.c` |
| `udplen:increment=32:min=1200:max=1300` | **нет** (padding UDP-датаграмм) | `src/actions/quic.c` |
| `quic_upgrade` (lua) | **нет** | `src/actions/quic.c` |
| `fake:blob=ACTIVE_DISCORD`, `quic_google2`, `tls_sferum`, `zero4` | только через `fake_blob = file` (нужно самим захватить) | `src/actions/fake.c` + `etc/blobs/` |
| `service.bat status / check_updates / load_user_lists` | `tools/rvdoctor.sh`, `tools/rvbench.sh`, `lists` в конфиге (обновлений нет) | `tools/` |
| `--wf-tcp-out=...%GameFilterTCP%` (списки игровых портов) | `filter_ports` поддерживает диапазоны | — |
