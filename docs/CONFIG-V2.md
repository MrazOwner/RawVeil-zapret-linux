# Пайплайны в конфигах

## Зачем

Один профиль = одна стратегия. Иногда на один и тот же пакет нужно применить
несколько операций подряд (сначала серия фейков, затем разрез). Цепочки
`next_on_fail` переключают стратегию МЕЖДУ попытками соединения, а не
комбинируют операции в одном проходе.

Пайплайн — именованный список шагов; шаг ссылается на обычный профиль.

## Синтаксис

```ini
[profile.fake_zero]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = fake
fake_blob = zero4
fake_count = 6
fake_ttl = 4

[profile.split_mid]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = multisplit
split_sni = midsld
segments = 3
seqovl = 600

[pipeline.web]
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = ../lists/broad.txt
step1 = fake_zero
step2 = split_mid
```

Правила:

* `[pipeline.NAME]` принимает те же ключи матчинга, что профиль
  (`filter_proto`, `filter_ports`, `filter_l7`, `filter_sni`,
  `filter_sni_exclude`, `lists`, `ip_lists`);
* шаги нумеруются: `step1` … `stepN` (до `RV_MAX_STEPS`);
* шаг обязан ссылаться на существующий профиль;
* вложенность запрещена;
* конфиги без `[pipeline.*]` работают как раньше — формат обратно совместим.

## Статус

Готово: парсинг секций, валидация (неизвестный шаг, вложенность, лимит шагов),
лог `config: pipeline '<name>' has N step(s)`, тесты в `tests/route_test.c`.

Дальше: исполнение шагов по порядку на одном пакете в движке; затем
автогенерация пайплайнов из замеров и подбор порядка эволюцией.
