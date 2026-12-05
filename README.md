# RawVeil

RawVeil — обход DPI-блокировок провайдера для Linux без VPN и без
прокси-сервера. Он перехватывает первые пакеты соединения через
nftables/NFQUEUE и отправляет их в изменённом виде (дробление TLS
ClientHello, fake-пакеты, QUIC-трюки), поэтому провайдер перестаёт
узнавать протокол, а трафик продолжает идти с вашего обычного IP.

Проект рассчитан на обычного пользователя: устанавливается одной командой,
работает как systemd-сервис и не требует ручной настройки — в комплекте
уже лежит проверенный пресет `etc/presets/best.conf`.

Подробнее о внутренностях: [docs/how-it-works.md](docs/how-it-works.md).

## Требования

- Linux с systemd (сейчас установка поддерживает только systemd).
- nftables (`nft`) и поддержка NFQUEUE в ядре.
- libnetfilter_queue, libnfnetlink, libmnl (для сборки нужны dev-пакеты).
- Компилятор и `make`, если ставите из исходников (сборка идёт на месте).
- Права root для установки и запуска сервиса.

## Установка

Вариант через `git`:

```sh
git clone https://github.com/MrazOwner/RawVeil-zapret-linux.git
cd RawVeil-zapret-linux
sudo ./install.sh install
```

Вариант через архив:

```sh
curl -L -o rawveil.tar.gz \
  https://github.com/MrazOwner/RawVeil-zapret-linux/archive/refs/heads/main.tar.gz
tar xzf rawveil.tar.gz
cd RawVeil-zapret-linux-main
sudo ./install.sh install
```

`install` собирает программу, кладёт бинарь/helper/юнит systemd, копирует
конфиг, списки и блобы в `/etc/rawveil`. Установка **не запускает и не включает**
сервис автоматически — это безопасный дефолт. Если конфиг уже существует,
он сохраняется в бэкап и не перезаписывается.

Если нужен автозапуск после перезагрузки:

```sh
sudo systemctl enable rawveil-host
```

## Запуск и остановка

```sh
sudo systemctl start rawveil-host     # запустить
sudo systemctl status rawveil-host    # состояние
sudo systemctl restart rawveil-host   # перезапустить
sudo systemctl stop rawveil-host      # остановить
```

Логи:

```sh
sudo journalctl -u rawveil-host -f
```

Запускать/останавливать можно и через установщик:
`sudo ./install.sh start|stop|restart|status`.

## Если что-то не работает

1. Посмотрите статус: `sudo systemctl status rawveil-host`.
2. Посмотрите логи: `sudo journalctl -u rawveil-host -n 100 --no-pager`.
3. Проверьте, что таблица nftables установлена:
   `sudo nft list table inet rawveil`.
4. Перезапустите сервис: `sudo systemctl restart rawveil-host`.
5. Выключите другие VPN/обходчики/DPI-инструменты, которые могут мешать
   (другой nftables/iptables, собственные DNS-прокси, корпоративные клиенты).
6. Проверьте DNS: если провайдер подменяет DNS, включите в системе
   DoH/DoT-резолвер (RawVeil не меняет системный DNS).
7. Сайт всё равно недоступен? Возможно, блокировка идёт по IP, а не по
   содержимому — такой случай RawVeil не обходит.

Диагностика в режиме подробного лога:

```sh
sudo journalctl -u rawveil-host -f
```

## Удаление и сброс

Удалить сервис, бинарь и конфиг, вернув сохранённый конфиг (если он был):

```sh
sudo ./install.sh uninstall
```

Списки `/etc/rawveil/lists`, блобы `/etc/rawveil/blobs` и бэкапы в
`/var/lib/rawveil/backups` при этом остаются.

Полный сброс с очисткой runtime-состояния и бэкапов (необратимо):

```sh
sudo ./install.sh reset --yes
```

`reset` **не меняет системный DNS** и не трогает настройки резолвера.
Без `--yes` команда откажется работать и покажет предупреждение.

## Сборка из исходников (по желанию)

```sh
make -j"$(nproc)"
make test
```

Проверить работу без установки в систему (запуск на переднем плане):

```sh
sudo ./build/rawveil on --foreground --config etc/presets/best.conf
```

Остановить такой запуск: `Ctrl+C`.

## Что дальше

- Внутреннее устройство и карта файлов: [docs/how-it-works.md](docs/how-it-works.md).
- Справочник по конфигам, профилям и флагам: [docs/configuration.md](docs/configuration.md).
- Если хочется поэкспериментировать со стратегиями, пресеты лежат в
  `etc/presets/`, но для повседневного использования они не нужны.
