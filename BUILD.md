# Разработка Red Shield Bridge

Для установки на колонку достаточно одного ZIP из [выпусков](https://github.com/xSquirell/yajarvis-red-bridge/releases) и [инструкции](README.md#установка). Ниже описана сборка из исходников.

## Откуда взят код

- [newfpv/YaJarvis, ревизия 3935462](https://github.com/newfpv/YaJarvis/tree/39354622904e103f2ba87820be292470f0109ea9/jarvis) содержит исходные `plugin-sdk`, `modules/vpn` и `vendor/reality-tls`. Та же ревизия указана в зависимостях [newfpv/yajarvis-plugin-vpn v0.3.9](https://github.com/newfpv/yajarvis-plugin-vpn/tree/69febe5d069dcbb83c8ddfb78b1b74fc9a0f2d3d). Лицензия MIT и уведомления сохранены.
- Новый процесс `app/src/main.rs` использует обмен сообщениями SDK по stdin/stdout с API 1. Внешний процесс Xray для работы на колонке не нужен.
- Новый модуль `modules/vpn/src/grpc.rs` отвечает за путь gRPC, кадры Hunk и MultiHunk, передачу по HTTP/2 и тесты. Схема сверена с [Xray-core](https://github.com/XTLS/Xray-core/tree/v26.12.22/transport/internet/grpc). Для одного запроса SOCKS5 открывается один туннель. Лимит входящего сообщения равен 1 МиБ.
- `modules/vpn/src/local_bridge.rs` запускает локальный сервер, проверяет настройки и показывает только обезличенный статус. Файлы `config.rs`, `transport.rs` и `lib.rs` дополнены для gRPC. В исходном тесте XHTTP цикл с немедленным завершением заменён на проверку первого события. Реализация REALITY и TLS-библиотека сохранены без изменений.
- Ключи и пароли не входят в пакет. Тесты создают временную конфигурацию внутри локального каталога, который удаляется по окончании. В стенде нет обращения к действующей подписке.

В репозитории есть код библиотеки `vendor/reality-tls` из указанной ревизии. Её собственные тестовые сертификаты и ключи из `src/testdata` исключены. Эта библиотека подключена как зависимость и не входит в набор тестов рабочего пространства. Для запуска её отдельных тестов используйте полное дерево исходной ревизии. Лицензии зависимостей приведены в [NOTICES.txt](NOTICES.txt) и [RUNTIME-NOTICES.txt](RUNTIME-NOTICES.txt).

## Сборка

Используется Linux x86-64 с Python 3.11 или новее, Rust 1.100.1, Zig 0.14.1 и стандартными `unzip` и `sha256sum`. Установите Zig в `PATH`. Контрольные суммы инструментов и точные шаги для чистой Ubuntu есть в [сценарии GitHub Actions](.github/workflows/build.yml). Первый запуск Cargo загружает зависимости из реестра по `Cargo.lock`.

```bash
rustup toolchain install 1.100.1 --profile minimal --target aarch64-unknown-linux-musl --target armv7-unknown-linux-musleabihf
export RUSTUP_TOOLCHAIN=1.100.1
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER="$CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER"
chmod +x build.sh tools/zig-*
cargo test --locked --workspace
./build.sh arm64
./build.sh armv7
(cd dist && sha256sum jarvis-plugin-arm64.zip jarvis-plugin-armv7.zip > SHA256SUMS.txt && sha256sum -c SHA256SUMS.txt)
```

Можно выполнить только одну команду сборки и проверить соответствующий архив. `tools/package.py` подставляет архитектуру в шаблон `plugin.json`, сверяет версию с `app/Cargo.toml`, проверяет архитектуру ELF, отсутствие динамического загрузчика, права доступа, состав и целостность ZIP. Получившиеся архивы находятся в `dist/`. Контрольные суммы конкретного выпуска относятся к файлам, опубликованным в нём. Иная среда сборки может дать другие байты.

## Проверка готовых ZIP

[Результаты проверки версии 0.1.1](docs/TESTING.md)

Освободите локальный порт 17883. Установите OpenSSL, QEMU user-mode и Xray 26.12.22 для компьютера, на котором выполняются тесты. Xray используется только на стенде. Сценарий запускает тестовый сервер и эхо-службу на компьютере, имитирует вызовы YaJarvis и создаёт одноразовые настройки. Никаких данных своей учётной записи передавать не нужно.

```bash
check_dir="$(mktemp -d)"
unzip -q dist/jarvis-plugin-arm64.zip -d "$check_dir/arm64"
unzip -q dist/jarvis-plugin-armv7.zip -d "$check_dir/armv7"
python3 tests/loopback.py "$check_dir/arm64/plugin" --emulator "$(command -v qemu-aarch64)" --xray "$(command -v xray)"
python3 tests/loopback.py "$check_dir/armv7/plugin" --emulator "$(command -v qemu-arm)" --xray "$(command -v xray)"
```

Запускайте проверки последовательно. Обе используют один локальный порт. Дополнительный аргумент `--stock` принимает путь к файлу `plugin` из [официального VPN 0.3.9](https://github.com/newfpv/yajarvis-plugin-vpn/releases/tag/v0.3.9) той же архитектуры. В этом режиме тест отправляет запросы через оба процесса. GitHub Actions проверяет SHA-256 штатного плагина перед запуском. Он не включён в архивы моста.

Аргумент `--service` меняет тестовое имя службы, в том числе на пустую строку. Для проверки на архитектуре компьютера можно собрать `cargo build --locked -p red-bridge` и передать `target/debug/red-bridge` вместо ARM-файла, опустив `--emulator`.

Тесты охватывают локальную аутентификацию, применение настроек, отказы при ошибках, обмен через gRPC и параллельные соединения. Они не воспроизводят панель YaJarvis, прошивку, память и скорость физической колонки или доступность конкретного поставщика.

## Выпуск

Синхронизируйте версии в `plugin.json`, `app/Cargo.toml` и `Cargo.lock`. Обновите журнал изменений, текст выпуска и, если нужно, уведомления о лицензиях. Сценарий проверяет изменения в pull request и основной ветке. Публикация доступна только в основном репозитории после успешных тестов. Её запускает коммит в `main` с заголовком `Release vX.Y.Z`, тег `vX.Y.Z` или ручной запуск из `main` с параметром `publish`. Оба архива переносятся в выпуск из проверенного задания без повторной сборки.
