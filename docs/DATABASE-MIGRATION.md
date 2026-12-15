# Резервные копии и переход с SQLite на PostgreSQL

Процедура рассчитана на один экземпляр MCP Bridge с [Compose](../compose.yaml) и схему версии 2. [Утилита переноса](../tools/db-transfer/main.go) копирует настройки, аккаунты, записи и билеты с исходными идентификаторами и сроками. В очереди сохраняются время готовности и начало эпизода недоступности. Шифротексты, в том числе настройки каналов и журнал отладки, копируются как есть. Для чтения этих значений приложению понадобится прежний `ENCRYPTION_KEY`.

Если источник содержит внутренний реестр входящего OAuth DCR, в PostgreSQL сохраняются включённые issuer, выданные ID клиентов, точные URI перенаправления, возможность обновления токенов, время регистрации и первого обмена. При прежнем ключе, публичном адресе и ресурсе сохраняют силу действующие токены этих клиентов. Источник версии 2 без реестра переносится с пустым реестром. При наличии только части таблиц реестра перенос завершается ошибкой.

Команды выполняются из корня репозитория в PowerShell 7 с Docker. Подготовьте отдельную пустую БД PostgreSQL с правами создания таблиц для пользователя приложения. Для PostgreSQL 18 используется образ `postgres:18-alpine`. Если сервер другой версии, подставьте соответствующий образ клиента. Запускайте команды с теми же Compose-файлами и именем проекта, что и исходный экземпляр, чтобы сохранить его том `state`.

Утилита проверяет `bridge_config.schema` источника и принимает версию `2`. Если источник версии `1`, сохраните исходную копию по инструкции ниже и обновите MCP Bridge штатным запуском текущей версии с SQLite и прежним ключом. При запуске приложение обновит схему. После проверки обновлённого экземпляра остановите его и сделайте новый архив. Для переноса используйте этот новый архив версии `2`.

## Подготовка

1. Сохраните исходный `.env` и оригинальный ключ в защищённом хранилище, отдельно от архивов БД. Для существующих ссылок и OAuth сохраните публичный адрес приложения.
2. Создайте за пределами репозитория защищённый файл `migration.env`, доступный только оператору. Укажите значения без кавычек. `PGDATABASE` и `MIGRATION_POSTGRES_DSN` должны указывать на одну целевую БД. Если имя SQLite отличается от `bridge.db`, замените его в пути `/snapshot/bridge.db`. Утилита читает распакованную копию тома из `/snapshot`.

```dotenv
MIGRATION_SQLITE_PATH=/snapshot/bridge.db
MIGRATION_POSTGRES_DSN=postgres://bridge:<password>@postgres.example:5432/bridge?sslmode=verify-full&sslrootcert=/pg-trust/root.crt
PGDATABASE=postgres://bridge:<password>@postgres.example:5432/bridge?sslmode=verify-full&sslrootcert=/pg-trust/root.crt
ENCRYPTION_KEY=<исходное значение>
```

Адрес из DSN должен быть доступен из сети контейнера `bridge` и совпадать с именем в сертификате PostgreSQL. Для обычного Compose это сеть `<имя проекта>_default`. Если PostgreSQL запущен в Docker, подключите его к этой сети и используйте его сетевое имя в DSN. Используйте ту же сеть для временных контейнеров ниже. Сохраните доверенный CA PostgreSQL в PEM-файле `postgres-ca.crt`. Контейнеры получат его по указанному в DSN пути. Закройте доступ пользователей и клиентов на время переноса и начальной проверки. [Проверка сертификата PostgreSQL](https://www.postgresql.org/docs/18/libpq-ssl.html#LIBPQ-SSL-CERTIFICATES)

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$Repo = (Get-Location).Path
$Backup = Join-Path $env:USERPROFILE "mcp-bridge-backup-$(Get-Date -Format yyyyMMdd-HHmmss)"
$DbEnv = Join-Path $env:USERPROFILE 'migration.env'
$DbCA = Join-Path $env:USERPROFILE 'postgres-ca.crt'
$PgTrust = "type=bind,source=$DbCA,target=/pg-trust/root.crt,readonly"
$DbNetwork = '<имя Docker-сети с доступом к PostgreSQL>'
$PgImage = 'postgres:18-alpine'
$SnapshotVolume = "mcp-bridge-transfer-$(Get-Date -Format yyyyMMddHHmmss)"
New-Item -ItemType Directory -Path $Backup
docker compose stop bridge
$BridgeContainer = docker compose ps --all --quiet bridge
if (!$BridgeContainer) { throw 'Контейнер bridge отсутствует' }
docker network inspect $DbNetwork --format '{{.Name}}'
```

На время резервного копирования и переноса оставьте исходный контейнер остановленным. Его том `/state` содержит SQLite и возможные дополнительные файлы журнала.

## Резервные копии

```powershell
docker run --rm --volumes-from "${BridgeContainer}:ro" --mount "type=bind,source=$Backup,target=/backup" $PgImage tar -C /state -czf /backup/sqlite-state.tar.gz .
docker run --rm --network $DbNetwork --env-file $DbEnv --mount $PgTrust --mount "type=bind,source=$Backup,target=/backup" $PgImage sh -c 'pg_dump --dbname "$PGDATABASE" --format=custom --file=/backup/postgres.dump'

docker run --rm --mount "type=bind,source=$Backup,target=/backup,readonly" $PgImage tar -tzf /backup/sqlite-state.tar.gz
docker run --rm --mount "type=bind,source=$Backup,target=/backup,readonly" $PgImage pg_restore --list /backup/postgres.dump
```

Для последующих копий SQLite повторяйте создание архива остановленного тома. Для PostgreSQL повторяйте `pg_dump` и `pg_restore --list` с параметрами действующей БД и новым каталогом копии. Для проверки восстановления SQLite создайте отдельный том и распакуйте архив, как показано в разделе «Перенос». В отдельном Compose-проекте укажите прежний ключ, `DATABASE_DRIVER=sqlite`, исходный путь к файлу в `/state` и отдельные порт и `PUBLIC_BASE_URL`. Для этого проверочного проекта ограничьте исходящий доступ к рабочим upstream и каналам уведомлений.

Чтобы подключить распакованный том, используйте дополнительный Compose-файл, в котором `state` ссылается на созданный том. Подставьте имя тома из `$SnapshotVolume`.

```yaml
volumes:
  state:
    name: <имя распакованного тома>
    external: true
```

Передайте оба Compose-файла и настройки отдельного экземпляра при запуске. Проверьте готовность и вход. Для аварийного восстановления рабочего экземпляра повторно распакуйте архив в другой том и подключите его аналогичным переопределением с рабочим Compose-проектом и исходными настройками.

Для проверки восстановления PostgreSQL подготовьте отдельную пустую БД и укажите её DSN в `PGDATABASE` отдельного файла окружения `$RestoreEnv` с тем же `sslrootcert`. Если у сервера другой CA, укажите его локальный PEM-файл в `$PgTrust`. Используйте роль приложения с правом создать таблицы. Для восстановления данных после переноса выгружайте уже заполненную PostgreSQL. Эта команда восстанавливает архив одной транзакцией.

```powershell
$RestoreEnv = Join-Path $env:USERPROFILE 'restore.env'
docker run --rm --network $DbNetwork --env-file $RestoreEnv --mount $PgTrust --mount "type=bind,source=$Backup,target=/backup,readonly" $PgImage sh -c 'pg_restore --exit-on-error --single-transaction --dbname "$PGDATABASE" /backup/postgres.dump'
```

## Перенос

Распакуйте копию SQLite в отдельный том. Исходный том остаётся доступным для возврата. Утилита открывает файл БД только для чтения. Каталог распакованной копии допускает запись, чтобы SQLite мог создать служебные файлы WAL, если их нет после штатной остановки. [Чтение SQLite в режиме WAL](https://www.sqlite.org/wal.html#read_only_databases)

```powershell
docker volume create $SnapshotVolume
docker run --rm --mount "type=bind,source=$Backup,target=/backup,readonly" --mount "type=volume,source=$SnapshotVolume,target=/snapshot" $PgImage tar -C /snapshot -xzf /backup/sqlite-state.tar.gz

$TransferMounts = @(
  '--mount', "type=bind,source=$Repo,target=/src,readonly",
  '--mount', "type=volume,source=$SnapshotVolume,target=/snapshot",
  '--mount', $PgTrust,
  '-v', 'mcp-bridge-gomod:/go/pkg/mod',
  '-v', 'mcp-bridge-gocache:/root/.cache/go-build'
)
docker run --rm --network $DbNetwork --env-file $DbEnv @TransferMounts -w /src golang:1.27.4 go run -mod=readonly ./tools/db-transfer
```

Утилита открывает SQLite в режиме чтения и проверяет версию схемы. Она копирует данные в одной транзакции PostgreSQL и выводит только числа строк после сверки и подтверждения фиксации. Если в целевых таблицах уже есть данные MCP Bridge, включая запись о включённом issuer DCR, утилита завершится с ошибкой. При ошибке до фиксации откатываются и строки, и созданные утилитой таблицы. После устранения причины можно повторить команду. Если утилита сообщила, что подтверждение фиксации получить не удалось, проверьте наличие схемы и данных в целевой БД перед повтором. `ENCRYPTION_KEY` проверяется по формату. Чтение существующего секрета после переключения подтверждает соответствие ключа.

Таблица служебных попыток переносится вместе со снимком. При запуске PostgreSQL экземпляр штатно очищает отметки прерванных попыток предыдущего процесса.

## Переключение и проверка

Установите в `.env` `DATABASE_DRIVER=postgres` и `DATABASE_DSN`, равный целевому DSN. Используйте исходный `ENCRYPTION_KEY` и прежний `PUBLIC_BASE_URL`. Добавьте `PG_CA_FILE` с абсолютным путём к тому же PEM-файлу, доступному контейнеру для чтения. Сохраните этот Compose-файл как `compose.postgres.yaml` и используйте его при запуске на PostgreSQL.

```yaml
services:
  bridge:
    volumes:
      - type: bind
        source: ${PG_CA_FILE:?Укажите путь к CA PostgreSQL}
        target: /pg-trust/root.crt
        read_only: true
```

```powershell
docker compose -f compose.yaml -f compose.postgres.yaml up -d --build --force-recreate bridge
```

Проверьте `/readyz`, вход прежнего аккаунта, его роль, подключения, повторный просмотр ранее выпущенного токена и доступ через существующую MCP-ссылку. Сверьте инструменты, доступные по её правам. Затем верните трафик. Храните архивы и ключ защищённо. Временный том содержит дополнительную копию SQLite. После подтверждения результата его можно удалить командой `docker volume rm $SnapshotVolume`.

## Возврат к SQLite

Пока экземпляр с PostgreSQL ещё не запущен, верните исходный `.env` и выполните `docker compose up -d --force-recreate bridge` с исходными Compose-файлами. Исходный том остаётся подключённым через Compose. После запуска на PostgreSQL возможны новые записи и исходящие уведомления даже при закрытом внешнем доступе. Возврат к исходному SQLite может повторить отправки из его очереди. Перед возвратом остановите `bridge`, сохраните копию PostgreSQL и отдельно согласуйте новые записи и уже выполненные отправки. Перенос PostgreSQL → SQLite и объединение изменений между базами требуют отдельной процедуры.
