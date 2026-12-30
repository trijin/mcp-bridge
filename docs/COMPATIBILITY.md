# Совместимость MCP

Первый прогон 28 ноября 2026 года использовал MCP Bridge, собранный в Docker из коммита `f00f54a4e983f19c6aaabf74ba84b96e968f9bb9`. Внешний клиент — CLI MCP Inspector 2.17.0 на Node.js 26.13.0. Для каждого сценария использован отдельный одноразовый экземпляр Bridge с SQLite. Порт на хосте не публиковался. [Журнал T012a](tasks/T012a.md), [пакет MCP Inspector](https://www.npmjs.com/package/@modelcontextprotocol/inspector/v/2.17.0), [руководство CLI](https://github.com/modelcontextprotocol/inspector/blob/main/clients/cli/README.md).

| Клиент → Bridge | Bridge → upstream | Авторизация | Что проверено |
| --- | --- | --- | --- |
| Inspector, Streamable HTTP (`legacy`) | Публичный DeepWiki, Streamable HTTP `/mcp` | Ручной Bearer → без авторизации | Каталог обновился из кабинета. `tools/list` вернул только выбранный инструмент. `tools/call` для `read_wiki_structure` с публичным репозиторием `modelcontextprotocol/go-sdk` вернул непустой успешный результат. Запрос к Bridge без токена получил HTTP 401. |
| Inspector, HTTP+SSE (`legacy`) | Сохранённый каталог публичного DeepWiki `/mcp` | Ручной Bearer → без авторизации | `tools/list` по HTTP+SSE вернул тот же разрешённый инструмент. Вызов по этому входящему транспорту в живом сценарии не проверялся. |
| Inspector, Streamable HTTP (`modern`, 2026-07-28), до T012a1 | Сохранённые каталоги DeepWiki `/mcp` и локального Everything HTTP+SSE | Ручной Bearer → без авторизации | `tools/list` завершился ошибкой валидации у клиента. На Everything воспроизведено отсутствие обязательных полей `ttlMs` и `cacheScope` в ответе `tools/list`. [Спецификация MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#listing-tools), [руководство TypeScript SDK](https://ts.sdk.modelcontextprotocol.io/v2/migration/support-2026-07-28#cache-fields-and-cache-hints). |
| — | Публичный DeepWiki, HTTP+SSE `/sse` | Без авторизации upstream | Обновление каталога через Bridge завершилось ошибкой. Прямое подключение Inspector к тому же адресу получило HTTP 410. Живой сценарий через этот адрес подтвердить не удалось. [Документация DeepWiki](https://docs.devin.ai/work-with-devin/deepwiki-mcp.md). |
| Inspector, Streamable HTTP (`legacy`) | Локальный эталонный Everything 2.3.1, HTTP+SSE | Ручной Bearer → без авторизации | Каталог обновился, `tools/list` показал только `echo`, `tools/call` вернул непустой успешный результат. Запрос без токена получил HTTP 401. Прямой Inspector по HTTP+SSE увидел 17 инструментов. [Релиз Everything](https://github.com/modelcontextprotocol/servers/releases), [инструкция сервера](https://github.com/modelcontextprotocol/servers/tree/main/src/everything#running-as-an-installed-package). |
| Inspector, HTTP+SSE (`legacy`) | Сохранённый каталог локального Everything 2.3.1, HTTP+SSE | Ручной Bearer → без авторизации | `tools/list` вернул тот же разрешённый `echo`. |

Версия DeepWiki не зафиксирована, это наблюдение за публичным сервисом на дату проверки. В живом прогоне отдельно не записывались версии, согласованные при рукопожатии `legacy`. Проверка ограничена указанными входящим Bearer-доступом и upstream без авторизации. OAuth, индивидуальные ссылки, ресурсы, промпты и расширения в этом прогоне не проверялись.

## Повторная проверка после T012a1

28 ноября 2026 года Inspector 2.17.0 в режиме `modern` по Streamable HTTP подключился к чистой сборке с T012a1 и получил только разрешённый `echo` локального Everything 2.3.1 по HTTP+SSE. Вызов `echo` завершился успешно. Запрос без Bearer получил HTTP 401. В режиме `legacy` Inspector получил тот же разрешённый инструмент. Тест на уровне HTTP подтвердил `ttlMs: 0`, `cacheScope: "private"` и отсутствие этих полей в ответе MCP 2025-11-25. Повторный прогон использовал локальный upstream. [Журнал T012a1](tasks/T012a1.md), [спецификация кэширования](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching).

## Входящий OAuth с зарегистрированным клиентом

30 ноября 2026 года MCP Inspector CLI 2.17.0 подключился к общему `/mcp` Bridge `e241287` по Streamable HTTP 2026-07-28. Inspector прочитал оба документа discovery, провёл авторизацию публичного клиента с PKCE S256 и получил токены после входа и согласия в Chromium. Upstream — локальный Everything 2.4.0 по HTTP+SSE без авторизации. `tools/list` вернул один разрешённый инструмент `echo`. После ротации токенов Inspector вызвал `echo` новым access token. Прямой тестовый запрос к скрытому `get-sum` получил ошибку JSON-RPC `-32602`. После отзыва доступа в кабинете Bridge отклонил вызов `echo` с тем же обновлённым access token и вернул HTTP 401. [Журнал проверки T007d3a](tasks/T007d3a.md).

30 ноября 2026 года тот же Inspector подключился по Streamable HTTP 2026-07-28 к защищённой индивидуальной ссылке Bridge `006604d` с локальным Everything 2.4.0 по HTTP+SSE. Проверены discovery точной ссылки, PKCE и согласие владельца с действующими правами ссылки. Чужой аккаунт получил `access_denied`. Inspector увидел и вызвал только `echo`, обновив токены с тем же resource. После снятия разрешения и после отключения ссылки Bridge отклонил вызов с тем же bearer. [Журнал проверки T007d3c](tasks/T007d3c.md).

1 декабря 2026 года Inspector CLI 2.17.0 с `--client-metadata-url` прошёл входящий CIMD для точного операторского закрепления на общем `/mcp` и защищённой ссылке Bridge `c10aace`. При пустом статическом каталоге проверены discovery, PKCE, согласие, точный resource, вызов разрешённого `echo` и refresh. После отзыва закрепления Bridge отклонил оба bearer, использованные Inspector после refresh. Профиль проверен локально с Everything 2.4.0 по HTTP+SSE и Streamable HTTP 2026-07-28 на входе. [Журнал T007d4b3](tasks/T007d4b3.md).

7 декабря 2026 года синтетическая фикстура с полями публичного документа ChatGPT проверила операторские `cimd-preflight`, `cimd-approve`, `cimd-recheck` и discovery с публичным методом `none`. Совместимость живого ChatGPT и более широкие профили CIMD остаются открытыми. [Проверка T007d4c1](tasks/T007d4c1.md), [открытые вопросы Q005 и Q012](QUESTIONS.md).

## Входящий OAuth с динамической регистрацией

| Проверка | Что подтверждено |
| --- | --- |
| Синтетический HTTP-клиент и Go MCP SDK v1.9.0, входящий Streamable HTTP 2025-11-25, SQLite и PostgreSQL 16 | Discovery общего `/mcp` и защищённой ссылки. Для защищённой ссылки проверены DCR, вход, согласие, обмен кода с PKCE S256, обновление токенов и `tools/list`. После отзыва регистрации следующий `tools/list` в открытом сеансе отклонён. Для Streamable HTTP инструмент upstream не требуется. |
| Go MCP SDK v1.9.0 и синтетический HTTPS-клиент, входящий Streamable HTTP 2025-11-25, SQLite и PostgreSQL 16 | Один DCR ID использован для отдельных OAuth-выдач общего `/mcp` и защищённой ссылки. Владелец выбрал инструмент для общего адреса в форме согласия. Каждый bearer получил свой каталог и смог вызвать только свой инструмент. При подстановке bearer на другой адрес Bridge вернул HTTP 401. Отзыв общего доступа в кабинете сохранил доступ по ссылке. После нового согласия для `/mcp` отзыв регистрации закрыл оба OAuth-доступа. [T007d5e4](tasks/T007d5e4.md). |
| Синтетический HTTPS-клиент, входящий HTTP+SSE с согласованными версиями 2024-11-05 и 2025-11-25, SQLite и PostgreSQL 16 | Bearer после обновления токенов открывает GET-поток защищённой ссылки. На POST-адрес из события `endpoint` отправлены `initialize`, `tools/list` и `tools/call`. Ответы получены в том же потоке. Разрешённый ссылкой инструмент обработал вызов на локальном upstream Streamable HTTP. GET общего `/mcp` с этим bearer и следующий POST каждого открытого сеанса после отзыва регистрации получают HTTP 401. [T007d5e2](tasks/T007d5e2.md). |
| Синтетический HTTPS-клиент, входящий Streamable HTTP 2026-07-28, SQLite и PostgreSQL 16 | На защищённой ссылке независимые POST без ID сессии выполнили `server/discover`, `tools/list` и `tools/call` с bearer после обновления токенов. Разрешённый вызов обработал локальный upstream. Вызов после снятия права получил HTTP 400 и JSON-RPC `-32602`. Вызов на общем `/mcp` с bearer ссылки и вызов после отзыва регистрации получили HTTP 401. Все три отклонённых вызова остановлены до upstream. [T007d5e3](tasks/T007d5e3.md). |
| Синтетический HTTPS-клиент админки, SQLite и PostgreSQL 16 | Режим выключен по умолчанию, включается отдельно. Проверены CSRF, точный HTTPS issuer, подтверждение массового отзыва, отзыв регистрации прежнего issuer и пустой реестр после повторного включения. |
| Перенос SQLite → PostgreSQL 16 | Сохранены ID, точные URI, время регистрации, состояние первого использования и привязки. Прежний bearer принят, прежний refresh обновил токены при исходных ключе, issuer и ресурсе. |

При согласовании версии 2025-11-25 Bridge сохранил формат GET и POST наследуемого HTTP+SSE. Это режим обратной совместимости Bridge. [HTTP+SSE в 2024-11-05](https://modelcontextprotocol.io/specification/2024-11-05/basic/transports#http-with-sse), [обратная совместимость в 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#backwards-compatibility).

MCP 2026-07-28 объявляет DCR устаревшим и допускает его для обратной совместимости. Проверки DCR с ChatGPT и MCP Inspector остаются в T007d5e. В Q005 остаются целевые профили клиента, включая loopback callback с портом, который выбирает ОС. Политика включения и сроков хранения обсуждается в Q020. [DCR в MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration#dynamic-client-registration), [инструкция подключения](RUNNING.md#входящий-oauth-с-динамической-регистрацией).

## Сетевой отказ и восстановление каталога в кабинете

30 ноября 2026 года чистая production-сборка Bridge `42fc85e` с SQLite показала причину сетевого отказа для локального синтетического upstream. После разрешения его IP каталог обновился. Фоновая проба обнаружила недоступность, а следующее полное ручное обновление сняло отметку и показало оба инструмента нового каталога. Клиент использовал общий `/mcp` с ручным Bearer-токеном. На обеих сторонах согласован Streamable HTTP 2025-11-25, upstream работал без авторизации. Запрос без токена получил HTTP 401, запросы с токеном перечислили оба инструмента и успешно вызвали один из них. [Журнал T015a](tasks/T015a.md).

Отдельный штатный Docker smoke на production-сборке `75dd16e` с PostgreSQL 18.6 проверил ручной Bearer-токен и защищённую ссылку. Клиент запросил Streamable HTTP MCP 2025-11-25, локальный upstream использовал Streamable HTTP без авторизации. Прогон подтвердил вызов разрешённого инструмента и сохранение отзыва ссылки после пересоздания Bridge. [Журнал T015c](tasks/T015c.md).

## Формы в вызовах инструментов

В T005d2a клиенты и локальные серверы Go MCP SDK 1.8.0 проверили form elicitation в `tools/call` через Streamable HTTP 2026-07-28 на обеих сторонах. Проверены объявление возможности клиентом, принятие и отклонение формы, точное числовое значение и одноразовое продолжение. Сочетания с legacy-клиентом или legacy-upstream проверены для обычного вызова инструмента. [T005d2a](tasks/T005d2a.md), [спецификация MRTR](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr).

В T005d2d клиент Go MCP SDK 1.8.0 использовал Streamable HTTP 2026-07-28 с поддержкой форм и ручным Bearer. Локальная HTTP+SSE-фикстура согласовала MCP 2025-11-25 и отправила одну форму со строковым ID. После второго клиентского POST фикстура получила точный ответ на исходный ID в той же SSE-сессии, а клиент получил итог единственного `tools/call`. Прогоны Inspector выше охватывают обычные инструменты. [Схемы обмена](PROTOCOL-ADAPTATION.md), [проверки T005d2d](tasks/T005d2d.md).

## Дополнение аргументов

Фикстуры Go MCP SDK 1.8.0 проверили `ref/prompt` и `ref/resource` на каждом из перечисленных сочетаний. Результат HTTP+SSE приходит в GET-потоке, открытом для соответствующего POST. Входящие сессии 2024-11-05 используют явный вызов метода с основными параметрами. Входящие сессии 2025-11-25 объявляют `completions` и поддерживают контекст аргументов. Сторонние клиенты и внешние провайдеры в этих прогонах не участвовали. [Входящий HTTP+SSE](tasks/T005d4c2.md).

| Клиент → Bridge | Bridge → внешний MCP | Проверено |
| --- | --- | --- |
| HTTP+SSE 2024-11-05 и 2025-11-25 | Streamable HTTP 2026-07-28 | Оба вида дополнения |
| HTTP+SSE 2024-11-05 и 2025-11-25 | Streamable HTTP 2025-11-25 | Оба вида дополнения |
| HTTP+SSE 2024-11-05 и 2025-11-25 | HTTP+SSE 2025-11-25 | Оба вида дополнения |

## Изменения каталога инструментов

В T005d3b HTTP-фикстуры проверили входящий Streamable HTTP 2026-07-28 с ручными Bearer-токенами, OAuth и индивидуальными ссылками. `server/discover` объявляет `tools.listChanged`. Подтверждение и уведомления идут по SSE ответа на `subscriptions/listen`, а новый список клиент получает отдельным POST `tools/list`. Записанный каталог менялся через Core с SQLite и PostgreSQL. Отдельные тесты с SQLite проверили полное и неполное обновление каталога при открытой подписке для локальных upstream Streamable HTTP и HTTP+SSE. [T005d3b](tasks/T005d3b.md).

В T005d3c сырой HTTP-клиент и клиент Go MCP SDK v1.8.0 проверили отдельный GET SSE для согласованного Streamable HTTP 2025-11-25. Core с SQLite и PostgreSQL проверил доставку по действующей политике ручного токена и защищённой ссылки, изменение политики и закрытие обоих потоков при отзыве токена. Совместимость уведомлений 2025-11-25 с OAuth и другими клиентами отдельно не проверялась. [T005d3c](tasks/T005d3c.md).

В T005d3d сырой HTTP-клиент проверил 2024-11-05 и 2025-11-25 по HTTP+SSE, а клиент Go MCP SDK v1.8.0 проверил HTTP+SSE 2024-11-05. Уведомления и ответы на POST идут по GET одной сессии. Отдельные проверки с SQLite и PostgreSQL выполнялись с ручным токеном, защищённой ссылкой и другим аккаунтом. OAuth и другие клиенты отдельно не проверялись. [T005d3d](tasks/T005d3d.md).

## Изменения списка промптов

Streamable HTTP 2026-07-28 объявляет `prompts.listChanged`. Событие `notifications/prompts/list_changed` идёт в SSE ответа на `subscriptions/listen` после согласования `promptsListChanged`. Рядом можно согласовать уведомления инструментов. Для промптов используются результаты общих проверок живых списков с отдельной проекцией прав каждого потока. [Провод и проверки](tasks/T005d3f3b.md).

## Изменения списков ресурсов

Streamable HTTP 2026-07-28 объявляет `resources.listChanged`. Клиент согласует `resourcesListChanged`; событие `notifications/resources/list_changed` означает, что пора перечитать `resources/list` и `resources/templates/list`. Синтетические проверки Bridge охватывают локальные upstream Streamable HTTP 2026-07-28 и HTTP+SSE 2025-11-25, ручные Bearer-токены, общий и ресурсный фильтры, SQLite и PostgreSQL. [T005d3g3](tasks/T005d3g3.md).

Входящий Streamable HTTP 2025-11-25 передаёт изменения списков промптов и ресурсов в отдельный GET SSE той же сессии после объявления флагов в `initialize`. Синтетические проверки Bridge используют локальный исходящий Streamable HTTP, ручной Bearer-токен, SQLite и PostgreSQL. Проверены начальные события, изменение шаблонов, конкурентный POST, общие квоты двух входящих версий и отзыв. [T005d3g4b](tasks/T005d3g4b.md).

Входящий HTTP+SSE 2024-11-05 и 2025-11-25 объявляет те же флаги в `initialize` принятого GET. Синтетические проверки используют локальный исходящий Streamable HTTP и проверяют `endpoint`, доставку изменений промптов и шаблонов, совместное прохождение уведомлений и ответов POST, полную выдачу обычного списка при паузе событий и ответы на уже переданные вызовы после отзыва. [T005d3g5](tasks/T005d3g5.md).

## Изменение содержимого ресурса

Проверено синтетически для Streamable HTTP 2026-07-28 на обеих сторонах с ручными Bearer-токенами на входе и на исходящем подключении. Один URI из полного `resources/list` согласуется в `subscriptions/listen`. Bridge передаёт `notifications/resources/updated` с исходным ID и URI Bridge. Проверены совместная доставка с уведомлениями о списках, изменение прав и сетевого поколения, отмена и завершение потока на SQLite и PostgreSQL. [T005d3h2](tasks/T005d3h2.md).

Проверена адаптация входящего Streamable HTTP 2026-07-28 к исходящему stateful Streamable HTTP 2025-11-25 с ручными Bearer-токенами и JSON-ответами RPC. Bridge ждёт готовый GET той же сессии до `resources/subscribe`. Проверены отказ GET, закрытие до и после ACK, изменение прав и поколения во время переданного RPC и локальная уборка на SQLite и PostgreSQL. [T005d3h3b](tasks/T005d3h3b.md).

Для того же входящего транспорта синтетически проверен HTTP+SSE с явно настроенным `sse` и согласованными версиями 2024-11-05 и 2025-11-25. Bridge предлагает 2024-11-05 и принимает точный ответ одной из двух версий. После согласования 2025-11-25 последующие POST содержат заголовок `MCP-Protocol-Version`. Ответы RPC и уведомления URI приходят по одному исходящему GET. Проверки с SQLite и PostgreSQL включают ручной Bearer-токен, ранний ответ из GET, отказ POST и потерю доступа во время уже отправленного вызова. [T005d3h4b](tasks/T005d3h4b.md), [T005d3h4c](tasks/T005d3h4c.md).

Для входящего stateful Streamable HTTP 2025-11-25 проверена подписка через `resources/subscribe` и отдельный GET SSE той же сессии. Исходящий Streamable HTTP 2026-07-28 проверен без OAuth с одним URI из полного списка и ручным Bearer-доступом. Сценарии включают начало доставки после flush ответа POST, раздельную доставку при обычном RPC, идемпотентность, очистку при отзыве, отписке, замене GET, DELETE и остановке. [T005d3h5b](tasks/T005d3h5b.md).

С тем же входящим транспортом проверен исходящий stateful Streamable HTTP 2025-11-25 без OAuth. Локальные проверки на SQLite и PostgreSQL охватывают JSON-ответы `initialize`, `resources/subscribe` и `resources/unsubscribe` в выделенной исходящей сессии, точный URI из полного списка, начало доставки после flush входящего POST, потерю исходящего GET и очистку при действующих правах. [T005d3h5c](tasks/T005d3h5c.md).

Для входящего stateful Streamable HTTP 2025-11-25 также проверен явно выбранный исходящий `sse` без OAuth с согласованными 2024-11-05 и 2025-11-25. Ответы RPC и обновления передаются по одному исходящему GET, а связанные POST подтверждаются пустым 202. Проверены точный URI, отдельный входящий GET, порядок POST и обновлений, очистка при действующих правах и отзыв во время уже отправленного вызова. [T005d3h5d](tasks/T005d3h5d.md).

Входящие HTTP+SSE 2024-11-05 и 2025-11-25 поддерживают подписку на один URI из полного списка через исходящий Streamable HTTP 2026-07-28 без OAuth. На общем входящем GET обновления идут после ответа своего `resources/subscribe`. При отзыве уже переданные обычные вызовы могут завершиться. Закрытие GET освобождает подписку, следующий GET требует новой подписки и не воспроизводит события. [T005d3h6b2](tasks/T005d3h6b2.md).

Для того же входящего HTTP+SSE проверен исходящий stateful Streamable HTTP 2025-11-25 без OAuth. Отдельный исходящий GET несёт обновления. Выделенная сессия требует JSON-ответов на POST `initialize`, `resources/subscribe` и `resources/unsubscribe`. [T005d3h6c](tasks/T005d3h6c.md).

Для каждой входящей ревизии HTTP+SSE проверены обе исходящие ревизии HTTP+SSE 2024-11-05 и 2025-11-25 при явно настроенном транспорте `sse` без OAuth. Общий исходящий GET несёт ответы RPC и обновления одного URI из полного списка. Входящий GET сохраняет ответы уже переданных обычных вызовов при отзыве. URI только из шаблонов, исходящий OAuth, исходящие SSE-ответы RPC на POST stateful Streamable HTTP и replay остаются открытыми. [T005d3h6d](tasks/T005d3h6d.md), [Q012](QUESTIONS.md).

## Предыдущие проверки

В T005c клиенты и локальные серверы Go MCP SDK 1.8.0 проверяли девять входящих и исходящих сочетаний Streamable HTTP 2026-07-28, Streamable HTTP 2025-11-25 и HTTP+SSE. Фикстуры проверяли прямой запрет вызова скрытого инструмента, изменение прав в активной сессии и адаптацию результатов. T010a проверял путь от первой регистрации до вызова Go-фикстуры в Docker с SQLite и PostgreSQL. До T012a1 проверка Go SDK проходила при отсутствии параметров кэширования, которые требовал Inspector. [T005c](tasks/T005c.md), [T010a](tasks/T010a.md).

## Воспроизведение первого прогона

1. Соберите образ из корня проверяемого снимка командой `docker build -t mcp-bridge-compatibility .`. Создайте отдельную сеть Docker. Запустите Bridge в этой сети под именем `bridge` с `--tmpfs /state:uid=65532,gid=65532`, `PUBLIC_BASE_URL=http://bridge:8080` и `ENCRYPTION_KEY` из 32 случайных байтов в стандартном Base64. В выполненном прогоне ключ создавался при старте контейнера. Шаги кабинета делал HTTP-клиент из тестовой сети с cookie, CSRF-полями форм и `Origin: http://bridge:8080`. [Настройка запуска](RUNNING.md).
2. Зарегистрируйте тестовый аккаунт, создайте подключение к `https://mcp.deepwiki.com/mcp` с явно выбранным Streamable HTTP без авторизации и обновите каталог. Создайте ручной токен и разрешите только `read_wiki_structure` в политике этого подключения.
3. В одноразовом контейнере `node:26-bookworm-slim` в той же сети установите `@modelcontextprotocol/inspector@2.17.0`. Передайте тестовый токен через переменную `BRIDGE_TOKEN` внутри контейнера. В первом ответе проверьте, что каталог содержит один инструмент. В следующей команде укажите его полное имя из каталога. Содержимое ответа можно сохранить только внутри контейнера.

   ```sh
   mcp-inspector --cli http://bridge:8080/mcp --transport http \
     --protocol-era legacy --header "Authorization: Bearer ${BRIDGE_TOKEN}" \
     --method tools/list --format json

   mcp-inspector --cli http://bridge:8080/mcp --transport http \
     --protocol-era legacy --header "Authorization: Bearer ${BRIDGE_TOKEN}" \
     --method tools/call --tool-name "<имя из каталога>" \
     --tool-arg repoName=modelcontextprotocol/go-sdk --format json > /tmp/call.json
   ```

4. Проверьте HTTP 401 на `GET /mcp` с `Accept: */*` без заголовка Authorization. В прогоне запрос содержал cookie кабинета. Повторите только `tools/list` с `--transport sse --protocol-era legacy`, затем с `--transport http --protocol-era modern`. Для диагностики DeepWiki HTTP+SSE выполните прямой `tools/list` на `https://mcp.deepwiki.com/sse` с `--transport sse --protocol-era legacy` без заголовка авторизации.
5. Для локального сравнения запустите `@modelcontextprotocol/server-everything@2.3.1` командой `mcp-server-everything sse` с `HOST=0.0.0.0`, `PORT=3001` в той же сети под именем `everything-sse`. На свежем экземпляре Bridge разрешите приватную Docker-сеть и добавьте `http://everything-sse:3001/sse` как HTTP+SSE без авторизации. Обновите каталог и создайте ручной токен с разрешением только на `echo`. Проверьте HTTP 401 без токена, `tools/list` в трёх перечисленных режимах и `tools/call` по Streamable HTTP `legacy` с `--tool-arg message=fixture`.
