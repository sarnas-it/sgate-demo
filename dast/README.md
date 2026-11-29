# DAST: правила и стенд

Активные проверки SGATE запускаются только на тестовом стенде или на цели,
которая письменно согласована. Это не «настройка по умолчанию» — это условие
запуска.

## Разрешено

- локальный стенд Juice Shop/DVWA из `dast/stand`;
- тестовый контур заказчика с письменным согласием и списком целей;
- тестовые учётные записи, выданные для сканирования.

## Запрещено

- продакшен без письменного согласия и окна;
- чужие домены, IP и API;
- реальные персональные данные и прод-секреты;
- обход авторизации на реальных пользователях;
- скрытый запуск: каждый прогон должен быть в журнале.

## Обязательный чек-лист перед запуском

- [ ] цель входит в allowlist;
- [ ] есть письменное согласие владельца;
- [ ] окно сканирования согласовано;
- [ ] тестовые учётки, не прод;
- [ ] rate limit и kill switch проверены;
- [ ] логи и отчёты остаются в контуре.

## Ограничения

- rate limit по умолчанию — 5 запросов/сек на цель;
- запрещены разрушительные методы (`DELETE`, массовые `POST`) без отдельного согласия;
- при ошибках 5xx или деградации стенда — остановить прогон;
- kill switch: `Ctrl+C` или `docker compose down`; ZAP запускается отдельным контейнером.

## Auth

Секреты не хранятся в scope — только имя env-переменной:

```yaml
auth:
  mode: bearer          # none | bearer | header | cookie
  token_env: DAST_TOKEN
  test_accounts_only: true
```

```bash
DAST_TOKEN=... go run ./cmd/sgatedast scan ... -id nuclei
```

`bearer` → `Authorization: Bearer …`, `header` → указанный заголовок,
`cookie` → `Cookie: …`. Если auth нет, `-H` из команды сканера убирается.
Только тестовые учётки, только стенд. Матрица ролей — `dast/auth.md`.

## Каталог сканеров

Образы закреплены по digest; каталог — `dast/scanners.lock`, проверка — `scripts/check-pins.sh`.

## Passive WSTG

```bash
cd core
go run ./cmd/sgatedast passive -scope ../dast/scope.example.yaml \
  -out ../dast/out/passive.json
```

Проверяет заголовки, cookies и открытые служебные файлы. Без payload'ов.
На Juice Shop: CSP/Referrer-Policy/Permissions-Policy, 0 блокирующих; `.env`
на SPA не считается открытым, если ответ — HTML.

## Discovery целей

```bash
cd core
go run ./cmd/sgatedast --scope ../dast/scope.example.yaml --out ../dast/out/urls.txt
```

Собирает ссылки с главной, `sitemap.xml`, `openapi.json`, `swagger.json` и
фильтрует по scope. Для SPA вида Juice Shop HTML даёт только ассеты — реальные
маршруты добавляются из OpenAPI/списка или crawl с браузером (B3+).

## Незакрытые ручки (anon)

```bash
cd core
DAST_CONFIRM=1 go run ./cmd/sgatedast anon \
  -config ../dast/anon.example.yaml -out ../dast/out/anon.json -block high
```

Запрашивает адреса **без авторизации** и сравнивает с ожиданием: 401/403/редирект —
закрыто, 2xx — находка `anon-open-endpoint` (high). Адреса берутся из `paths`
и, если `discover: true`, из HTML, `sitemap.xml` и OpenAPI того же стенда.
Публичные префиксы (`/login`, `/health`) перечисляются в `allow`, иначе
страница входа сама станет «незакрытой ручкой».

## Перебор пароля (brute)

```bash
cd core
DAST_CONFIRM=1 go run ./cmd/sgatedast brute \
  -config ../dast/brute.example.yaml -out ../dast/out/brute.json -block high
```

Две находки:

| Правило | Что значит |
|---|---|
| `brute-weak-password` (high) | пользователь вошёл с паролем из списка слабых |
| `brute-no-lockout` (medium) | после серии неверных паролей нет 429/423 — перебор ничем не ограничен |

Перебор идёт только по списку тестовых пользователей и паролей из конфига —
«вслепую» по живым учёткам нельзя (см. «Запрещено»). Задержка между запросами
— `max_rps`. Выданный при входе токен в отчёт не попадает: он маскируется.

## Запуск ZAP baseline

```bash
./dast/stand-up.sh
cd core
go run ./cmd/sgatedast scan \
  -scope ../dast/scope.example.yaml \
  -scanners ../dast/scanners.yaml \
  -id zap-baseline -out ../dast/out -confirm
```

Проверено на Juice Shop: 38 находок ZAP, 0 блокирующих (baseline даёт
предупреждения). Для активных high/critical нужен full scan и auth — B5.

ZAP full с auth (тестовая учётка):

```bash
DAST_TOKEN=... go run ./cmd/sgatedast scan \
  -scope ../dast/scope.example.yaml \
  -scanners ../dast/scanners.yaml -id zap-full -out ../dast/out -confirm
```

`zap-full` подставляет `Authorization: Bearer` через replacer; только тестовые
учётки.

Nuclei и feroxbuster:

```bash
go run ./cmd/sgatedast scan -scope ../dast/scope.example.yaml \
  -scanners ../dast/scanners.yaml -id nuclei -out ../dast/out -confirm

go run ./cmd/sgatedast scan -scope ../dast/scope.example.yaml \
  -scanners ../dast/scanners.yaml -id feroxbuster -out ../dast/out -confirm
```

На Juice Shop: feroxbuster нашёл 5 путей (info), nuclei high/critical — 0.

## Стандарты и чек-лист пентестера

Каждое правило привязано к OWASP WSTG v4.2, ASVS 5.0, CWE и OWASP Top 10
2021 — таблица в [docs/dast-standards.md](../docs/dast-standards.md).

```bash
cd core
go run ./cmd/sgatedast checklist \
  -findings ../dast/out/passive.json,../dast/out/authz.json,../dast/out/anon.json,../dast/out/brute.json \
  -scanners passive-wstg,authz,anon-access,brute-force \
  -target https://app.example.com -out ../dast/out/checklist.md
```

Чек-лист показывает по каждому пункту WSTG: проверено, есть находки,
частично или не проверено. Его можно отдать пентестеру вместе с находками.

## Политика TaskTracker

```bash
go run ./cmd/sgatedast report -findings dast/out/findings.jsonl \
  -out dast/out -target http://127.0.0.1:18081 \
  -policy dast/policy.tasktracker.yaml
```

Текущие medium — warn; новые high/critical — block; исключения только с owner/expires.

## Политика

```bash
go run ./cmd/sgatedast scan ... -policy ../dast/policy.yaml
```

`block: [critical, high]`, `warn: [medium]`, `ignore: [low, info]`.
Исключение требует `owner` и `expires`; просроченное не действует.

## Сводный отчёт

```bash
rm -f dast/out/findings.jsonl
go run ./cmd/sgatedast passive ... -findings-out dast/out/findings.jsonl
go run ./cmd/sgatedast scan ... -id zap-full -findings-out dast/out/findings.jsonl
go run ./cmd/sgatedast scan ... -id feroxbuster -findings-out dast/out/findings.jsonl
go run ./cmd/sgatedast report -findings dast/out/findings.jsonl \
  -out dast/out -target http://127.0.0.1:18081 -policy dast/policy.yaml
```

Один `report.md` и `report.sarif` по всем сканерам.

## SARIF

`sgatedast scan|passive -sarif-out out.sarif` — единый SARIF для GitHub Security.

## Отчёт и WSTG

Каждый `scan` пишет `dast/out/report.md`: сводка по severity, таблица находок,
карта покрытия OWASP WSTG и ограничения. `-report` задаёт другой путь.

## Словарь TaskTracker

`feroxbuster-tt` использует `dast/wordlists/tasktracker.txt` и фильтрует 404.
Запуск:

```bash
go run ./cmd/sgatedast scan ... -id feroxbuster-tt
```

## Дедуп

Точные повторы убираются. ZAP и nuclei на один URL с одним CWE склеиваются:
`file + CWE`. Разные CWE или разные URL остаются раздельно.

## Артефакты

- `report.json`, `report.md`, `report.html` — в `dast/out/`;
- в SGATE попадают только нормализованные находки: endpoint, класс, CWE, severity;
- сырые запросы/ответы не уходят во внешние сервисы.

## Быстрый старт

```bash
./dast/stand-up.sh
DAST_CONFIRM=1 ./dast/run-baseline.sh
./dast/stand-down.sh
```
