# DAST и стандарты: что кому соответствует

Сканеры SGATE проверяют не «вообще безопасность», а конкретные пункты
методик, по которым отчитываются заказчику и пентестеру:

| Стандарт | Версия | Зачем |
|---|---|---|
| [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/v42/) | v4.2 (stable) | что именно проверялось: пункты `WSTG-XXX-NN` |
| [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) | 5.0 | какое требование нарушено: `V8.2.2`, `V6.3.1` |
| [OWASP Top 10](https://owasp.org/Top10/) | 2021 | категория риска для отчёта руководству: `A01:2021` |
| [CWE](https://cwe.mitre.org/) | — | класс ошибки для трекера и SARIF |

Идентификаторы WSTG взяты из стабильной v4.2: у неё фиксированная нумерация,
на неё ссылаются отчёты пентестов. Версия ASVS — 5.0 (май 2025).

## Правило → стандарты

| Правило SGATE | Что находит | WSTG | ASVS 5.0 | CWE | Top 10 |
|---|---|---|---|---|---|
| `authz-matrix` | IDOR: чужая запись по id | ATHZ-04, ATHZ-03 | V8.2.2, V8.2.1 | 639, 284 | A01:2021 |
| `anon-open-endpoint` | ручка отвечает без авторизации | ATHZ-02 | V8.2.1 | 306, 862 | A01:2021 |
| `brute-weak-password` | вход с паролем из списка слабых | ATHN-07 | V6.2.4 | 521 | A07:2021 |
| `brute-no-lockout` | нет ограничения попыток входа | ATHN-03 | V6.3.1 | 307 | A07:2021 |
| `passive-csp` | нет Content-Security-Policy | CONF-02 | V3.4.3 | 693 | A05:2021 |
| `passive-xfo` | нет X-Frame-Options / frame-ancestors | CONF-02 | V3.4.6 | 1021 | A05:2021 |
| `passive-nosniff` | нет X-Content-Type-Options | CONF-02 | V3.4.4 | 693 | A05:2021 |
| `passive-referrer` | нет Referrer-Policy | CONF-02 | V3.4.5 | 200 | A05:2021 |
| `passive-permissions` | нет Permissions-Policy | CONF-02 | V3.4 | 693 | A05:2021 |
| `passive-hsts` | нет HSTS при HTTPS | CONF-07 | V3.4.1 | 319 | A02:2021 |
| `passive-server` / `passive-powered` | версии в заголовках | INFO-02 | V13.4.6 | 200 | A05:2021 |
| `passive-env` / `passive-git` | открыты `.env`, `.git/HEAD` | CONF-04 | V13.4 | 538, 527 | A05:2021 |
| `passive-phpinfo` | открыт `phpinfo()` | CONF-02 | V13.4.2 | 200 | A05:2021 |
| `passive-server-status` | открыт `server-status` | CONF-05 | V13.4.5 | 200 | A05:2021 |
| `passive-cookie-secure` | cookie без Secure | SESS-02 | V3.3 | 614 | A05:2021 |
| `passive-cookie-httponly` | cookie без HttpOnly | SESS-02 | V3.3.4 | 1004 | A05:2021 |

У WSTG нет отдельного пункта «заголовки безопасности»: CSP, X-Frame-Options,
nosniff, Referrer-Policy и Permissions-Policy привязаны к WSTG-CONF-02
(конфигурация платформы), HSTS — к WSTG-CONF-07. Это ближайшие пункты, а не
«точное попадание»; точное требование даёт ASVS.

## Чек-лист пентестера

```bash
cd core
go run ./cmd/sgatedast checklist \
  -findings ../dast/out/passive.json,../dast/out/authz.json,../dast/out/anon.json,../dast/out/brute.json \
  -scanners passive-wstg,authz,anon-access,brute-force \
  -target https://app.example.com \
  -out ../dast/out/checklist.md
```

`-scanners` нужен, чтобы пункты с нулём находок считались проверенными:
иначе сканер, отработавший без отклонений, выглядит как «не запускался».

Статусы:

| Статус | Значение |
|---|---|
| проверено | сканер отработал, находок нет |
| находки | есть находки, см. отчёт |
| частично | проверено частично, ограничение в колонке «Ограничение» |
| не проверено | автоматической проверки нет — только руками |

«Проверено» — не гарантия: это значит «сканер отработал и отклонений не
нашёл», а не «уязвимости нет».

## Как включить проверку

В кабинете у каждого пункта покрытия есть «как запустить»: команда сканера
и загрузка результата. Она для инженера SGATE — кабинет намеренно не ходит
по чужим адресам сам.

```bash
# 1. Запуск: пишет файл в формате кабинета (только этот сканер)
DAST_CONFIRM=1 sgatedast anon -config dast/anon.example.yaml \
  -cabinet-out /tmp/anon.json

# 2. Загрузка: нужны адрес кабинета и токен проекта
CABINET_URL=https://sarnas.ru/sgate CABINET_TOKEN=sgate_… \
  scripts/cabinet-upload.sh dast /tmp/anon.json
```

То же для остальных: `authz -matrix dast/authz/tasktracker.example.yaml`,
`brute -config dast/brute.example.yaml`, `passive -scope dast/scope.example.yaml`.

Результаты хранятся **по сканерам**: отчёт `passive` заменяет только находки
`passive-wstg` и не обнуляет `authz`/`anon`/`brute`. Поэтому статус
«проверено» не пропадает после прогона другого сканера. Свежесть каждого
сканера видна в карточке DAST («Свежесть по сканерам»).

Пункты без автоматической проверки (INPV, ERRH, BUSL, CLNT) в кабинете
помечены «только вручную» — для них автоматической команды нет, нужен
пентест или сценарий с заказчиком.

## Что не покрыто автоматически

Это честные пробелы, их закрывает пентестер руками:

- **INPV** — инъекции: нужны активные payload'ы по согласованному стенду;
- **ERRH** — обработка ошибок: нужны намеренно сломанные запросы;
- **BUSL** — бизнес-логика: нужны сценарии и тестовые данные заказчика;
- **CLNT** — DOM-XSS, postMessage, WebSocket: нужен браузерный crawl;
- **APIT** — только пути и схемы; права по описанию API — вручную;
- **ATHZ-03** — повышение привилегий: те же сценарии матрицы, отдельного
  счётчика нет.

## Где это видно

- в markdown-отчёте DAST: колонка «Стандарты» у каждой находки и таблица
  покрытия WSTG;
- в кабинете на странице проекта: под каждой DAST-находкой строка
  «Стандарты: …», блок «Покрытие OWASP WSTG» со статусами;
- в JSON находки: поле `refs.wstg/asvs/cwe/top10` — его читают SARIF и
  интеграции.
