# Кабинет SGATE: наблюдаемость

Минимальный набор, без которого кабинет считается неработающим: метрики,
журнал доступа, проверка доступности и правила алертов.

## Метрики

`GET /metrics` — формат Prometheus. Доступ:

- `Authorization: Bearer $SGATE_METRICS_TOKEN` (для Prometheus);
- или сессия администратора (для проверки руками).

Без токена и без сессии — `403`; счётчики не публичные.

| Метрика | Тип | Что значит |
|---|---|---|
| `sgate_http_requests_total{method,code}` | counter | запросы по методу и коду |
| `sgate_login_failures_total` | counter | неудачные попытки входа |
| `sgate_login_blocked_total` | counter | попытки, отклонённые лимитом (429) |
| `sgate_ingest_total{kind}` | counter | принятые отчёты: run / sca / dast |
| `sgate_users`, `sgate_projects`, `sgate_runs` | gauge | объём данных |
| `sgate_uptime_seconds` | gauge | время работы процесса |

Счётчики в памяти: перезапуск обнуляет, история — в системе мониторинга.

## Журнал доступа

Каждый HTTP-запрос (кроме `/healthz` и `/metrics`) пишется JSON-строкой в
stdout:

```json
{"time":"2026-11-29T20:00:00Z","level":"INFO","msg":"http","method":"GET",
 "path":"/runs/20261129T144832","status":200,"ms":4,"ip":"203.0.113.5"}
```

Смотреть: `docker logs -f sgate-cabinet` или journald. Действия пользователей
(вход, проекты, токены, пароли) — отдельно в `data/audit.log`, см.
`docs/cabinet-security.md`.

## Проверка доступности

```bash
SGATE_HEALTH_URL=https://sarnas.ru/sgate/healthz \
ALERT_WEBHOOK=https://hooks.example/alert \
  scripts/uptime-check.sh
```

Код 0 — отвечает, 1 — сбой (и POST в webhook, если задан). Cron каждые
5 минут:

```cron
*/5 * * * * SGATE_HEALTH_URL=https://sarnas.ru/sgate/healthz ALERT_WEBHOOK=... /sarnas/sgate-cabinet/uptime-check.sh >>/var/log/sgate-uptime.log 2>&1
```

## Алерты (Prometheus)

```yaml
groups:
  - name: sgate
    rules:
      - alert: SgateDown
        expr: up{job="sgate-cabinet"} == 0
        for: 5m
      - alert: Sgate5xx
        expr: sum(rate(sgate_http_requests_total{code=~"5.."}[5m])) > 0.1
        for: 10m
      - alert: SgateLoginBruteforce
        expr: increase(sgate_login_blocked_total[10m]) > 20
        for: 5m
      - alert: SgateIngestStalled
        expr: increase(sgate_ingest_total[6h]) == 0
        for: 6h
```

Порог `SgateIngestStalled` подбирается по расписанию клиента: если CI
клиента не пушит — это не авария.

## Что осталось

- дашборда нет (Grafana поднимается вместе с Prometheus, отдельная задача);
- дежурства и SLA нет — это организационный шаг, не код;
- метрики не переживают перезапуск процесса.
