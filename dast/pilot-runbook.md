# Закрытый DAST-пилот: runbook

## 1. Стенд

```bash
docker compose -p sgate-tt -f /tmp/compose-tt-stand.yml up -d
```

Стенд: `http://127.0.0.1:18081`, Postgres 15433, MinIO 19000/19001.
Проверка: `/healthz` 200, `/` 200.

## 2. Тестовые роли

- `pilot-admin@example.com` — instance admin;
- `pilot-user@example.com` — пользователь;
- `pilot-guest@example.com` — гость.

Пароль — только тестовый, хранится в env/секрете стенда, не в git.

## 3. Scope

```yaml
target: http://127.0.0.1:18081
allowed_hosts: [127.0.0.1]
max_rps: 2
auth:
  mode: bearer
  token_env: DAST_TOKEN
  test_accounts_only: true
```

## 3.1. Матрица ролей (ATHZ)

```bash
# токены и id проектов/задач — из окружения стенда
export DAST_TOKEN_ADMIN=... DAST_TOKEN_USER=... DAST_TOKEN_GUEST=...
export PROJECT_B_ID=... TASK_A_ID=... TASK_B_ID=...

cd core
go run ./cmd/sgatedast authz \
  -matrix ../dast/authz/tasktracker.example.yaml \
  -findings-out ../dast/out/findings.jsonl
```

Ожидаемый результат: 0 отклонений. Любой `200` там, где ожидался `403/404`,
— находка high и повод остановить пилот.

## 4. Прогон

```bash
cd core
DAST_TOKEN=... DAST_CONFIRM=1 go run ./cmd/sgatedast passive ... -findings-out ...
DAST_TOKEN=... DAST_CONFIRM=1 go run ./cmd/sgatedast scan ... -id zap-full ... -findings-out ...
DAST_TOKEN=... DAST_CONFIRM=1 go run ./cmd/sgatedast scan ... -id feroxbuster-tt ... -findings-out ...
DAST_TOKEN=... DAST_CONFIRM=1 go run ./cmd/sgatedast scan ... -id nuclei-offline ... -findings-out ...
go run ./cmd/sgatedast report ... -scanners authz -policy ../dast/policy.tasktracker.yaml
```

Отчёт: `dast-out/report.md`, `report.sarif`.

## 5. Политика

- block critical/high;
- warn medium;
- ignore low/info;
- исключения только с owner/expires.

Проверка блокировки: добавить synthetic high в findings JSONL → report exit 1.

## 6. Очистка

```bash
docker compose -p sgate-tt down -v
rm -rf /tmp/dast-tt* /tmp/scope-tt*.yaml
```

Тестовые данные удаляются вместе с volume. Прод не затрагивается.

## 7. Ограничения

- только тестовый стенд/письменный scope;
- full scan с header replacer, не form-login context;
- nuclei — только локальные шаблоны;
- ferox — словарь TaskTracker, 404 отфильтрованы.
