# Матрица ролей (ATHZ)

Сканер `sgatedast authz` сверяет фактические коды ответов с ожидаемыми для
каждой роли. Отклонение — находка `authz-matrix` (по умолчанию high):
например, роль `user` получила `200` на чужой проект, где ожидался `403/404`.

Это не «умная» проверка уязвимостей, а воспроизводимый тест прав доступа:
матрица описывает сценарии, результат сравним между прогонами.

## Запуск

```bash
# токены и id — из окружения стенда, не из файла
export DAST_TOKEN_ADMIN=... DAST_TOKEN_USER=... DAST_TOKEN_GUEST=...
export PROJECT_B_ID=... TASK_A_ID=... TASK_B_ID=...

cd core
go run ./cmd/sgatedast authz \
  -matrix ../dast/authz/tasktracker.example.yaml \
  -out ../dast/out/authz.json \
  -findings-out ../dast/out/findings.jsonl
```

Коды: 0 — отклонений нет; 1 — есть отклонения уровня `-block` (по умолчанию
high); 2 — матрица или токен недоступны. Пустой токен роли — ошибка, а не
«нет находок»: непроверенная авторизация не считается чистой.

## Формат

- `target`, `allowed_hosts`, `max_rps` — как в scope;
- `roles` — `token_env`, при необходимости `header` (например, `X-Api-Key`)
  или `cookie`;
- `cases` — `name`, `role`, `method`, `path`, `expect` (список допустимых
  кодов), при необходимости `body`, `headers`, `severity`.

В `path`, `body` и `headers` подставляются `${ENV}`. Редиректы не
складываются: `302` на страницу логина — отклонение, а не `200`.

## Отчёт

`sgatedast report -scanners authz …` помечает категорию **ATHZ** как
«проверено», даже если отклонений нет. Без матрицы пункт остаётся
«не проверено» — это видно в разделе WSTG.
