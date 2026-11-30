# Runbook инцидентов кабинета SGATE

Короткие шаги на первые минуты. Все команды — на `sarnas` (77.223.97.99).

## Кабинет не отвечает

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://sarnas.ru/sgate/healthz
ssh sarnas 'docker ps -a --filter name=sgate-cabinet; docker logs --tail 50 sgate-cabinet'
```

1. Контейнер не запущен → `cd /sarnas/sgate-cabinet && docker compose up -d`.
2. Падает при старте → в логах `state.json` или миграция: остановиться, не
   удалять данные, восстановить последний бэкап (ниже).
3. Контейнер жив, но gateway отдаёт 502 → проверить метки и сеть:
   `docker inspect sgate-cabinet | grep gateway`, `docker network inspect sarnas_default`.

Алерты: `TargetDown` (vmagent), `Sgate5xx`, `SgateLoginBruteforce` — в Telegram
через vmalert → monitoring-glue.

## Диск заканчивается

```bash
ssh sarnas 'df -h /; du -xh --max-depth=1 /sarnas/sgate-cabinet | sort -h | tail'
```

- старые запуски: понизить `SGATE_RETENTION_DAYS` / `SGATE_RETENTION_RUNS` и
  перезапустить контейнер (очистка при старте);
- бэкапы: `ls -lh /sarnas/sgate-cabinet/backups`, лишние удалить;
- журнал: `ls -lh data/audit.log*` (ротация автоматическая, 10 МБ);
- общий диск сервера: `docker system df`, `docker builder prune`.

Алерты: `DiskSpaceWarning` (свободно < 25%), `DiskSpaceLow` (< 10%).

## Утечка токена проекта

1. Кабинет → «Проекты» → «выпустить новый» у проекта: старый токен сразу
   перестаёт приниматься.
2. Проверить журнал: `/sgate/admin/audit` и `data/audit.log` на `user.`,
   `project.rotate`, `ingest.quota`.
3. Если загрузки шли не с CI клиента — предупредить клиента и проверить
   проекты, к которым был доступ.

## Утечка пароля администратора

1. Войти и сменить пароль: `/sgate/account` (остальные сеансы завершатся).
2. Проверить `/sgate/admin/audit` на `login.success` с чужих IP.
3. Перевыпустить `SGATE_METRICS_TOKEN` в `.env`, перезапустить контейнер,
   обновить `monitoring/vmagent/sgate.metrics-token` и перезапустить vmagent.

## Повреждён state.json / неудачная миграция

```bash
ssh sarnas 'cd /sarnas/sgate-cabinet && docker compose stop cabinet'
ssh sarnas 'ls -lh backups | tail -3'
# восстановление в отдельный каталог и проверка — docs/cabinet-operations.md
ssh sarnas 'cd /sarnas/sgate-cabinet && docker compose up -d'
```

Данные не удалять до проверки восстановления: `state.json` — источник
пользователей, проектов и сессий.

## Проверка восстановления (drill)

Последний drill: **30.11.2026**, бэкап `cabinet-20261130-031701.tar.gz`
(10 КБ, state без версии схемы). Развёрнуто в `/tmp/sgate-restore`, контейнер
на `127.0.0.1:18091`: health `200` сразу, миграция `state.json` → версия 1,
вход администратора, 2 проекта и запуски на месте. Время от `docker run` до
`health=200` — меньше секунды (данные маленькие). Повторять раз в квартал и
после изменений схемы.

## Эскалация

- владелец сервиса: команда Сарнас (SLA и канал — в договоре);
- инфраструктура сервера: тот же владелец;
- клиентский инцидент (утечка у клиента): уведомить клиента в тот же день,
  зафиксировать в журнале и отчёте.
