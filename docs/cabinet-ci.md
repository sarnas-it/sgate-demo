# Кабинет SGATE из CI

Кабинет принимает результаты по токену проекта. В CI это делает
`scripts/cabinet-upload.sh` — один скрипт на три типа данных.

## Что нужно один раз

1. В кабинете: проект → «Перевыпустить токен» → скопировать `sgate_…`.
2. В GitHub: `Settings → Secrets and variables → Actions`:

   | Секрет | Значение |
   |---|---|
   | `SGATE_CABINET_URL` | `https://sarnas.ru/sgate` |
   | `SGATE_CABINET_TOKEN` | токен проекта из шага 1 |

Без секретов загрузка пропускается (код 0), гейт работает как раньше.

## Что уходит само

| Когда | Что | Куда |
|---|---|---|
| push в `main` | SAST-запуск (`sgate --record`) | `POST /api/v1/runs` |
| push в `main` | отчёт Deps (SCA) | `POST /api/v1/sca` |
| расписание / вручную | DAST (passive + zap) | `POST /api/v1/dast` |

PR ничего не публикует: секретов у PR-запусков нет, а данные PR в общий
проект не нужны.

## Вручную

```bash
CABINET_URL=https://sarnas.ru/sgate CABINET_TOKEN=sgate_… \
  scripts/cabinet-upload.sh run  /path/to/runs
CABINET_URL=https://sarnas.ru/sgate CABINET_TOKEN=sgate_… \
  scripts/cabinet-upload.sh sca  sca.json
CABINET_URL=https://sarnas.ru/sgate CABINET_TOKEN=sgate_… \
  scripts/cabinet-upload.sh dast dast.json
```

`run` принимает корень хранилища (берётся последний подкаталог) или сам
каталог запуска с `meta.json` и `findings.json`.

Коды: `0` — загружено или не настроено, `1` — сервер отказал, `2` —
неверные аргументы.
