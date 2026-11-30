# Подключение к кабинету SGATE

Пять шагов: токен, секреты, SAST, зависимости, DAST.

## 1. Токен проекта

Администратор кабинета: «Проекты» → проект → «выпустить токен». Токен
показывается **один раз**; сохраните его в секреты CI. Перевыпуск сразу
отключает старый.

## 2. Секреты CI

В GitHub: `Settings → Secrets and variables → Actions`:

| Секрет | Значение |
|---|---|
| `SGATE_CABINET_URL` | `https://sarnas.ru/sgate` |
| `SGATE_CABINET_TOKEN` | токен проекта |

## 3. SAST

```yaml
- name: SGATE SAST
  env:
    CABINET_URL: ${{ secrets.SGATE_CABINET_URL }}
    CABINET_TOKEN: ${{ secrets.SGATE_CABINET_TOKEN }}
  run: |
    sgate -repo . -config analyzers.yaml -format sarif --record runs
    scripts/cabinet-upload.sh run runs
```

Запуск появится на странице проекта: находки, ссылки на код, отчёт PDF.

## 4. Зависимости (SCA)

```yaml
- name: SGATE SCA
  env:
    CABINET_URL: ${{ secrets.SGATE_CABINET_URL }}
    CABINET_TOKEN: ${{ secrets.SGATE_CABINET_TOKEN }}
  run: |
    deps scan --repo . --json sca.json
    scripts/cabinet-upload.sh sca sca.json
```

## 5. DAST

Только по стенду, который согласован с SGATE; кабинет сам адреса не сканирует.

```yaml
- name: SGATE DAST
  env:
    CABINET_URL: ${{ secrets.SGATE_CABINET_URL }}
    CABINET_TOKEN: ${{ secrets.SGATE_CABINET_TOKEN }}
  run: |
    DAST_CONFIRM=1 sgatedast anon -config dast/anon.yaml -cabinet-out dast.json
    scripts/cabinet-upload.sh dast dast.json
```

## Проверка

На странице проекта появятся запуск, зависимости и покрытие WSTG. Если
запуск не появился:

1. токен не перевыпущен после настройки секрета;
2. `CABINET_URL` без хвостового слэша, путь `/sgate`;
3. `cabinet-upload.sh` вернул код 1 — смотрите HTTP-код в логе (401 — токен,
   400 — формат, 429 — суточная квота).

## Что кабинет делает дальше

- хранит запуски 180 дней или 100 последних на проект;
- считает покрытие WSTG и показывает, чего не хватает;
- отдаёт отчёт по проекту одним PDF (SAST + SCA + DAST + покрытие).
