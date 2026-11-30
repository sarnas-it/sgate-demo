# Интеграции SGATE с CI

Готовые конфиги — в `integrations/`. Общий принцип: CI запускает `sgate`,
затем `sgate upload` отправляет результат в кабинет. Отдельный скрипт не
нужен — загрузка встроена в CLI.

## Переменные

| Переменная | Значение |
|---|---|
| `SGATE_CABINET_URL` | `https://sarnas.ru/sgate` |
| `SGATE_CABINET_TOKEN` | токен проекта из кабинета |

В каждой системе — свои секреты:

- GitHub / Gitea / Forgejo / GitVerse: `Settings → Secrets`;
- GitLab: `Settings → CI/CD → Variables` (masked);
- GitFlic: переменные проекта, masked;
- Jenkins: `credentials('sgate-cabinet-url')` и `credentials('sgate-cabinet-token')`.

## Команды

```bash
# SAST: пишет каталог запуска
sgate -repo . -config analyzers.yaml -format sarif -block high --record runs

# загрузка (kind: run | sca | dast)
sgate upload -kind run -path runs

# SCA
sgate upload -kind sca -path sca.json

# DAST — только по согласованному стенду
DAST_CONFIRM=1 sgatedast anon -config dast/anon.yaml -cabinet-out dast.json
sgate upload -kind dast -path dast.json
```

`sgate upload` берёт `CABINET_URL` и `CABINET_TOKEN` из окружения или из
флагов `-url`/`-token`.

## Особенности систем

- **GitHub Actions** — `.github/workflows/sgate.yml`; на PR секреты недоступны
  из форков, поэтому загрузка в кабинет — только на push в основную ветку.
- **GitLab CI** — `.gitlab-ci.yml`; артефакты `runs/` и `sgate.sarif` полезно
  сохранять при падении (`when: always`).
- **Gitea / Forgejo** — синтаксис GitHub Actions; файлы в `.gitea/workflows/`
  и `.forgejo/workflows/`. Для Forgejo нужен контейнер с SGATE CLI.
- **GitFlic** — `gitflic-ci.yaml`, синтаксис близок к GitLab; нужен
  зарегистрированный агент.
- **GitVerse** — `.gitverse/workflows/*.yaml`, совместим с GitHub Actions.
- **Jenkins** — `Jenkinsfile`, шаги `sh`; секреты — через `credentials`.

## Что проверять после подключения

1. Запуск появился на странице проекта.
2. В карточке запуска есть ссылки на строки кода (нужна ревизия).
3. Покрытие WSTG показывает, что реально проверялось.

Коды ошибок загрузки: `401` — токен, `402` — не оплачен тариф, `403` —
функция вне тарифа, `429` — квота запусков.
