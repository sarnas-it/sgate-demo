# Интеграции SGATE с системами сборки

Один принцип: CI запускает `sgate`, результат уходит в кабинет командой
`sgate upload`. Отдельного скрипта не нужно.

## Что нужно

1. Бинарники SGATE в PATH раннера: `sgate`, `deps`, для DAST — `sgatedast`.
2. Секреты проекта:
   - `SGATE_CABINET_URL` — `https://sarnas.ru/sgate`;
   - `SGATE_CABINET_TOKEN` — токен проекта (кабинет → проект → выпустить).

## Файлы

| Система | Файл |
|---|---|
| GitHub Actions | [github/sgate.yml](github/sgate.yml) → `.github/workflows/sgate.yml` |
| GitLab CI | [gitlab/.gitlab-ci.yml](gitlab/.gitlab-ci.yml) |
| Gitea Actions | [gitea/sgate.yml](gitea/sgate.yml) → `.gitea/workflows/sgate.yml` |
| Forgejo Actions | [forgejo/sgate.yml](forgejo/sgate.yml) → `.forgejo/workflows/sgate.yml` |
| GitFlic CI | [gitflic/gitflic-ci.yaml](gitflic/gitflic-ci.yaml) |
| GitVerse Actions | [gitverse/sgate.yaml](gitverse/sgate.yaml) → `.gitverse/workflows/sgate.yaml` |
| Jenkins | [jenkins/Jenkinsfile](jenkins/Jenkinsfile) |

## SCA и DAST

SCA (если используете `deps`):

```bash
deps scan --repo . --json sca.json
sgate upload -kind sca -path sca.json
```

DAST — только по согласованному стенду:

```bash
DAST_CONFIRM=1 sgatedast anon -config dast/anon.yaml -cabinet-out dast.json
sgate upload -kind dast -path dast.json
```

## Проверка

Запуск появится на странице проекта в кабинете. Если нет:

- `sgate upload` вернул 401 — токен неверный или перевыпущен;
- 402 — тариф не оплачен;
- 403 — функция (SCA/DAST) не входит в тариф;
- 429 — суточная квота запусков.
