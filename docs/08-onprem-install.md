# On-prem установка SGATE

Пакет ставится одной командой на Linux-раннер или сервер внутри контура.
Ни код, ни имена пакетов не покидают периметр: всё, что нужно для работы,
лежит в пакете.

## Что в пакете

```
sgate-onprem-<version>/
  bin/sgate             сканер: оркестратор, SARIF, отчёты
  bin/sgate-ast         правила Go (entity≠subject, identity-параметры)
  bin/sgate-taint       межпакетный taint Go
  bin/sgate-ssa         SSA-проход для косвенных вызовов
  bin/deps              SCA по офлайн-базе OSV
  bin/guardrail         секреты и ПДн в диффе
  bin/sgate-gate        единая команда гейта
  etc/                  конфигурации анализаторов и политики
  lib/policy.py         политика block/warn по отчёту Deps
  sast-rules/           локальные правила Semgrep (Go, PHP)
  analyzers/astpy/      Python-модуль (нужен python3)
  dataset/              подписанный офлайн-пакет OSV
  docs/                 runbook, план пилота, one-pager
  install.sh, smoke.sh
```

## Установка

```bash
tar -xzf sgate-onprem-<version>.tar.gz
cd sgate-onprem-<version>
sudo ./install.sh --prefix /opt/sgate --smoke
```

Без root:

```bash
./install.sh --prefix "$HOME/sgate" --smoke
```

`--smoke` прогоняет пять проверок на встроенных фикстурах (SAST блок/пропуск,
секрет, уязвимая и исправленная зависимость). Ожидаемый результат:

```
ok   | SAST: инъекция команды           | sgate-taint-command, код 1
ok   | SAST: чистый код                 | код 0, находок нет
ok   | Guardrail: секрет                | остановил, generic_api_key
ok   | Deps: CRITICAL-зависимость       | блок, policy.py вернул 1
ok   | Deps: исправленная версия        | пропуск, policy.py вернул 0
smoke: успешно 5, провалено 0
```

## Использование

```bash
# В CI: репозиторий, базовая и текущая ревизии
sgate-gate "$PWD" origin/main HEAD

# Локально, без диффа (проверка секретов пропускается)
sgate-gate "$PWD"
```

Профили:

- **full** (по умолчанию при наличии Docker и образов): Semgrep + gosec +
  собственные модули. Требует образов анализаторов и Go-тулчейна на раннере
  (SSA-проходу нужен `go` для сборки пакетов).
- **native**: `sgate-ast`, `sgate-taint`, `sgate-astpy`. Без Docker, без сети,
  без Go. Слабее: нет Semgrep/gosec и SSA, но гейт работает на закрытых
  раннерах.
- Принудительно: `SGATE_PROFILE=full` или `SGATE_PROFILE=native`.

Код возврата: 0 — чисто; 1 — есть блокирующая находка **или сбой проверки**
(«не проверили» не считается «чисто»); 2 — ошибка установки/аргументов.

## Образы анализаторов

Пакет не содержит контейнерных образов. На машине с доступом в интернет:

```bash
docker pull semgrep/semgrep@sha256:6e1b04340e60e910fbb4ddbf3c857ab0918f064417ad5ac530014ccb3cf8c8f1
docker pull securego/gosec@sha256:2cf71ea78210c496c65e3a987576a9c8317b68e20f2960520b3f6f8f9f539be5
docker save semgrep/semgrep@sha256:6e1b04340e60e910fbb4ddbf3c857ab0918f064417ad5ac530014ccb3cf8c8f1 \
            securego/gosec@sha256:2cf71ea78210c496c65e3a987576a9c8317b68e20f2960520b3f6f8f9f539be5 \
  | gzip > sgate-images.tar.gz
```

Перенос и загрузка в контуре:

```bash
gunzip -c sgate-images.tar.gz | docker load
```

Важно: проверяются именно digest-ссылки из `etc/analyzers.onprem.yaml`.
Другой тег не подойдёт — Docker попытается скачать нужный образ.

## Обновление

- **Правила и анализаторы** — новый пакет, установка поверх (`install.sh`
  перезаписывает файлы, `etc/` можно сравнить с рабочей копией).
- **База OSV** — заменить каталог `dataset/` подписанным пакетом. Просроченный
  пакет отвергается (`--max-age`), а не считается «уязвимостей нет».
- **Политика** — `etc/guardrail.yml` (что блокирует) и `lib/policy.py`
  (порог по важности зависимостей).

## Отчёты

```bash
sgate report -run .sgate/runs/<id> -customer "Организация" -out report.pdf
```

PDF собирается офлайн; раздел ГОСТ 8.4 появляется, если передан `-manifest`.

## Ограничения

- Linux x86_64; бинарники статические, glibc не требуется.
- Для `astpy` нужен `python3` (используется и `lib/policy.py`).
- Полный профиль без Go-тулчейна работать не будет: SSA-модулю нужен `go`.
  Если `go` нет, `sgate-gate` выбирает нативный профиль.
- Сеть не требуется ни на одном шаге, кроме переноса образов (отдельная
  машина) и обновления пакета баз.
