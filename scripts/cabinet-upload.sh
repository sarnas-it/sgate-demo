#!/usr/bin/env bash
# Загрузка результатов в SaaS-кабинет SGATE.
#
#   CABINET_URL=https://sarnas.ru/sgate CABINET_TOKEN=... \
#     scripts/cabinet-upload.sh run  <каталог запуска>
#     scripts/cabinet-upload.sh sca  <deps.json>
#     scripts/cabinet-upload.sh dast <dast.json>
#
# Каталог запуска — либо сам <id>/ (meta.json + findings.json), либо корень
# хранилища (берётся последний подкаталог). Токен — токен проекта из кабинета.
# Код 0 — загружено (или не настроено: это пропуск, а не ошибка),
# 1 — отказ сервера, 2 — неверные аргументы.

set -euo pipefail

url="${CABINET_URL:-}"
token="${CABINET_TOKEN:-}"
if [ -z "$url" ] || [ -z "$token" ]; then
  echo "cabinet-upload: не заданы CABINET_URL/CABINET_TOKEN — загрузка пропущена" >&2
  exit 0
fi

kind="${1:-}"
path="${2:-}"
if [ -z "$kind" ] || [ -z "$path" ]; then
  echo "usage: cabinet-upload.sh run|sca|dast <path>" >&2
  exit 2
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

case "$kind" in
  run)
    run_dir="$path"
    if [ ! -f "$run_dir/meta.json" ]; then
      run_dir="$(ls -d "$path"/*/ 2>/dev/null | sort | tail -1)"
    fi
    if [ -z "$run_dir" ] || [ ! -f "$run_dir/meta.json" ]; then
      echo "cabinet-upload: нет meta.json в $path" >&2
      exit 2
    fi
    python3 - "$run_dir" "$tmp" <<'PY'
import json
import pathlib
import sys

run_dir = pathlib.Path(sys.argv[1])
out = {
    "meta": json.load(open(run_dir / "meta.json", encoding="utf-8")),
    "findings": json.load(open(run_dir / "findings.json", encoding="utf-8")),
}
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    json.dump(out, fh, ensure_ascii=False)
PY
    endpoint="/api/v1/runs"
    ;;
  sca)
    cp "$path" "$tmp"
    endpoint="/api/v1/sca"
    ;;
  dast)
    cp "$path" "$tmp"
    endpoint="/api/v1/dast"
    ;;
  *)
    echo "cabinet-upload: неизвестный тип $kind (run|sca|dast)" >&2
    exit 2
    ;;
esac

resp="$(mktemp)"
trap 'rm -f "$tmp" "$resp"' EXIT
code="$(curl -sS -o "$resp" -w '%{http_code}' -X POST "${url%/}${endpoint}" \
  -H "Authorization: Bearer ${token}" \
  -H 'Content-Type: application/json' \
  --data-binary @"$tmp")"
echo "cabinet: ${kind} → HTTP ${code} $(head -c 200 "$resp")"
[ "$code" = "201" ]
