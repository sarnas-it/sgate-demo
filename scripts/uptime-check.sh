#!/usr/bin/env bash
# Проверка доступности кабинета: код 0 — отвечает, 1 — сбой.
# При сбое, если задан ALERT_WEBHOOK, отправляет JSON {"text": "..."}.
#
#   SGATE_HEALTH_URL=https://sarnas.ru/sgate/healthz \
#   ALERT_WEBHOOK=https://hooks.example/... scripts/uptime-check.sh
#
# Ставить в cron каждые 5 минут:
#   */5 * * * * SGATE_HEALTH_URL=... ALERT_WEBHOOK=... /sarnas/sgate-cabinet/uptime-check.sh

set -euo pipefail

url="${SGATE_HEALTH_URL:-https://sarnas.ru/sgate/healthz}"
webhook="${ALERT_WEBHOOK:-}"
timeout="${HEALTH_TIMEOUT:-10}"

code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time "$timeout" "$url" 2>/dev/null || echo 000)"
if [ "$code" = "200" ]; then
  echo "$(date -Is) ok $url"
  exit 0
fi

msg="SGATE: $url отвечает $code"
echo "$(date -Is) FAIL $msg" >&2
if [ -n "$webhook" ]; then
  curl -sS -m "$timeout" -X POST -H 'Content-Type: application/json' \
    --data "{\"text\":\"$msg\"}" "$webhook" >/dev/null 2>&1 || true
fi
exit 1
