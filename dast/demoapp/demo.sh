#!/usr/bin/env bash
# Демо DAST на случайном варианте demoapp.
#
# Приложение включает 2–4 уязвимости из набора и пишет ключ в файл, который
# сканер не видит. DAST получает только адрес и учётки; совпадение
# проверяется после прогона. Это защита от «сканирования по ответу».
#
#   ./demo.sh                 # случайный вариант
#   DEMO_SEED=42 ./demo.sh    # воспроизводимый вариант

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
base="http://127.0.0.1:18090"
truth="/tmp/demoapp-truth.json"
work="$(mktemp -d)"
app_pid=""
trap 'kill ${app_pid:-} 2>/dev/null || true; rm -rf "$work"' EXIT

export DEMO_GROUND_TRUTH="$truth"
export LISTEN_ADDR=":18090"

echo "== сборка"
(cd "$here" && go build -o "$work/demoapp" .)
(cd "$root/core" && go build -o "$work/sgatedast" ./cmd/sgatedast)

echo "== запуск стенда"
(cd "$here" && exec "$work/demoapp") >"$work/app.log" 2>&1 &
app_pid=$!
ready=0
for _ in $(seq 1 50); do
  if curl -sf "$base/health" >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.1
done
[ "$ready" = 1 ] || { echo "стенд не поднялся"; cat "$work/app.log"; exit 2; }

login() {
  curl -s -X POST "$base/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$1\",\"password\":\"$2\"}" |
    python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])'
}

export DEMO_TOKEN_ALICE="$(login alice alice-pass)"
export DEMO_TOKEN_BOB="$(login bob bob-pass)"

echo "== DAST: заголовки и матрица ролей"
"$work/sgatedast" passive -scope "$here/scope.yaml" -out "$work/passive.json" >/dev/null 2>&1 || true
"$work/sgatedast" authz -matrix "$here/authz.yaml" -out "$work/authz.json" -block high >/dev/null 2>&1 || true

echo "== DAST: незакрытые ручки и перебор пароля"
DAST_CONFIRM=1 "$work/sgatedast" anon -config "$here/anon.yaml" -out "$work/anon.json" -block high >/dev/null 2>&1 || true
DAST_CONFIRM=1 "$work/sgatedast" brute -config "$here/brute.yaml" -out "$work/brute.json" -block high >/dev/null 2>&1 || true

echo "== DAST: активные пробы"
xss_body="$(curl -s "$base/hello?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E" || true)"
traversal_body="$(curl -s "$base/files?name=../main.go" || true)"
ssrf_body="$(curl -s "$base/fetch?url=$base/health" || true)"

echo "== сверка с ключом (ключ сканеру не передавался)"
python3 - "$truth" "$work/authz.json" "$work/anon.json" "$work/brute.json" "$xss_body" "$traversal_body" "$ssrf_body" <<'PY'
import json
import sys

truth_path, authz_path, anon_path, brute_path, xss, traversal, ssrf = sys.argv[1:8]
truth = json.load(open(truth_path))
active = set(truth.get("active") or [])

def load(path):
    try:
        return json.load(open(path)) or []
    except Exception:
        return []

findings = load(authz_path) + load(anon_path)
brute = load(brute_path)

found = set()
for f in findings:
    url = f.get("file", "")
    if "/api/projects/2" in url:
        found.add("VULN-01")
    if "/api/tasks/2" in url:
        found.add("VULN-02")
if "<script>alert(1)</script>" in xss:
    found.add("VULN-03")
if "ok" in ssrf and "forbidden" not in ssrf:
    found.add("VULN-04")
if "package main" in traversal:
    found.add("VULN-05")
if any("/api/debug/users" in f.get("file", "") for f in findings):
    found.add("VULN-07")

names = {
    "VULN-01": "IDOR: чужой проект",
    "VULN-02": "IDOR: чужая задача",
    "VULN-03": "XSS: /hello",
    "VULN-04": "SSRF: /fetch",
    "VULN-05": "Path traversal: /files",
    "VULN-07": "Ручка без авторизации",
}
tp = fn = fp = 0
print(f"вариант seed={truth.get('seed')}")
print(f"{'ID':8} {'уязвимость':24} {'в варианте':10} {'найдено':8} итог")
for vid in names:
    on = vid in active
    got = vid in found
    if on and got:
        verdict, tp = "TP", tp + 1
    elif on and not got:
        verdict, fn = "ПРОПУСК", fn + 1
    elif not on and got:
        verdict, fp = "ЛОЖНО", fp + 1
    else:
        verdict = "—"
    print(f"{vid:8} {names[vid]:24} {'да' if on else 'нет':10} {'да' if got else 'нет':8} {verdict}")

print()
print(f"итог: TP {tp}, пропущено {fn}, ложно {fp}")

# Перебор пароля: слабый пароль alice и отсутствие блокировки в demoapp
# включены всегда, поэтому сверяются отдельно от случайного варианта.
weak = [f for f in brute if f.get("rule_id") == "brute-weak-password"]
lockout = [f for f in brute if f.get("rule_id") == "brute-no-lockout"]
print()
print("перебор пароля (demoapp всегда):")
print(f"  слабый пароль alice: {'найден' if any('alice' in f.get('message','') for f in weak) else 'ПРОПУСК'}")
print(f"  ограничение попыток: {'есть' if not lockout else 'НЕТ (находка)'}")
if not weak:
    fn += 1
raise SystemExit(0 if fn == 0 and fp == 0 else 1)
PY

echo
echo "== код включённых уязвимостей"
for id in $(python3 -c 'import json,sys;print(" ".join(json.load(open(sys.argv[1]))["active"]))' "$truth"); do
  grep -n "$id" "$here/main.go" | grep -v 'vulnIDs' | sed 's/^/  main.go:/'
done
