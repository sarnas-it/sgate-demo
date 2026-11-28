#!/bin/sh
# Smoke-проверка on-prem установки SGATE.
#
# Проверяет на встроенных фикстурах, что гейт действительно блокирует и
# действительно пропускает — без сети и без Docker:
#   1. SAST: инъекция команды в Go  → блок;
#   2. SAST: чистый Go              → пропуск;
#   3. Guardrail: секрет в диффе    → блок;
#   4. Deps: CRITICAL-зависимость   → блок;
#   5. Deps: исправленная версия    → пропуск.
#
# Код возврата 0 — все проверки совпали, 1 — нет, 2 — нет установки.

set -u

home="${SGATE_HOME:-$(cd "$(dirname "$0")" && pwd)}"
bin="$home/bin"
cfg="$home/etc"
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

pass=0
fail=0
result() {
  # result <ok|FAIL> <название> <пояснение>
  if [ "$1" = ok ]; then
    pass=$((pass + 1))
    printf 'ok   | %-32s | %s\n' "$2" "$3"
  else
    fail=$((fail + 1))
    printf 'FAIL | %-32s | %s\n' "$2" "$3"
  fi
}

if [ ! -x "$bin/sgate" ] || [ ! -x "$bin/deps" ] || [ ! -x "$bin/guardrail" ]; then
  echo "в $bin нет sgate/deps/guardrail — установка неполная" >&2
  exit 2
fi

# --- Фикстуры Go -----------------------------------------------------------
mkdir -p "$tmp/go-vuln" "$tmp/go-clean"
cat >"$tmp/go-vuln/go.mod" <<'EOF'
module example.com/vuln

go 1.22
EOF
cat >"$tmp/go-vuln/main.go" <<'EOF'
package main

import (
	"net/http"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	_ = exec.Command("sh", "-c", host).Run()
}

func main() { http.HandleFunc("/", handler) }
EOF
cat >"$tmp/go-clean/go.mod" <<'EOF'
module example.com/clean

go 1.22
EOF
cat >"$tmp/go-clean/main.go" <<'EOF'
package main

import (
	"net/http"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	_ = r.URL.Query().Get("host")
	_ = exec.Command("ls", "-la").Run()
}

func main() { http.HandleFunc("/", handler) }
EOF

# 1. SAST: уязвимый Go.
"$bin/sgate" -repo "$tmp/go-vuln" -config "$cfg/analyzers.native.yaml" -format json \
  >"$tmp/vuln.json" 2>"$tmp/vuln.log"
rc=$?
if [ "$rc" -eq 1 ] && grep -q 'sgate-taint-command' "$tmp/vuln.json"; then
  result ok "SAST: инъекция команды" "sgate-taint-command, код 1"
else
  result FAIL "SAST: инъекция команды" "код $rc, ожидался 1 с sgate-taint-command"
fi

# 2. SAST: чистый Go.
"$bin/sgate" -repo "$tmp/go-clean" -config "$cfg/analyzers.native.yaml" -format json \
  >"$tmp/clean.json" 2>"$tmp/clean.log"
rc=$?
if [ "$rc" -eq 0 ] && ! grep -q '"rule_id"' "$tmp/clean.json"; then
  result ok "SAST: чистый код" "код 0, находок нет"
else
  result FAIL "SAST: чистый код" "код $rc, ожидался 0 без находок"
fi

# --- Guardrail: секрет в диффе --------------------------------------------
repo="$tmp/secret-repo"
mkdir -p "$repo/lib"
cd "$repo" || exit 2
git init -q
git config user.email smoke@sgate.local
git config user.name smoke
cat >README.md <<'EOF'
smoke
EOF
git add . && git commit -qm init
cat >lib/partner-config.ts <<'EOF'
export const partnerConfig = {
  api_key: "Zx9Qw7Ty2Lm5Np8Rs3Vb6Kd4",
  endpoint: "https://partner.example.com/api",
};
EOF
git add . && git commit -qm leak
"$bin/guardrail" scan --repo "$repo" --base HEAD~1 --head HEAD --config "$cfg/guardrail.yml" \
  >"$tmp/secret.log" 2>&1
rc=$?
cd - >/dev/null || exit 2
if [ "$rc" -ne 0 ] && grep -q 'generic_api_key' "$tmp/secret.log"; then
  result ok "Guardrail: секрет" "остановил, generic_api_key"
else
  result FAIL "Guardrail: секрет" "код $rc, ожидался блок с generic_api_key"
fi

# --- Deps: уязвимая и исправленная зависимость -----------------------------
mk_lock() {
  # mk_lock <каталог> <версия next>
  mkdir -p "$1"
  cat >"$1/package-lock.json" <<EOF
{
  "name": "smoke",
  "lockfileVersion": 3,
  "packages": {
    "": {"dependencies": {"next": "$2"}},
    "node_modules/next": {"version": "$2"}
  }
}
EOF
  (cd "$1" && git init -q && git config user.email smoke@sgate.local &&
    git config user.name smoke && git add . && git commit -qm init)
}

sca_args="--dataset $home/dataset --max-age 87600h --min-severity HIGH"
if [ -f "$home/dataset/pubkey.hex" ]; then
  sca_args="$sca_args --pubkey-hex $(cat "$home/dataset/pubkey.hex")"
fi

mk_lock "$tmp/sca-vuln" "16.3.8"
# shellcheck disable=SC2086
"$bin/deps" scan --repo "$tmp/sca-vuln" $sca_args --json "$tmp/sca-vuln.json" >"$tmp/sca-vuln.log" 2>&1 || true
if [ -s "$tmp/sca-vuln.json" ] && ! python3 "$home/lib/policy.py" "$tmp/sca-vuln.json" >>"$tmp/sca-vuln.log" 2>&1; then
  result ok "Deps: CRITICAL-зависимость" "блок, policy.py вернул 1"
else
  result FAIL "Deps: CRITICAL-зависимость" "ожидался блок (next 16.3.8)"
fi

mk_lock "$tmp/sca-clean" "16.4.5"
# shellcheck disable=SC2086
"$bin/deps" scan --repo "$tmp/sca-clean" $sca_args --json "$tmp/sca-clean.json" >"$tmp/sca-clean.log" 2>&1 || true
if [ -s "$tmp/sca-clean.json" ] && python3 "$home/lib/policy.py" "$tmp/sca-clean.json" >>"$tmp/sca-clean.log" 2>&1; then
  result ok "Deps: исправленная версия" "пропуск, policy.py вернул 0"
else
  result FAIL "Deps: исправленная версия" "ожидался пропуск (next 16.4.5)"
fi

echo
echo "smoke: успешно $pass, провалено $fail"
[ "$fail" -eq 0 ] || exit 1
exit 0
