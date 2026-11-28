#!/bin/sh
# Единый гейт SGATE для CI: SCA + секреты/ПДн + SAST.
#
#   sgate-gate <репозиторий> [base] [head]
#
# Профили:
#   SGATE_PROFILE=full    Semgrep + gosec + собственные модули
#   SGATE_PROFILE=native  только собственные модули (без Docker и Go)
#   по умолчанию full, если Docker и образы доступны, иначе native.
#
# Код возврата 1 — есть блокирующая находка или сбой проверки, 0 — чисто.
# Сбой анализатора считается блокировкой: «не проверили» != «чисто».

set -u

here=$(cd "$(dirname "$0")" && pwd)
SGATE_HOME="${SGATE_HOME:-$(cd "$here/.." && pwd)}"
export SGATE_HOME

repo="${1:-.}"
base="${2:-}"
head="${3:-HEAD}"
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

status=0
images_ready() {
  # Проверяем ровно те образы (с digest), что указаны в конфиге: наличие
  # другого тега не поможет — docker попытается скачать нужный.
  config="$SGATE_HOME/etc/analyzers.onprem.yaml"
  [ -f "$config" ] || return 1
  for img in $(sed -n 's/^[[:space:]]*image:[[:space:]]*//p' "$config"); do
    docker image inspect "$img" >/dev/null 2>&1 || return 1
  done
  return 0
}

profile="${SGATE_PROFILE:-}"
if [ -z "$profile" ]; then
  profile=native
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 &&
     command -v go >/dev/null 2>&1 && images_ready; then
    profile=full
  fi
fi
case "$profile" in
  full) config="$SGATE_HOME/etc/analyzers.onprem.yaml" ;;
  native) config="$SGATE_HOME/etc/analyzers.native.yaml" ;;
  *)
    echo "неизвестный SGATE_PROFILE=$profile (full|native)" >&2
    exit 2
    ;;
esac

echo "== SGATE: $repo (профиль $profile)"

echo "-- Deps (SCA)"
sca="$tmp/sca.json"
pubkey=""
[ -f "$SGATE_HOME/dataset/pubkey.hex" ] && pubkey=$(cat "$SGATE_HOME/dataset/pubkey.hex")
# shellcheck disable=SC2086
"$SGATE_HOME/bin/deps" scan --repo "$repo" --dataset "$SGATE_HOME/dataset" \
  --max-age 87600h --min-severity HIGH ${pubkey:+--pubkey-hex "$pubkey"} \
  --json "$sca" || true
if [ -s "$sca" ]; then
  if ! python3 "$SGATE_HOME/lib/policy.py" "$sca"; then
    status=1
  fi
else
  echo "Deps не создал отчёт — это сбой проверки, а не «чисто»" >&2
  status=1
fi

echo "-- Guardrail (секреты/ПДн)"
if [ -n "$base" ]; then
  if ! "$SGATE_HOME/bin/guardrail" scan --repo "$repo" --base "$base" --head "$head" \
      --config "$SGATE_HOME/etc/guardrail.yml"; then
    status=1
  fi
else
  echo "базовая ревизия не задана — проверка диффа пропущена (укажите base)" >&2
fi

echo "-- SAST ($profile)"
if ! "$SGATE_HOME/bin/sgate" -repo "$repo" -config "$config" -format text; then
  status=1
fi

echo
if [ "$status" -eq 0 ]; then
  echo "SGATE: чисто"
else
  echo "SGATE: есть блокирующие находки или сбой проверки"
fi
exit "$status"
