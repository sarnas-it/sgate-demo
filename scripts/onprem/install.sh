#!/usr/bin/env bash
# Установка on-prem пакета SGATE.
#
#   ./install.sh [--prefix /opt/sgate] [--smoke]
#
# Копирует пакет в каталог установки, проверяет бинарники и, с --smoke,
# прогоняет smoke-проверку. Сеть не используется.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
prefix="/opt/sgate"
run_smoke=0

usage() {
  cat <<'EOF'
usage: ./install.sh [--prefix DIR] [--smoke]

  --prefix DIR  каталог установки (по умолчанию /opt/sgate)
  --smoke       после установки прогнать smoke-проверку
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)
      [ $# -ge 2 ] || { echo "после --prefix нужен каталог" >&2; exit 2; }
      prefix="$2"
      shift 2
      ;;
    --smoke)
      run_smoke=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "неизвестный аргумент: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$prefix" = "$here" ]; then
  echo "каталог установки совпадает с распакованным пакетом — распакуйте в другое место" >&2
  exit 2
fi

if [ ! -w "$(dirname "$prefix")" ] && [ ! -w "$prefix" ]; then
  echo "нет прав на $prefix: запустите под root или укажите --prefix \$HOME/sgate" >&2
  exit 2
fi

echo "== установка в $prefix"
mkdir -p "$prefix"
cp -a "$here"/. "$prefix"/
chmod +x "$prefix"/bin/* "$prefix"/smoke.sh "$prefix"/sgate-gate 2>/dev/null || true

# Проверка, что бинарники запускаются.
if ! "$prefix/bin/sgate" catalog >/dev/null 2>&1; then
  echo "sgate не запускается — установка неполная" >&2
  exit 2
fi
for tool in deps guardrail; do
  if [ ! -x "$prefix/bin/$tool" ]; then
    echo "нет $prefix/bin/$tool — пакет собран неполно" >&2
    exit 2
  fi
done

# Симлинк в PATH, если это возможно без root.
if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
  ln -sf "$prefix/bin/sgate-gate" /usr/local/bin/sgate-gate
  echo "команда: /usr/local/bin/sgate-gate"
else
  echo "команда: $prefix/bin/sgate-gate (добавьте $prefix/bin в PATH)"
fi

# Полный профиль требует предзагруженных образов.
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  missing=""
  docker image ls --format '{{.Repository}}' | grep -qx 'semgrep/semgrep' || missing="$missing semgrep/semgrep"
  docker image ls --format '{{.Repository}}' | grep -qx 'securego/gosec' || missing="$missing securego/gosec"
  if [ -n "$missing" ]; then
    echo
    echo "ВНИМАНИЕ: нет образов:$missing"
    echo "Полный профиль (Semgrep, gosec) недоступен; sgate-gate будет работать в нативном."
    echo "Как перенести образы — docs/08-onprem-install.md, раздел «Образы анализаторов»."
  fi
else
  echo
  echo "Docker недоступен: sgate-gate будет работать в нативном профиле (ast/taint/astpy)."
fi

echo
echo "Дальше:"
echo "  $prefix/bin/sgate-gate <репозиторий> [base] [head]"
echo "  $prefix/smoke.sh          # проверка установки"
if [ "$run_smoke" -eq 1 ]; then
  echo
  SGATE_HOME="$prefix" "$prefix/smoke.sh"
fi
