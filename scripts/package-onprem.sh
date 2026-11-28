#!/usr/bin/env bash
# Собирает on-prem пакет SGATE: бинарники, конфиги, правила, офлайн-базы,
# установщик и smoke-проверку. Результат — dist/sgate-onprem-<version>/
# и .tar.gz с sha256.
#
#   scripts/package-onprem.sh
#
# Переменные:
#   DEPS_SRC, GUARDRAIL_SRC — исходники Deps и Guardrail
#   VERSION                 — версия пакета (по умолчанию дата + короткий SHA)
#   OUT                     — каталог сборки (по умолчанию dist/)

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
deps_src="${DEPS_SRC:-$HOME/GolandProjects/repo-review-research/deps}"
guardrail_src="${GUARDRAIL_SRC:-$HOME/GolandProjects/guardrail}"
out="${OUT:-$root/dist}"
version="${VERSION:-$(date +%Y%m%d)-$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo dev)}"
stage="$out/sgate-onprem-$version"

for src in "$deps_src" "$guardrail_src"; do
  [ -d "$src" ] || {
    echo "нет исходников: $src (укажите DEPS_SRC / GUARDRAIL_SRC)" >&2
    exit 2
  }
done

echo "== пакет $version"
rm -rf "$stage"
mkdir -p "$stage"/{bin,etc,lib,dataset,docs,analyzers/astpy,sast-rules}

build() {
  # build <каталог> <пакет> <выход>
  (cd "$1" && CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o "$3" "$2")
}

echo "-- sgate"
build "$root/core" ./cmd/sgate "$stage/bin/sgate"
echo "-- анализаторы"
build "$root/analyzers/ast" . "$stage/bin/sgate-ast"
build "$root/analyzers/taint" . "$stage/bin/sgate-taint"
build "$root/analyzers/ssa" . "$stage/bin/sgate-ssa"
echo "-- deps и guardrail"
build "$deps_src" ./cmd/deps "$stage/bin/deps"
build "$guardrail_src" ./cmd/guardrail "$stage/bin/guardrail"

echo "-- конфиги и правила"
cp "$root/core/analyzers.onprem.yaml" "$root/core/analyzers.native.yaml" "$stage/etc/"
cp "$root/guardrail.yml" "$stage/etc/guardrail.yml"
cp "$root/scripts/policy.py" "$stage/lib/policy.py"
cp -a "$root/sast-rules/." "$stage/sast-rules/"
cp "$root/analyzers/astpy/main.py" "$root/analyzers/astpy/rules.py" "$stage/analyzers/astpy/"
cp -a "$root/fixtures/osv-dataset/." "$stage/dataset/"

echo "-- установка и smoke"
cp "$root/scripts/onprem/install.sh" "$stage/install.sh"
cp "$root/scripts/onprem/smoke.sh" "$stage/smoke.sh"
cp "$root/scripts/onprem/gate.sh" "$stage/bin/sgate-gate"
chmod +x "$stage"/install.sh "$stage"/smoke.sh "$stage"/bin/*

echo "-- документы"
for doc in 01-one-pager.md 02-pilot-plan.md 03-runbook.md 08-onprem-install.md; do
  [ -f "$root/docs/$doc" ] && cp "$root/docs/$doc" "$stage/docs/"
done

printf '%s\n' "$version" >"$stage/VERSION"

echo "-- архив"
tar -C "$out" -czf "$out/sgate-onprem-$version.tar.gz" "sgate-onprem-$version"
(cd "$out" && sha256sum "sgate-onprem-$version.tar.gz" >"sgate-onprem-$version.tar.gz.sha256")

echo
echo "готово: $out/sgate-onprem-$version.tar.gz"
du -h "$out/sgate-onprem-$version.tar.gz" | awk '{print "размер: "$1}'
echo "проверка: $out/sgate-onprem-$version.tar.gz.sha256"
