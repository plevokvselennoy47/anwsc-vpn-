#!/usr/bin/env bash
# Собрать архив исходников, self-extractor и скопировать нативные артефакты.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OUT_DIR="${ANWSC_OUTPUT_DIR:-$HOME/Загрузки}"
mkdir -p "$OUT_DIR" artifacts

BUNDLE="src-tauri/target/release/bundle"
VERSION="$(python3 -c 'import json; print(json.load(open("package.json", encoding="utf-8"))["version"])')"
APPIMAGE="$BUNDLE/appimage/anwsc-zpn_${VERSION}_amd64.AppImage"
DEB="$BUNDLE/deb/anwsc-zpn_${VERSION}_amd64.deb"
RPM="$BUNDLE/rpm/anwsc-zpn-${VERSION}-1.x86_64.rpm"

for file in "$APPIMAGE" "$DEB" "$RPM"; do
  if [[ ! -s "$file" ]]; then
    echo "ОШИБКА: отсутствует нативный артефакт $file" >&2
    exit 1
  fi
done

echo "==> Копирование нативных артефактов в $OUT_DIR"
cp -f "$APPIMAGE" "$DEB" "$RPM" "$OUT_DIR/"

echo "==> Обновление хешей в README"
python3 scripts/update-readme-hashes.py

echo "==> Архив исходников"
tar -czf "$OUT_DIR/anwsc-zpn-workspace.tar.gz" \
  --exclude=./node_modules \
  --exclude=./dist \
  --exclude=./target \
  --exclude=./src-tauri/target \
  --exclude=./backend/target \
  --exclude=./.git \
  --exclude=./.build \
  --exclude=./artifacts \
  .

echo "==> Self-extractor"
python3 scripts/make_selfextractor.py

{
  echo "# ANWSC™(ZPN) $VERSION"
  echo
  for file in \
    "$OUT_DIR/anwsc-zpn_${VERSION}_amd64.AppImage" \
    "$OUT_DIR/anwsc-zpn_${VERSION}_amd64.deb" \
    "$OUT_DIR/anwsc-zpn-${VERSION}-1.x86_64.rpm" \
    "$OUT_DIR/anwsc-zpn-workspace.tar.gz" \
    "$OUT_DIR/anwsc-zpn-installer.cmd"; do
    printf '%s  %s\n' "$(sha256sum "$file" | cut -d' ' -f1)" "$(basename "$file")"
  done
} > artifacts/CHECKSUMS.txt

echo "==> Проверка релиза"
python3 scripts/verify-release.py

cat artifacts/CHECKSUMS.txt
