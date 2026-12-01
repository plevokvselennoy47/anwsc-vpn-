#!/usr/bin/env bash
# Полный конвейер ANWSC™(ZPN): окружение -> проверки -> Tauri -> AppImage -> релиз.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ "${ANWSC_SKIP_SETUP:-0}" != "1" ]]; then
  echo "==> Настройка окружения"
  bash scripts/setup-env.sh
fi

# shellcheck disable=SC1091
. .build/env.sh

echo "==> Проверка конфигурации"
python3 scripts/check-config.py

echo "==> TypeScript и Vite"
npm run typecheck
npm run build

echo "==> Rust checks/tests"
cargo check --manifest-path src-tauri/Cargo.toml
cargo test --manifest-path src-tauri/Cargo.toml
cargo check --manifest-path backend/Cargo.toml
cargo test --manifest-path backend/Cargo.toml

echo "==> Tauri bundle (deb/rpm/appimage)"
npm run tauri:build

echo "==> Исправленный AppImage"
python3 scripts/build-appimage.py

echo "==> Упаковка релиза"
bash scripts/package-release.sh

echo "ГОТОВО: артефакты в ${ANWSC_OUTPUT_DIR:-$HOME/Загрузки}"
