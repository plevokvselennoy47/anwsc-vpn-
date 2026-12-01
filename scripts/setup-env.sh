#!/usr/bin/env bash
# Подготовить окружение сборки ANWSC™(ZPN): npm-зависимости, иконки,
# конфигурационную проверку и (при наличии) локальный sysroot WebKit2GTK.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
mkdir -p .build artifacts

CACHE="${ANWSC_BUILD_CACHE:-$HOME/.cache/opencode-tauri}"
SYSROOT="${ANWSC_TAURI_SYSROOT:-$CACHE/tauri-sysroot}"
BIN="$CACHE/bin"
LDPATH="$CACHE/ldpath"
BUNDLE_CACHE="${ANWSC_TAURI_BUNDLE_CACHE:-}"

if [[ -z "$BUNDLE_CACHE" ]]; then
  if [[ -d "$HOME/.var/app/ai.opencode.opencode/cache/tauri" ]]; then
    BUNDLE_CACHE="$HOME/.var/app/ai.opencode.opencode/cache/tauri"
  else
    BUNDLE_CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/tauri"
  fi
fi

# Node.js: сначала системный, затем известный sandbox-путь.
NODE_BIN=""
if command -v node >/dev/null 2>&1; then
  NODE_BIN="$(dirname "$(command -v node)")"
elif [[ -x /tmp/opencode/tools/node-v22.14.0-linux-x64/bin/node ]]; then
  NODE_BIN="/tmp/opencode/tools/node-v22.14.0-linux-x64/bin"
fi
if [[ -z "$NODE_BIN" ]]; then
  echo "ОШИБКА: Node.js 18+ не найден" >&2
  exit 1
fi

PATH_PARTS="$NODE_BIN:$BIN:$HOME/.cargo/bin:$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export PATH="$PATH_PARTS"

if ! command -v python3 >/dev/null 2>&1; then
  echo "ОШИБКА: python3 не найден" >&2
  exit 1
fi

if [[ "${ANWSC_SKIP_NPM_CI:-0}" != "1" && -f package-lock.json ]]; then
  echo "==> npm ci"
  npm ci --no-audit --no-fund
fi

echo "==> Иконки и проверка конфигурации"
python3 scripts/generate-icons.py >/dev/null
python3 scripts/check-config.py

HAVE_SYSROOT=0
PKG_CONFIG_BIN="$(command -v pkg-config || true)"
TRIPLET="x86_64-linux-gnu"
if command -v dpkg-architecture >/dev/null 2>&1; then
  TRIPLET="$(dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null || echo "$TRIPLET")"
fi
LIB="$SYSROOT/usr/lib/$TRIPLET"
GCC_DIR=""
if [[ -d "$SYSROOT/usr/lib/gcc/$TRIPLET" ]]; then
  GCC_DIR="$(find "$SYSROOT/usr/lib/gcc/$TRIPLET" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
fi

if [[ -x "$SYSROOT/usr/bin/pkg-config" && -d "$LIB/pkgconfig" ]]; then
  HAVE_SYSROOT=1
  mkdir -p "$BIN" "$LDPATH"
  echo "==> Генерация wrapper-ов для sysroot: $SYSROOT"

  cat > "$BIN/pkg-config" <<EOF
#!/bin/sh
ROOT=\${ANWSC_TAURI_SYSROOT:-$SYSROOT}
LD_LIBRARY_PATH="\$ROOT/usr/lib/$TRIPLET:\$ROOT/lib/$TRIPLET\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}" \\
  exec "\$ROOT/usr/bin/pkg-config" "\$@"
EOF
  chmod +x "$BIN/pkg-config"

  cat > "$BIN/cc" <<'PY'
#!/usr/bin/env python3
"""gcc-совместимый драйвер вокруг rust-lld для сборки Tauri без системного gcc."""
import glob
import os
import sys

root = os.environ.get("ANWSC_TAURI_SYSROOT", "")
triplet = os.environ.get("ANWSC_TRIPLET", "x86_64-linux-gnu")
lib = os.path.join(root, "usr/lib", triplet)
gcc_versions = sorted(glob.glob(os.path.join(root, "usr/lib/gcc", triplet, "*")))
gcc = os.environ.get("ANWSC_GCC_DIR", gcc_versions[-1] if gcc_versions else "")

lld = os.environ.get("ANWSC_LLD", "")
if not lld:
    rustup = os.environ.get("RUSTUP_HOME", os.path.expanduser("~/.rustup"))
    patterns = [
        os.path.join(rustup, "toolchains", "*", "lib", "rustlib", "*", "bin", "gcc-ld", "ld.lld"),
        os.path.join(rustup, "toolchains", "*", "lib", "rustlib", "*", "bin", "rust-lld"),
    ]
    for pattern in patterns:
        found = sorted(glob.glob(pattern))
        if found:
            lld = found[-1]
            break
if not lld:
    lld = "ld.lld"

args = []
for arg in sys.argv[1:]:
    if arg in ("-fuse-ld=lld", "-nodefaultlibs", "-pthread", "-m64"):
        continue
    if arg.startswith("-B") and "gcc-ld" in arg:
        continue
    if arg.startswith("-Wl,"):
        args.extend(arg[4:].split(","))
        continue
    args.append(arg)

prefix = ["-L" + lib]
if gcc:
    prefix.append("-L" + gcc)
prefix.append("-L/usr/lib/x86_64-linux-gnu")

shared = "-shared" in args
if not shared and gcc:
    start = [lib + "/Scrt1.o", lib + "/crti.o", gcc + "/crtbeginS.o"]
    end = [gcc + "/crtendS.o", lib + "/crtn.o"]
elif not shared:
    start = [lib + "/Scrt1.o", lib + "/crti.o"]
    end = [lib + "/crtn.o"]
else:
    start = []
    end = []

if not shared:
    insert = 0
    args[insert:insert] = start + ["-dynamic-linker", "/lib64/ld-linux-x86-64.so.2"]

os.execvp(lld, [lld] + prefix + args + end)
PY
  chmod +x "$BIN/cc"

  for tool in gtk-query-immodules-3.0 gdk-pixbuf-query-loaders; do
    if [[ -x "$SYSROOT/usr/bin/$tool" ]]; then
      ln -sf "$SYSROOT/usr/bin/$tool" "$BIN/$tool"
    fi
  done

  PKG_CONFIG_BIN="$BIN/pkg-config"
else
  echo "ВНИМАНИЕ: локальный sysroot не найден ($SYSROOT)."
  echo "          Будут использованы системные GTK3/WebKit2GTK pkg-config пакеты."
  if ! command -v pkg-config >/dev/null 2>&1; then
    echo "ОШИБКА: pkg-config не найден" >&2
    exit 1
  fi
  PKG_CONFIG_BIN="$(command -v pkg-config)"
fi

cat > .build/env.sh <<EOF
# Сгенерировано scripts/setup-env.sh — не редактируйте вручную.
export ANWSC_BUILD_CACHE="$CACHE"
export ANWSC_TAURI_SYSROOT="$SYSROOT"
export ANWSC_TRIPLET="$TRIPLET"
export ANWSC_LDPATH="$LDPATH"
export ANWSC_TAURI_BUNDLE_CACHE="$BUNDLE_CACHE"
export ANWSC_GCC_DIR="$GCC_DIR"
export PATH="$PATH_PARTS"
export PKG_CONFIG="$PKG_CONFIG_BIN"
EOF

if [[ "$HAVE_SYSROOT" == "1" ]]; then
  cat >> .build/env.sh <<EOF
export PKG_CONFIG_PATH="$LIB/pkgconfig:$SYSROOT/usr/share/pkgconfig"
export PKG_CONFIG_SYSROOT_DIR="$SYSROOT"
export RUSTFLAGS="-C linker=$BIN/cc"
export LD_GTK_LIBRARY_PATH="$LIB"
# Tauri-owned build_appimage.sh не умеет перезаписывать уже существующий
# libayatana-appindicator3.so из deb-дерева, поэтому его шаг копирования
# отключаем; наш build-appimage.py добавляет библиотеку корректно.
export ANWSC_TRAY_LIBRARY_PATH="$LIB/libayatana-appindicator3.so.1"
export TRAY_LIBRARY_PATH=0
EOF
fi

echo "==> Подготовка плагинов AppImage"
python3 scripts/build-appimage.py --prepare

echo "Готово. Подключите окружение: . .build/env.sh"
