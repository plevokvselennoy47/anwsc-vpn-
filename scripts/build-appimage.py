#!/usr/bin/env python3
"""Собрать AppImage ANWSC™(ZPN) с корректным размещением WebKit2GTK.

Tauri генерирует собственный build_appimage.sh, но он раскладывает
WebKitWebProcess по абсолютным путям sysroot внутри AppDir. Этот скрипт
собирает AppDir заново и кладёт процессы рядом с libwebkit2gtk-4.1.so.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUNDLE = ROOT / "src-tauri/target/release/bundle"
APPDIR = BUNDLE / "appimage/anwsc-zpn.AppDir"
VERSION = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))["version"]
OUTPUT = BUNDLE / "appimage" / f"anwsc-zpn_{VERSION}_amd64.AppImage"

HOME = Path(os.environ.get("HOME", "/tmp"))
CACHE = Path(
    os.environ.get(
        "ANWSC_TAURI_BUNDLE_CACHE",
        str(HOME / ".var/app/ai.opencode.opencode/cache/tauri"),
    )
)
BUILD_CACHE = Path(os.environ.get("ANWSC_BUILD_CACHE", str(HOME / ".cache/opencode-tauri")))
BIN = BUILD_CACHE / "bin"
SYSROOT = Path(os.environ.get("ANWSC_TAURI_SYSROOT", str(BUILD_CACHE / "tauri-sysroot")))
TRIPLET = os.environ.get("ANWSC_TRIPLET", "x86_64-linux-gnu")
LIB = SYSROOT / "usr/lib" / TRIPLET
LDPATH = Path(os.environ.get("ANWSC_LDPATH", str(BUILD_CACHE / "ldpath")))

APPRUN = CACHE / f"AppRun-{TRIPLET.split('-')[0]}"
LINUXDEPLOY = CACHE / f"linuxdeploy-{TRIPLET.split('-')[0]}.AppImage"
PLUGIN = CACHE / "linuxdeploy-plugin-gtk.sh"
TRAY_LIB = Path(
    os.environ.get(
        "ANWSC_TRAY_LIBRARY_PATH",
        os.environ.get("TRAY_LIBRARY_PATH", str(LIB / "libayatana-appindicator3.so.1")),
    )
)

URLS = {
    APPRUN.name: [
        f"https://github.com/AppImage/AppImageKit/releases/download/continuous/AppRun-{TRIPLET.split('-')[0]}",
        "https://github.com/AppImage/AppImageKit/releases/download/12/AppRun-x86_64",
    ],
    PLUGIN.name: [
        "https://raw.githubusercontent.com/tauri-apps/linuxdeploy-plugin-gtk/master/linuxdeploy-plugin-gtk.sh"
    ],
    LINUXDEPLOY.name: [
        "https://github.com/tauri-apps/binary-releases/releases/download/linuxdeploy/"
        f"linuxdeploy-{TRIPLET.split('-')[0]}.AppImage"
    ],
}

HOOK = """#!/bin/sh
# ANWSC(ZPN): WebSocket/WebKit processes shipped inside the AppImage.
exec_dir="${this_dir:-$(dirname "$0")}/usr/lib/webkit2gtk-4.1"
export WEBKIT_WEB_PROCESS_PATH="$exec_dir/WebKitWebProcess"
export WEBKIT_NETWORK_PROCESS_PATH="$exec_dir/WebKitNetworkProcess"
export WEBKIT_INJECTED_BUNDLE_PATH="$exec_dir/injected-bundle/libwebkit2gtkinjectedbundle.so"
"""


def run_patch_script(script: str) -> None:
    subprocess.run([sys.executable, str(ROOT / "scripts" / script)], check=True)


def download(url: str, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read()
    destination.write_bytes(data)


def ensure_tools() -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    for name, candidates in URLS.items():
        target = CACHE / name
        if target.exists() and target.stat().st_size > 0:
            continue
        last_error: Exception | None = None
        for url in candidates:
            try:
                print(f"Скачивание {url}")
                download(url, target)
                break
            except Exception as error:  # noqa: BLE001 - пробуем запасной URL
                last_error = error
        else:
            raise SystemExit(f"Не удалось скачать {name}: {last_error}")
        target.chmod(0o755)

    # Tauri делает то же самое: отключает проверку FUSE-ветки AppImage.
    with LINUXDEPLOY.open("r+b") as handle:
        handle.seek(8)
        handle.write(b"\x00\x00\x00")

    run_patch_script("patch-linuxdeploy-gtk.py")
    print(f"Инструменты AppImage готовы: {CACHE}")


def copy_usr_tree() -> None:
    source = BUNDLE / "appimage_deb/data/usr"
    if not source.exists():
        candidates = sorted(
            (BUNDLE / "deb").glob("*/data/usr"),
            key=lambda path: path.stat().st_mtime,
        )
        if candidates:
            source = candidates[-1]

    target = APPDIR / "usr"
    if source.exists():
        shutil.copytree(source, target, symlinks=True, dirs_exist_ok=True)
        return

    packages = sorted(
        (BUNDLE / "deb").glob("*.deb"),
        key=lambda path: path.stat().st_mtime,
    )
    if not packages:
        raise SystemExit("Не найдено deb-дерево или установочный пакет для AppImage")
    with tempfile.TemporaryDirectory(dir=BUNDLE) as temporary:
        subprocess.run(["dpkg-deb", "--extract", str(packages[-1]), temporary], check=True)
        shutil.copytree(Path(temporary) / "usr", target, symlinks=True, dirs_exist_ok=True)


def copy_extra_files() -> None:
    if APPRUN.exists():
        shutil.copy2(APPRUN, APPDIR / "AppRun")
        (APPDIR / "AppRun").chmod(0o755)

    if TRAY_LIB.exists() and str(TRAY_LIB) != "0":
        shutil.copy2(TRAY_LIB, APPDIR / "usr/lib" / TRAY_LIB.name)
        if TRAY_LIB.name.endswith(".so.1"):
            link = APPDIR / "usr/lib" / TRAY_LIB.name[:-2]
            if link.exists() or link.is_symlink():
                link.unlink()
            link.symlink_to(TRAY_LIB.name)

    webkit = LIB / "webkit2gtk-4.1"
    webkit_target = APPDIR / "usr/lib/webkit2gtk-4.1"
    for relative in (
        "WebKitWebProcess",
        "WebKitNetworkProcess",
        "injected-bundle/libwebkit2gtkinjectedbundle.so",
    ):
        source = webkit / relative
        if not source.exists():
            continue
        target = webkit_target / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        target.chmod(0o755)

    icon_dir = APPDIR / "usr/share/icons/hicolor/256x256@2/apps"
    icons = sorted(icon_dir.glob("*.png"))
    if icons:
        icon = icons[0]
        shutil.copy2(icon, APPDIR / ".DirIcon")
        link = APPDIR / "anwsc-zpn.png"
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(str(icon.relative_to(APPDIR)))
    desktop_files = sorted((APPDIR / "usr/share/applications").glob("*.desktop"))
    if desktop_files:
        desktop = desktop_files[0]
        link = APPDIR / "anwsc-zpn.desktop"
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(str(desktop.relative_to(APPDIR)))

    hooks = APPDIR / "apprun-hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    hook = hooks / "10-anwsc-webkit.sh"
    hook.write_text(HOOK, encoding="utf-8")
    hook.chmod(0o755)


def prepare_appdir() -> None:
    if APPDIR.exists():
        shutil.rmtree(APPDIR)
    APPDIR.mkdir(parents=True)
    (APPDIR / "usr/bin").mkdir(parents=True, exist_ok=True)
    (APPDIR / "usr/lib").mkdir(parents=True, exist_ok=True)
    copy_usr_tree()
    copy_extra_files()
    print(f"AppDir подготовлен: {APPDIR}")


def build() -> None:
    ensure_tools()
    run_patch_script("make-ldpath.py")
    prepare_appdir()

    if OUTPUT.exists():
        OUTPUT.unlink()

    env = dict(os.environ)
    env["LD_LIBRARY_PATH"] = str(LDPATH)
    env["LD_GTK_LIBRARY_PATH"] = str(LIB)
    env["TRAY_LIBRARY_PATH"] = str(TRAY_LIB)
    env["OUTPUT"] = OUTPUT.name
    env["PATH"] = os.pathsep.join(
        [str(BIN), str(CACHE), str(SYSROOT / "usr/bin"), env.get("PATH", "")]
    )
    env.setdefault("PKG_CONFIG", str(BIN / "pkg-config") if (BIN / "pkg-config").exists() else "pkg-config")
    env.setdefault("PKG_CONFIG_PATH", f"{LIB}/pkgconfig:{SYSROOT}/usr/share/pkgconfig")
    env.setdefault("PKG_CONFIG_SYSROOT_DIR", str(SYSROOT))

    command = [
        str(LINUXDEPLOY),
        "--appimage-extract-and-run",
        "--appdir", str(APPDIR),
        "--plugin", "gtk",
        "--output", "appimage",
    ]
    print("==> linuxdeploy", " ".join(command))
    subprocess.run(command, cwd=BUNDLE / "appimage", env=env, check=True)

    if not OUTPUT.exists() or OUTPUT.stat().st_size == 0:
        raise SystemExit(f"AppImage не создан: {OUTPUT}")
    digest = hashlib.sha256(OUTPUT.read_bytes()).hexdigest()
    print(f"Готово: {OUTPUT} ({OUTPUT.stat().st_size} байт)")
    print(f"SHA256: {digest}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare", action="store_true", help="только скачать инструменты и пропатчить плагин")
    args = parser.parse_args()
    if args.prepare:
        ensure_tools()
        return
    build()


if __name__ == "__main__":
    main()
