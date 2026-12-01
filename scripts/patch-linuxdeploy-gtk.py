#!/usr/bin/env python3
"""Сделать linuxdeploy-plugin-gtk совместимым с локальным sysroot.

Патч идемпотентен: добавляет явные каталоги модулей в вызовы query-утилит,
прописывает пути к WebKit-процессам внутри AppDir и закрепляет mtime в будущем,
чтобы `wget -N` Tauri не перезаписал плагин.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

HOME = Path(os.environ.get("HOME", "/tmp"))
DEFAULT_CACHE = HOME / ".var/app/ai.opencode.opencode/cache/tauri"
if not DEFAULT_CACHE.exists():
    DEFAULT_CACHE = Path(os.environ.get("XDG_CACHE_HOME", str(HOME / ".cache"))) / "tauri"

CACHE = Path(os.environ.get("ANWSC_TAURI_BUNDLE_CACHE", str(DEFAULT_CACHE)))
PLUGIN = CACHE / "linuxdeploy-plugin-gtk.sh"

PATCHES = (
    ('"$gtk3_immodules_query" >', '"$gtk3_immodules_query" "$gtk3_immodulesdir"/*.so >'),
    ('"$gdk_pixbuf_query" >', '"$gdk_pixbuf_query" "$gdk_pixbuf_moduledir"/*.so >'),
    # pkg-config возвращает абсолютный путь sysroot; копирование с --parents
    # складывает схемы в AppDir/home/f7/..., где GLib их не найдёт.
    (
        'copy_tree "$glib_schemasdir" "$APPDIR/"\nglib-compile-schemas "$APPDIR/$glib_schemasdir"',
        r'''mkdir -p "$APPDIR/usr/share/glib-2.0/schemas"
cp "$glib_schemasdir"/*.xml --archive --target-directory="$APPDIR/usr/share/glib-2.0/schemas" $verbose || true
cp "$glib_schemasdir"/gschema.override --archive --target-directory="$APPDIR/usr/share/glib-2.0/schemas" $verbose || true
glib-compile-schemas "$APPDIR/usr/share/glib-2.0/schemas"''',
    ),
    (
        r'export GSETTINGS_SCHEMA_DIR="\$APPDIR/$glib_schemasdir"',
        r'export GSETTINGS_SCHEMA_DIR="\$APPDIR/usr/share/glib-2.0/schemas"',
    ),
    ('chmod +w "$APPDIR"/usr/lib64 || true', 'chmod +w "$APPDIR"/usr/lib64 2>/dev/null || true'),
)

WEBKIT_MARKER = "# ANWSC(ZPN): WebKit process paths inside AppDir"
WEBKIT_HOOK = f"""
{WEBKIT_MARKER}
if [ -n "${{APPDIR:-}}" ] && [ -d "$APPDIR/usr/lib/webkit2gtk-4.1" ]; then
    export WEBKIT_WEB_PROCESS_PATH="$APPDIR/usr/lib/webkit2gtk-4.1/WebKitWebProcess"
    export WEBKIT_NETWORK_PROCESS_PATH="$APPDIR/usr/lib/webkit2gtk-4.1/WebKitNetworkProcess"
    export WEBKIT_INJECTED_BUNDLE_PATH="$APPDIR/usr/lib/webkit2gtk-4.1/injected-bundle/libwebkit2gtkinjectedbundle.so"
fi
"""


def main() -> None:
    if not PLUGIN.exists():
        print(f"Плагин ещё не скачан: {PLUGIN}; патч будет применён при сборке AppImage")
        return

    content = PLUGIN.read_text(encoding="utf-8")
    updated = content
    for old, new in PATCHES:
        updated = updated.replace(old, new)
    if WEBKIT_MARKER not in updated:
        updated += WEBKIT_HOOK
    if updated != content:
        PLUGIN.write_text(updated, encoding="utf-8")
        print(f"Пропатчен: {PLUGIN}")
    else:
        print(f"Плагин уже пропатчен: {PLUGIN}")

    PLUGIN.chmod(0o755)
    future = datetime(2030, 1, 1, tzinfo=timezone.utc).timestamp()
    os.utime(PLUGIN, (future, future))


if __name__ == "__main__":
    main()
