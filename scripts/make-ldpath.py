#!/usr/bin/env python3
"""Собрать минимальный LD_LIBRARY_PATH для запуска Tauri-приложения и AppImage."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SYSROOT = Path(os.environ.get("ANWSC_TAURI_SYSROOT", str(Path.home() / ".cache/opencode-tauri/tauri-sysroot")))
TRIPLET = os.environ.get("ANWSC_TRIPLET", "x86_64-linux-gnu")
LIB = SYSROOT / "usr/lib" / TRIPLET
LDPATH = Path(os.environ.get("ANWSC_LDPATH", str(SYSROOT.parent / "ldpath")))
BINARY = Path(os.environ.get("ANWSC_BINARY", str(ROOT / "src-tauri/target/release/anwsc-zpn")))

LOADER = Path("/lib64/ld-linux-x86-64.so.2")
if not LOADER.exists():
    LOADER = Path("ld-linux-x86-64.so.2")

extras = [
    LIB / "webkit2gtk-4.1/WebKitNetworkProcess",
    LIB / "webkit2gtk-4.1/WebKitWebProcess",
    LIB / "webkit2gtk-4.1/injected-bundle/libwebkit2gtkinjectedbundle.so",
    LIB / "libayatana-appindicator3.so.1",
    SYSROOT / "usr/bin/pkgconf",
    SYSROOT / "usr/bin/gtk-query-immodules-3.0",
    SYSROOT / "usr/bin/gdk-pixbuf-query-loaders",
    LIB / "libcolord.so.2",
]
extras += list((LIB / "gtk-3.0/3.0.0/printbackends").glob("*.so"))
extras += list((LIB / "gdk-pixbuf-2.0/2.10.0/loaders").glob("*.so"))

env = dict(os.environ)
env["LD_LIBRARY_PATH"] = f"{LIB}:{SYSROOT / 'lib' / TRIPLET}"
pattern = re.compile(r"\s*(\S+)\s+=>\s+(/\S+)")

paths: dict[str, Path] = {}
for target in [BINARY, *extras]:
    if not target.exists():
        continue
    result = subprocess.run(
        [str(LOADER), "--list", str(target)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    for line in result.stdout.splitlines():
        match = pattern.match(line)
        if match and match.group(2).startswith(str(SYSROOT)):
            paths[match.group(1)] = Path(match.group(2)).resolve()

if LDPATH.exists():
    shutil.rmtree(LDPATH)
LDPATH.mkdir(parents=True, exist_ok=True)
for name, source in sorted(paths.items()):
    (LDPATH / name).symlink_to(source)

print(f"Linked {len(paths)} libraries into {LDPATH}")
for name in sorted(path.name for path in LDPATH.iterdir()):
    print(" ", name)
