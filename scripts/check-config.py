#!/usr/bin/env python3
"""Проверить согласованность версий, конфигурации и брендинга ANWSC™(ZPN)."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = re.compile(r"^\d+\.\d+\.\d+$")
TEXT_SUFFIXES = {
    ".ts", ".tsx", ".rs", ".json", ".toml", ".md", ".yml", ".yaml",
    ".sh", ".py", ".html", ".css", ".js", ".lock", ".gitignore",
}
TEXT_NAMES = {"release", "Dockerfile", ".gitignore"}
SKIP_DIRS = {"git", ".git", ".build", "artifacts", "dist", "node_modules", "target", "__pycache__"}
FORBIDDEN = re.compile("h" + "app", re.IGNORECASE)


def read(relative: str) -> str:
    path = ROOT / relative
    if not path.exists():
        raise SystemExit(f"Отсутствует файл: {relative}")
    return path.read_text(encoding="utf-8")


def require(pattern: str, relative: str, expected: str) -> None:
    content = read(relative)
    matches = re.findall(pattern, content, flags=re.MULTILINE)
    found = {"".join(match) if isinstance(match, tuple) else match for match in matches}
    if expected not in found:
        raise SystemExit(f"{relative}: ожидалась версия {expected}, найдено {sorted(found) or 'ничего'}")


def iter_text_files():
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        if path.name in TEXT_NAMES or path.suffix in TEXT_SUFFIXES:
            yield path, relative


def main() -> None:
    package = json.loads(read("package.json"))
    version = package.get("version", "")
    if not VERSION.match(version):
        raise SystemExit(f"Некорректная версия в package.json: {version}")

    require(r'"version"\s*:\s*"(\d+\.\d+\.\d+)"', "package-lock.json", version)
    require(r'"version"\s*:\s*"(\d+\.\d+\.\d+)"', "src-tauri/tauri.conf.json", version)
    require(r'version\s*=\s*"(\d+\.\d+\.\d+)"', "src-tauri/Cargo.toml", version)
    require(
        r'name\s*=\s*"anwsc-zpn"\nversion\s*=\s*"(\d+\.\d+\.\d+)"',
        "src-tauri/Cargo.lock", version,
    )
    require(r'pub const APP_VERSION: &str = "(\d+\.\d+\.\d+)"', "src-tauri/src/updater.rs", version)
    require(r"export const APP_VERSION = '(\d+\.\d+\.\d+)'", "src/lib/version.ts", version)
    require(r'version\s*=\s*"(\d+\.\d+\.\d+)"', "backend/Cargo.toml", version)
    require(
        r'name\s*=\s*"anwsc-zpn-backend"\nversion\s*=\s*"(\d+\.\d+\.\d+)"',
        "backend/Cargo.lock", version,
    )
    require(r'image:\s*anwsc-zpn-backend:(\d+\.\d+\.\d+)', "backend/docker-compose.yml", version)
    require(r'const VERSION: &str = "(\d+\.\d+\.\d+)"', "backend/src/main.rs", version)

    release = json.loads(read("release"))
    if release.get("version") != version:
        raise SystemExit(f"release: версия {release.get('version')} != {version}")
    for platform in ("linux", "macos", "windows"):
        section = release.get(platform, {})
        for channel, entry in section.items():
            if isinstance(entry, dict) and "version" in entry and entry["version"] != version:
                raise SystemExit(f"release.{platform}.{channel}: версия {entry['version']} != {version}")

    markers = {
        "src-tauri/src/backend_container.rs": ["BackendContainer", "ANWSC_BACKEND_TOKEN"],
        "src-tauri/src/main.rs": ["get_backend_status", "stop_backend_command"],
        "src-tauri/src/config.rs": ["container_backend"],
        "src/types.ts": ["BackendStatus", "containerBackend"],
        "src/lib/settings.ts": ["containerBackend", "container_backend"],
    }
    for relative, values in markers.items():
        content = read(relative)
        for value in values:
            if value not in content:
                raise SystemExit(f"{relative}: отсутствует маркер {value}")

    offenders = []
    for path, relative in iter_text_files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if FORBIDDEN.search(text):
            offenders.append(str(relative))
    if offenders:
        raise SystemExit("Найдены упоминания старого бренда: " + ", ".join(offenders))

    print(f"OK: версии согласованы ({version}), конфигурация и брендинг в порядке")


if __name__ == "__main__":
    main()
