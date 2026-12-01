#!/usr/bin/env python3
"""Увеличить версию ANWSC™(ZPN) и добавить запись в release-ленту.

Пример:
    python3 scripts/bump-version.py --part patch --details "- Исправление импорта Socks"
    python3 scripts/bump-version.py --part minor --details "- Новая функция" \
        --link https://example.com/anwsc-zpn-installer.cmd
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")

FILES = {
    "package.json": r'("version"\s*:\s*")(\d+\.\d+\.\d+)(")',
    "package-lock.json": r'("version"\s*:\s*")(\d+\.\d+\.\d+)(")',
    "src-tauri/tauri.conf.json": r'("version"\s*:\s*")(\d+\.\d+\.\d+)(")',
    "src-tauri/Cargo.toml": r'(version\s*=\s*")(\d+\.\d+\.\d+)(")',
    "src-tauri/Cargo.lock": r'(name\s*=\s*"anwsc-zpn"\nversion\s*=\s*")(\d+\.\d+\.\d+)(")',
    "src-tauri/src/updater.rs": r'(pub const APP_VERSION: &str = ")(\d+\.\d+\.\d+)(")',
    "src/lib/version.ts": r"(export const APP_VERSION = ')(\d+\.\d+\.\d+)(')",
    "backend/Cargo.toml": r'(version\s*=\s*")(\d+\.\d+\.\d+)(")',
    "backend/Cargo.lock": r'(name\s*=\s*"anwsc-zpn-backend"\nversion\s*=\s*")(\d+\.\d+\.\d+)(")',
    "backend/docker-compose.yml": r'(image:\s*anwsc-zpn-backend:)(\d+\.\d+\.\d+)()',
    "backend/src/main.rs": r'(const VERSION: &str = ")(\d+\.\d+\.\d+)(")',
    "README.md": r"(\*\*Текущая версия: )(\d+\.\d+\.\d+)(\.\*\*)",
    "artifacts/CHECKSUMS.txt": r"(# ANWSC™\(ZPN\) )(\d+\.\d+\.\d+)()",
}


def read_text(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def write_text(relative: str, content: str) -> None:
    (ROOT / relative).write_text(content, encoding="utf-8")


def current_version() -> str:
    match = re.search(FILES["src/lib/version.ts"], read_text("src/lib/version.ts"))
    if not match:
        raise SystemExit("Не удалось определить текущую версию из src/lib/version.ts")
    return match.group(2)


def bump(version: str, part: str) -> str:
    major, minor, patch = (int(value) for value in version.split("."))
    if part == "major":
        return f"{major + 1}.0.0"
    if part == "minor":
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def replace_version(pattern: str, content: str, new: str, count: int = 1) -> tuple[str, int]:
    return re.subn(pattern, lambda match: f"{match.group(1)}{new}{match.group(3)}", content, count=count)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--part", choices=("patch", "minor", "major"), default="patch")
    parser.add_argument("--details", required=True, help="описание обновления для release-ленты")
    parser.add_argument("--date", default=date.today().isoformat(), help="дата записи (YYYY-MM-DD)")
    parser.add_argument("--link", default="", help="HTTPS-ссылка на установщик (необязательно)")
    parser.add_argument("--dry-run", action="store_true", help="только показать новую версию")
    args = parser.parse_args()

    old = current_version()
    new = bump(old, args.part)
    if not VERSION_RE.match(new):
        raise SystemExit(f"Некорректная версия: {new}")

    print(f"Версия: {old} -> {new} ({args.part})")
    if args.dry_run:
        return

    for relative, pattern in FILES.items():
        content = read_text(relative)
        # package-lock.json: верхний уровень и корневой package — первые два вхождения.
        count = 2 if relative == "package-lock.json" else 1
        updated, replacements = replace_version(pattern, content, new, count)
        if replacements == 0:
            raise SystemExit(f"Не найдена версия в {relative}")
        if relative == "package-lock.json" and replacements < 2:
            raise SystemExit("Не найдены обе версии в package-lock.json")
        write_text(relative, updated)

    # Имена нативных артефактов в README/CHECKSUMS тоже содержат версию.
    # Сами хеши обновляются после пересборки и проверяются verify-release.py.
    for relative in ("README.md", "artifacts/CHECKSUMS.txt"):
        content = read_text(relative)
        content = content.replace(
            f"anwsc-zpn_{old}_amd64", f"anwsc-zpn_{new}_amd64"
        ).replace(
            f"anwsc-zpn-{old}-1.x86_64", f"anwsc-zpn-{new}-1.x86_64"
        )
        write_text(relative, content)

    release_path = ROOT / "release"
    release = json.loads(release_path.read_text(encoding="utf-8"))
    release["version"] = new
    release["history"] = [
        {
            "version": new,
            "date": args.date,
            "details": args.details,
        },
        *[entry for entry in release.get("history", []) if entry.get("version") != new],
    ]
    release["filenum"] = len(release["history"])

    for platform in ("linux", "macos", "windows"):
        section = release.get(platform)
        if not isinstance(section, dict):
            continue
        for channel in ("stable", "stable_arm", "beta", "beta_arm"):
            entry = section.get(channel)
            if not isinstance(entry, dict):
                continue
            entry["version"] = new
            if args.link and channel.startswith("stable"):
                entry["link"] = args.link

    release_path.write_text(json.dumps(release, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Release-лента обновлена: {release_path}")


if __name__ == "__main__":
    main()
