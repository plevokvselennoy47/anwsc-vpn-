#!/usr/bin/env python3
"""Проверить собранный архив, self-extractor и нативные артефакты."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(os.environ.get("HOME", "/tmp"))
OUT_DIR = Path(os.environ.get("ANWSC_OUTPUT_DIR", str(HOME / "Загрузки")))
ORIGINAL_SHA256 = "cb42d74af0149cdfaa78513b0b397ea4f8a60097aa46eb05452e70276ca9ea45"
EXCLUDE_DIRS = {"node_modules", "dist", "target", ".git", ".build", "artifacts", "__pycache__"}
TEXT_SUFFIXES = {
    ".ts", ".tsx", ".rs", ".json", ".toml", ".md", ".yml", ".yaml",
    ".sh", ".py", ".html", ".css", ".js", ".lock", ".gitignore",
}
TEXT_NAMES = {"release", "Dockerfile", ".gitignore"}
VERSION = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))["version"]
NATIVE = [
    f"anwsc-zpn_{VERSION}_amd64.AppImage",
    f"anwsc-zpn_{VERSION}_amd64.deb",
    f"anwsc-zpn-{VERSION}-1.x86_64.rpm",
]
EXTRA_ARTIFACTS = [
    "anwsc-zpn-workspace.tar.gz",
    "anwsc-zpn-installer.cmd",
]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_checksums(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.search(r"([0-9a-f]{64})\s+\*?(\S+)\s*$", line)
        if match:
            result[match.group(2)] = match.group(1)
    return result


def read_readme_hashes(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.search(r"`([^`]+)`\s*\|\s*`([0-9a-f]{64})`", line)
        if match:
            result[match.group(1)] = match.group(2)
    return result


def check_hashes(native: dict[str, str]) -> None:
    readme = read_readme_hashes(ROOT / "README.md")
    checksums = read_checksums(ROOT / "artifacts/CHECKSUMS.txt")
    for name, digest in native.items():
        if readme.get(name) != digest:
            raise SystemExit(f"README.md: неверный или отсутствующий хеш для {name}")
        if checksums.get(name) != digest:
            raise SystemExit(f"artifacts/CHECKSUMS.txt: неверный хеш для {name}")
    for name in EXTRA_ARTIFACTS:
        path = OUT_DIR / name
        if not path.exists():
            raise SystemExit(f"Отсутствует артефакт: {path}")
        if checksums.get(name) != sha256(path):
            raise SystemExit(f"artifacts/CHECKSUMS.txt: неверный хеш для {name}")
    print("HASHES MATCH: README/CHECKSUMS")


def relevant(relative: Path) -> bool:
    return not any(part in EXCLUDE_DIRS for part in relative.parts)


def source_files() -> dict[str, str]:
    result = {}
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(ROOT)
        if not relevant(relative):
            continue
        result[relative.as_posix()] = sha256(path)
    return result


def archive_files(extracted: Path) -> dict[str, str]:
    result = {}
    for path in extracted.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(extracted)
        if not relevant(relative):
            continue
        result[relative.as_posix()] = sha256(path)
    return result


def check_branding(extracted: Path) -> None:
    for path in extracted.rglob("*"):
        if not path.is_file():
            continue
        if path.name not in TEXT_NAMES and path.suffix not in TEXT_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if ("h" + "app") in text.lower():
            raise SystemExit(f"В архиве найден старый бренд: {path.relative_to(extracted)}")
    print("NO " + "H" + "APP" + " IN ARCHIVE")


def check_installer(payload: Path, installer: Path) -> None:
    lines = installer.read_text(encoding="utf-8").splitlines()
    try:
        start = lines.index("__ANWSC_ZPN_PAYLOAD_START__")
        end = lines.index("__ANWSC_ZPN_PAYLOAD_END__")
    except ValueError as error:
        raise SystemExit(f"В self-extractor отсутствуют маркеры: {error}") from error
    encoded = "".join(lines[start + 1:end])
    decoded = base64.b64decode(encoded, validate=True)
    if decoded != payload.read_bytes():
        raise SystemExit("Payload self-extractor не совпадает с архивом")
    print("PAYLOAD MATCH")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, default=OUT_DIR / "anwsc-zpn-workspace.tar.gz")
    parser.add_argument("--installer", type=Path, default=OUT_DIR / "anwsc-zpn-installer.cmd")
    args = parser.parse_args()

    original = Path(os.environ.get("ANWSC_ORIGINAL_ARCHIVE", str(OUT_DIR / "workspace.tar.gz")))
    if original.exists():
        actual = sha256(original)
        if actual != ORIGINAL_SHA256:
            raise SystemExit(f"Оригинальный workspace.tar.gz изменён: {actual}")
        print("ORIGINAL UNCHANGED")
    else:
        print("ORIGINAL NOT FOUND (пропущено)")

    with tempfile.TemporaryDirectory() as temporary:
        extracted = Path(temporary) / "payload"
        extracted.mkdir()
        shutil.unpack_archive(args.payload, extracted, format="gztar")
        source = source_files()
        packed = archive_files(extracted)
        if source != packed:
            missing = sorted(set(source) - set(packed))
            extra = sorted(set(packed) - set(source))
            changed = sorted(key for key in source.keys() & packed.keys() if source[key] != packed[key])
            raise SystemExit(
                f"TREE MISMATCH: missing={missing[:10]} extra={extra[:10]} changed={changed[:10]}"
            )
        print("TREE MATCH: archive")
        check_branding(extracted)

    check_installer(args.payload, args.installer)

    native_hashes: dict[str, str] = {}
    for name in NATIVE:
        path = OUT_DIR / name
        if not path.exists() or path.stat().st_size == 0:
            raise SystemExit(f"Отсутствует артефакт: {path}")
        native_hashes[name] = sha256(path)
        print(f"{name}: {native_hashes[name]}")
    check_hashes(native_hashes)


if __name__ == "__main__":
    main()
