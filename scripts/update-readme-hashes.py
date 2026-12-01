#!/usr/bin/env python3
"""Обновить SHA256 нативных артефактов в README перед упаковкой архива."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(os.environ.get("HOME", "/tmp"))
OUT_DIR = Path(os.environ.get("ANWSC_OUTPUT_DIR", str(HOME / "Загрузки")))
VERSION = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))["version"]
NATIVE = [
    f"anwsc-zpn_{VERSION}_amd64.AppImage",
    f"anwsc-zpn_{VERSION}_amd64.deb",
    f"anwsc-zpn-{VERSION}-1.x86_64.rpm",
]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    readme_path = ROOT / "README.md"
    text = readme_path.read_text(encoding="utf-8")
    for name in NATIVE:
        path = OUT_DIR / name
        if not path.is_file():
            raise SystemExit(f"Отсутствует нативный артефакт: {path}")
        digest = sha256(path)
        pattern = re.compile(r"(\| `" + re.escape(name) + r"` \| `)[0-9a-f]{64}(` \|)")
        text, replacements = pattern.subn(rf"\g<1>{digest}\g<2>", text)
        if replacements != 1:
            raise SystemExit(f"README.md: не найдена строка хеша для {name}")
    readme_path.write_text(text, encoding="utf-8")
    print("README hashes updated")


if __name__ == "__main__":
    main()
