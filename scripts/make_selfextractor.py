#!/usr/bin/env python3
"""Собрать один self-extracting sh/bat файл из архива исходников."""
from __future__ import annotations

import argparse
import base64
import os
from pathlib import Path

HOME = Path(os.environ.get("HOME", "/tmp"))
OUT_DIR = Path(os.environ.get("ANWSC_OUTPUT_DIR", str(HOME / "Загрузки")))

START = "__ANWSC_ZPN_PAYLOAD_START__"
END = "__ANWSC_ZPN_PAYLOAD_END__"

UNIX_BRANCH = (
    ':; OUT="${1:-$(dirname "$0")/anwsc-zpn-src}"; '
    'if base64 -d </dev/null 2>/dev/null; then DEC="base64 -d"; else DEC="base64 -D"; fi; '
    'mkdir -p "$OUT" || exit 1; '
    "sed -n '/^__ANWSC_ZPN_PAYLOAD_START__$/,/^__ANWSC_ZPN_PAYLOAD_END__$/p' \"$0\" "
    "| sed '1d;$d' | $DEC | tar -xz -C \"$OUT\" "
    '&& echo "Готово: распаковано в $OUT" || echo "Ошибка распаковки"; exit 0'
)


def batch_lines() -> list[str]:
    return [
        "@echo off",
        "echo Extracting ANWSC™(ZPN)...",
        'set "ANWSC_INSTALLER_PATH=%~f0"',
        'powershell -NoProfile -ExecutionPolicy Bypass -Command "& { '
        "$f = $env:ANWSC_INSTALLER_PATH; "
        '$l = Get-Content -LiteralPath $f; '
        f"$s = ($l | Select-String -SimpleMatch '{START}' | Select-Object -First 1).LineNumber; "
        f"$e = ($l | Select-String -SimpleMatch '{END}' | Select-Object -First 1).LineNumber; "
        "if (-not $s -or -not $e) { throw 'Payload not found' }; "
        "$b64 = ($l[($s)..($e-2)] -join ''); "
        "$pkg = Join-Path $env:TEMP 'anwsc-zpn-payload.tar.gz'; "
        "[IO.File]::WriteAllBytes($pkg, [Convert]::FromBase64String($b64)); "
        "$dir = Split-Path -Parent $f; $dest = Join-Path $dir 'anwsc-zpn-src'; "
        "New-Item -ItemType Directory -Force -Path $dest | Out-Null; "
        "tar -xf $pkg -C $dest; "
        "if ($LASTEXITCODE -ne 0) { throw 'tar failed' }; "
        "Remove-Item -Force $pkg; "
        "Write-Host 'Done: extracted to anwsc-zpn-src next to installer' "
        '}"',
        "if errorlevel 1 (echo Extraction failed & pause & exit /b 1)",
        "exit /b 0",
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, default=OUT_DIR / "anwsc-zpn-workspace.tar.gz")
    parser.add_argument("--output", type=Path, default=OUT_DIR / "anwsc-zpn-installer.cmd")
    args = parser.parse_args()

    payload = args.payload.read_bytes()
    encoded = base64.b64encode(payload).decode("ascii")
    lines = [UNIX_BRANCH, *batch_lines(), START]
    lines += [encoded[index:index + 120] for index in range(0, len(encoded), 120)]
    lines += [END, ""]

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines), encoding="utf-8")
    print(f"{args.output}: {args.output.stat().st_size} bytes, payload {len(payload)} bytes")


if __name__ == "__main__":
    main()
