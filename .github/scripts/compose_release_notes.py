#!/usr/bin/env python3
"""Compose GitHub Release notes with artifact download links, hashes, and benchmarks.

Usage:
    compose_release_notes.py EXISTING_BODY OUT_FILE BENCHMARK_DIR RELEASE_DIR VERSION REPOSITORY TAG
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

START = "<!-- sinha-release:start -->"
END = "<!-- sinha-release:end -->"

PLATFORMS = [
    ("windows-x64", "Windows 64-bit (x64)"),
    ("windows-x86", "Windows 32-bit (x86)"),
    ("linux-x64", "Linux 64-bit (x64)"),
    ("web-wasm", "Web / WebAssembly"),
    ("examples", "Examples (all 10 apps)"),
]

BENCHMARKS = [
    ("linux", "Linux (ubuntu-latest)"),
    ("windows", "Windows 64-bit (UCRT64)"),
]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def human_size(size: int) -> str:
    if size >= 1024 * 1024:
        return f"{size / (1024 * 1024):.2f} MiB"
    if size >= 1024:
        return f"{size / 1024:.1f} KiB"
    return f"{size} B"


def demote_headings(text: str) -> str:
    lines = []
    for line in text.splitlines():
        match = re.match(r"^(#{1,6}) (.*)$", line)
        if match:
            level = min(6, len(match.group(1)) + 3)
            line = "#" * level + " " + match.group(2)
        lines.append(line)
    return "\n".join(lines)


KINDS = [
    ("", ("full package", 0)),
    ("-dll", ("DLL library", 1)),
    ("-so", ("shared library", 2)),
    ("-cli", ("CLI", 3)),
]


def artifact_info(name: str) -> tuple[int, int, str]:
    for platform_index, (key, label) in enumerate(PLATFORMS):
        for suffix, (kind, kind_index) in KINDS:
            if f"-{key}{suffix}." in name:
                title = label if key in ("web-wasm", "examples") else f"{label} \u2014 {kind}"
                return platform_index, kind_index, title
    return len(PLATFORMS), 99, "Other"


def asset_url(repository: str, tag: str, name: str) -> str:
    return f"https://github.com/{repository}/releases/download/{tag}/{name}"


def main() -> int:
    if len(sys.argv) != 8:
        print(__doc__, file=sys.stderr)
        return 2
    existing_path = Path(sys.argv[1])
    out_path = Path(sys.argv[2])
    bench_dir = Path(sys.argv[3])
    release_dir = Path(sys.argv[4])
    version = sys.argv[5]
    repository = sys.argv[6]
    tag = sys.argv[7]

    existing = existing_path.read_text(encoding="utf-8") if existing_path.exists() else ""
    existing = re.sub(re.escape(START) + r".*?" + re.escape(END), "", existing, flags=re.S)
    existing = re.sub(r"(\s*\n---)+\s*$", "", existing).strip()

    artifacts = sorted(
        (
            p
            for p in release_dir.iterdir()
            if p.is_file() and p.name.startswith("sinha-") and p.name.endswith(".zip")
        ),
        key=lambda p: (*artifact_info(p.name)[:2], p.name),
    )

    parts = [f"## Sinha v{version} \u2014 Downloads & Release Artifacts"]
    parts.append(
        "Cross-platform C++17 builds of the Sinha library, CLI, and WebAssembly demo. "
        "Every archive contains the matching documentation and licenses; verify the "
        "SHA-256 digest after downloading."
    )

    parts.append("### Release Artifacts")
    if artifacts:
        rows = [
            "| Platform | Download | Size | SHA-256 |",
            "| :--- | :--- | ---: | :--- |",
        ]
        for path in artifacts:
            url = asset_url(repository, tag, path.name)
            digest_url = asset_url(repository, tag, path.name + ".sha256")
            download = f"[`{path.name}`]({url}) ([sha256]({digest_url}))"
            _, _, label = artifact_info(path.name)
            rows.append(
                f"| {label} | {download} | "
                f"{human_size(path.stat().st_size)} | `{sha256(path)}` |"
            )
        parts.append("\n".join(rows))
        sums = release_dir / "SHA256SUMS.txt"
        if sums.is_file():
            parts.append(
                f"Combined checksums: [`SHA256SUMS.txt`]"
                f"({asset_url(repository, tag, sums.name)})"
            )
    else:
        parts.append("_No build artifacts were downloaded._")

    parts.append("### Verify downloads")
    parts.append(
        "```bash\n"
        "# Linux / macOS\n"
        "sha256sum -c sinha-*.sha256\n\n"
        "# Windows PowerShell\n"
        "Get-FileHash .\\sinha-*.zip -Algorithm SHA256\n"
        "```"
    )

    parts.append("### Platform notes")
    parts.append(
        "- **Windows 64-bit / 32-bit:** full ZIP archives include `sinha.exe`, `sinha.dll`, "
        "the import/static libraries, public headers, and the required MinGW runtime DLLs. "
        "DLL-only archives provide the library and headers; CLI archives provide a standalone "
        "`sinha.exe` with `sinha.dll`. Extract the archive and run `sinha.exe` from the extracted folder.\n"
        "- **Linux 64-bit:** full ZIP archives include `bin/sinha`, `lib/libsinha.so`, "
        "`lib/libsinha.a`, headers, test data, and docs. The `-so` archive contains the shared/static "
        "libraries and headers; the `-cli` archive contains a runnable `bin/sinha` with `lib/libsinha.so` "
        "(the binary resolves `../lib/libsinha.so` via RPATH).\n"
        "- **WebAssembly:** serve the extracted directory over HTTP(S) and open "
        "`index.html`; `sinha_web.js`, `sinha_web.wasm`, and a Node smoke test are included."
    )

    parts.append("### Benchmarks")
    for key, title in BENCHMARKS:
        md_path = bench_dir / f"benchmark-{key}.md"
        parts.append(f"#### {title}")
        if md_path.exists():
            body = md_path.read_text(encoding="utf-8").strip()
            parts.append(demote_headings(body))
        else:
            parts.append("_Benchmark results were not generated for this platform in this run._")

    parts.append(
        "> **Experimental:** Sinha has not received independent cryptanalysis. "
        "Use a vetted cryptographic library for real secrets."
    )

    block = START + "\n" + "\n\n".join(parts) + "\n" + END
    notes = f"{existing}\n\n---\n\n{block}\n" if existing else block + "\n"
    out_path.write_text(notes, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
