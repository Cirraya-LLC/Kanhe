#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Compare a running local console with the files the maintainer edited."""

import argparse
from http.client import HTTPConnection
import json
from pathlib import Path
import re


WEB = Path(__file__).resolve().parents[2] / "apps/console/web"
TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json",
    ".svg": "image/svg+xml",
    ".wasm": "application/wasm",
}


def catalog_fields(path):
    # Each language must stand on its own on first load. Keep every
    # interpolation field even if the translation changes its position.
    fields = {}
    for key, value in json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=list):
        if key in fields or not isinstance(value, str):
            raise RuntimeError(f"Duplicate key or invalid string in {path.name}: {key}")
        fields[key] = set(re.findall(r"\{([A-Za-z_0-9]+)\}", value))
    return fields


def check_catalogs():
    directory = WEB / "i18n"
    english = catalog_fields(directory / "en.json")
    for language in ("zh-Hans-CN", "zh-Hant-HK"):
        other = catalog_fields(directory / (language + ".json"))
        different = sorted(key for key in english.keys() | other.keys()
                           if english.get(key) != other.get(key))
        if different:
            raise RuntimeError(f"Different keys or fields for {language}: {different}")


def sources(wasm):
    # Enumerate the checkout independently of the build manifest. A new
    # screen must work in an installed package as well as in a source build.
    for path in sorted(WEB.rglob("*")):
        name = path.relative_to(WEB)
        if any(part.startswith(".") for part in name.parts) or path.name.endswith(("~", ".swp")):
            continue
        if path.is_file():
            yield "" if name.as_posix() == "index.html" else name.as_posix(), path
    if wasm:
        for name in ("kanhe-console.mjs", "kanhe-console.wasm"):
            yield "wasm/" + name, wasm / name


def check(port, route, source):
    connection = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request("GET", "/console/" + route, headers={"Host": f"localhost:{port}"})
        response = connection.getresponse()
        if response.status != 200 or response.read() != source.read_bytes():
            raise RuntimeError(f"Missing or different console file {source} (HTTP {response.status})")
        for header, expected in (("Content-Type", TYPES[source.suffix]), ("Cache-Control", "no-store"),
                                 ("X-Content-Type-Options", "nosniff")):
            actual = response.getheader(header)
            if actual != expected:
                raise RuntimeError(f"{source} returned {header} {actual!r}, expected {expected!r}")
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("--wasm", type=Path, help="also check the two embedded browser modules")
    args = parser.parse_args()
    check_catalogs()
    files = list(sources(args.wasm))
    if not any(route == "" for route, _ in files):
        raise RuntimeError("Missing console source directory or index.html")
    for route, path in files:
        check(args.port, route, path)
    print(f"Checked {len(files)} embedded console files")


if __name__ == "__main__":
    main()
