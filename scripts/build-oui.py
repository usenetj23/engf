#!/usr/bin/env python3
"""Builds Resources/OUI/oui.tsv from the IEEE registries (MA-L, MA-M, MA-S): prefix in hex, tab, organisation."""
import csv
import io
import pathlib
import urllib.request

SOURCES = [
    "https://standards-oui.ieee.org/oui/oui.csv",
    "https://standards-oui.ieee.org/oui28/mam.csv",
    "https://standards-oui.ieee.org/oui36/oui36.csv",
]
OUTPUT = pathlib.Path(__file__).resolve().parent.parent / "Resources" / "OUI" / "oui.tsv"


def entries(url):
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (oui-builder)"})
    with urllib.request.urlopen(request, timeout=120) as response:
        text = response.read().decode("utf-8")
    for row in csv.DictReader(io.StringIO(text)):
        prefix = row["Assignment"].strip().upper()
        name = " ".join(row["Organization Name"].split())
        # The registry's own blocks, split into MA-M and MA-S, name no vendor.
        if prefix and name and name not in ("IEEE Registration Authority", "Private"):
            yield prefix, name


def main():
    table = {}
    for url in SOURCES:
        table.update(entries(url))
    if len(table) < 30_000:
        raise SystemExit(f"only {len(table)} entries, refusing to write")
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text("".join(f"{prefix}\t{table[prefix]}\n" for prefix in sorted(table)), encoding="utf-8")
    print(f"{len(table)} entries, {OUTPUT.stat().st_size} bytes")


if __name__ == "__main__":
    main()
