#!/usr/bin/env python3
"""Writes rust/src/plain/marks.rs: the letters that sit on others (Unicode categories Mn and Me) and those that only join
the one before them (Mc), from Python's own Unicode data. Run it with a newer Python when Unicode has grown."""
import unicodedata
from pathlib import Path


def table(name, categories):
    ranges = []
    for code in range(0x110000):
        if unicodedata.category(chr(code)) in categories:
            if ranges and ranges[-1][1] == code - 1:
                ranges[-1][1] = code
            else:
                ranges.append([code, code])
    lines, line = [], "   "
    for first, last in ranges:
        item = f" (0x{first:X}, 0x{last:X}),"
        if len(line) + len(item) > 124:
            lines.append(line)
            line = "   "
        line += item
    lines.append(line)
    return f"pub const {name}: &[(u32, u32)] = &[\n" + "\n".join(lines) + "\n];\n"


Path(__file__).parent.parent.joinpath("rust/src/plain/marks.rs").write_text(
    f"//! Marks of Unicode {unicodedata.unidata_version}. Written by scripts/build-marks.py.\n\n"
    "/// Nonspacing and enclosing.\n" + table("MARKS", ("Mn", "Me")) + "\n/// Spacing.\n" + table("SPACING", ("Mc",)))
