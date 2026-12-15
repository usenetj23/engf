#!/usr/bin/env python3
"""Generates Sources/ENGFUI/Screens/Settings/SettingsIndex.swift, the list the Settings search looks in.

Walks each Settings tab from its root view through the Settings views it uses, and records every section title and
the label of every control (toggle, picker, stepper, text field, labeled value, button) under its tab and section.
Run it after changing a label in Settings; SettingsSearchTests fails while the index is out of date.

    scripts/build-settings-index.py
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SETTINGS = ROOT / "Sources/ENGFUI/Screens/Settings"
OUTPUT = SETTINGS / "SettingsIndex.swift"

TABS = [
    ("general", "GeneralSettings"),
    ("protection", "ProtectionSettings"),
    ("alerts", "AlertsSettings"),
    ("intelligence", "IntelligenceSettings"),
    ("locations", "LocationsSettings"),
    ("data", "DataSettings"),
    ("permissions", "PermissionsSettings"),
    ("diagnostics", "DiagnosticsSettings"),
]
CONTROLS = ("Toggle", "Picker", "Stepper", "TextField", "SecureField", "LabeledContent", "Button", "Link", "Menu")
# Labels that say nothing on their own in a list of results.
SKIPPED = {"OK", "Cancel", "Done", "Remove", "Delete", "Add", "Edit", "Open", "Close", "Save", "Change…", "Show", "Hide",
           "Copy", "Reset", "Clear", "More…", "Learn More", "Undo", "Choose", "Status", "Try Again", "Drop", "Share",
           "Trust", "Trust…", "This Mac", "Review…", "Provider", "Model"}

STRING = r'"((?:[^"\\]|\\.)*)"'
EVENT = re.compile(r'\bSection\(\s*' + STRING + r'|\b(' + "|".join(CONTROLS) + r')\(\s*' + STRING + r'|\b([A-Z][A-Za-z0-9]*)\(')


def structs(text):
    """Top-level and nested `struct Name ... {` bodies, by name."""
    found = {}
    for m in re.finditer(r'\bstruct\s+([A-Z][A-Za-z0-9]*)\b[^{]*\{', text):
        start = m.end()
        end = matching_brace(text, start - 1)
        found[m.group(1)] = text[start:end]
    return found


def matching_brace(text, open_index):
    """Index of the brace closing the one at `open_index`, skipping strings and comments."""
    depth, i, n = 0, open_index, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif text.startswith("//", i):
            i = text.find("\n", i)
            if i < 0:
                return n
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n


def clean(label):
    return label.replace('\\"', '"')


def walk(name, bodies, section, out, seen):
    if name not in bodies or name in seen or name.endswith("Sheet"):
        return
    seen = seen | {name}
    body = bodies[name]
    # Sections in this body: (start, end, title).
    spans = []
    for m in re.finditer(r'\bSection\(\s*' + STRING + r'\s*\)\s*\{', body):
        spans.append((m.start(), matching_brace(body, m.end() - 1), clean(m.group(1))))
    # `Section { ... } header: { Text("Title") }`, the footer, if any, after it.
    for m in re.finditer(r'\bSection\s*\{', body):
        content_end = matching_brace(body, m.end() - 1)
        header = re.match(r'\s*header:\s*\{\s*Text\(\s*' + STRING + r'\s*\)', body[content_end + 1:])
        if header and "\\(" not in header.group(1):
            spans.append((m.start(), content_end + 1 + header.end(), clean(header.group(1))))

    def section_at(pos):
        inner = [s for s in spans if s[0] <= pos <= s[1]]
        return max(inner, key=lambda s: s[0])[2] if inner else section

    for start, _, title in sorted(spans):
        out.append((title, title, True, start))
    for m in EVENT.finditer(body):
        if m.group(1) is not None:
            continue
        elif m.group(2) is not None:
            label = clean(m.group(3))
            here = section_at(m.start())
            if "\\(" not in label and label not in SKIPPED:
                out.append((here or "", label, False, m.start()))
        elif m.group(4) is not None:
            nested = []
            walk(m.group(4), bodies, section_at(m.start()), nested, seen)
            out.extend((sec, label, is_section, m.start()) for sec, label, is_section, _ in nested)
    out.sort(key=lambda e: e[3])


def swift_string(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main():
    bodies = {}
    for path in sorted(SETTINGS.glob("*.swift")):
        if path.name == OUTPUT.name:
            continue
        bodies.update(structs(path.read_text()))
    lines = []
    for tab, root in TABS:
        out = []
        walk(root, bodies, None, out, frozenset())
        seen = set()
        for section, label, is_section, _ in out:
            key = (section, label)
            if key in seen:
                continue
            seen.add(key)
            kind = "section" if is_section else "setting"
            lines.append(f"        .init(tab: .{tab}, section: {swift_string(section)}, label: {swift_string(label)}, kind: .{kind}),")
    # Control labels left out on purpose: in sheets, vague on their own, or built from values. The test accepts a label
    # only if it is indexed or listed here, so a new one fails it until this script runs again.
    indexed = {re.search(r'label: "((?:[^"\\]|\\.)*)"', l).group(1) for l in lines}
    controls = set()
    for path in sorted(SETTINGS.glob("*.swift")):
        if path.name in (OUTPUT.name, "SettingsSearch.swift") or path.name.endswith("Sheet.swift"):
            continue
        for m in re.finditer(r'\b(?:Toggle|Picker|Stepper)\(\s*' + STRING, path.read_text()):
            if "\\(" not in m.group(1):
                controls.add(m.group(1))
    unindexed = sorted(controls - indexed)
    OUTPUT.write_text(
        "// Generated by scripts/build-settings-index.py. Do not edit by hand.\n\n"
        "extension SettingsSearch {\n"
        "    static let index: [Entry] = [\n" + "\n".join(lines) + "\n    ]\n\n"
        "    static let unindexed: Set<String> = [\n" + "\n".join(f"        \"{u}\"," for u in unindexed) + "\n    ]\n}\n")
    print(f"{len(lines)} entries in {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    sys.exit(main())
