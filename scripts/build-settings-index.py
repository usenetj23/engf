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
SKIPPED = {"OK", "Cancel", "Done", "Remove", "Delete", "Add", "Edit", "Open", "Close", "Save", "Change…", "Show", "Hide",
           "Copy", "Reset", "Clear", "More…", "Learn More", "Undo", "Choose", "Status", "Try Again", "Drop", "Share",
           "Trust", "Trust…", "This Mac", "Review…", "Provider", "Model",
           "Reinstall Filter",
           "Changes after a restart", "Restart eNGF",
           "Allow", "Deny", "Resume", "Always Allow", "End Program", "Open Login Items & Extensions", "Open Full Disk Access",
           "Apply Changes", "Remove Extension"}

STRING = r'"((?:[^"\\]|\\.)*)"'
LABEL = r'(?:tr\(\s*)?' + STRING
EVENT = re.compile(r'\bSection\(\s*' + LABEL + r'|\b(' + "|".join(CONTROLS) + r')\(\s*' + LABEL + r'|\b([A-Z][A-Za-z0-9]*)\(')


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
    return label.replace('\\"', '"').split("##")[0]


IF = re.compile(r'\bif\s+([^{}\n]+?)\s*\{')
PROPERTY = re.compile(r'\b(?:var\s+([a-z][A-Za-z0-9]*)\s*:\s*some\s+View|func\s+([a-z][A-Za-z0-9]*)\([^)]*\)\s*->\s*some\s+View)\s*\{')


def condition_spans(body):
    """(start, end, condition) for every `if` block and its `else` in `body`, and for the bodies of view properties
    and functions whose every use is inside one, so a row they hold counts as shown only under that condition."""
    spans = []
    for m in IF.finditer(body):
        open_index = m.end() - 1
        end = matching_brace(body, open_index)
        cond = " ".join(m.group(1).split())
        spans.append((open_index, end, cond))
        other = re.match(r'\s*else\s*\{', body[end + 1:])
        if other:
            else_open = end + other.end()
            spans.append((else_open, matching_brace(body, else_open), "!(" + cond + ")"))
    properties = []
    for m in PROPERTY.finditer(body):
        name = m.group(1) or m.group(2)
        open_index = m.end() - 1
        properties.append((name, m.start(), open_index, matching_brace(body, open_index)))
    for _ in range(3):
        for name, declared, start, end in properties:
            uses = [u.start() for u in re.finditer(r'(?<![.\w])' + name + r'\b(?!\s*:)', body)
                    if not (declared <= u.start() <= end)]
            conds = [conditions_at(spans, u) for u in uses]
            if uses and all(conds) and not any(s[0] == start and s[1] == end for s in spans):
                spans.append((start, end, conds[0][-1]))
    return spans


def conditions_at(spans, pos):
    return [c for s, e, c in sorted(spans) if s < pos < e]


def walk(name, bodies, section, out, seen, outer=()):
    if name not in bodies or name in seen or name.endswith("Sheet"):
        return
    seen = seen | {name}
    body = bodies[name]
    conds = condition_spans(body)

    def conditions(pos):
        return tuple(outer) + tuple(conditions_at(conds, pos))
    spans = []
    for m in re.finditer(r'\bSection\(\s*' + LABEL + r'\s*\)?\s*\)\s*\{', body):
        spans.append((m.start(), matching_brace(body, m.end() - 1), clean(m.group(1))))
    for m in re.finditer(r'\bSection\s*\{', body):
        content_end = matching_brace(body, m.end() - 1)
        header = re.match(r'\s*header:\s*\{\s*Text\(\s*' + LABEL + r'\s*\)', body[content_end + 1:])
        if header and "\\(" not in header.group(1):
            spans.append((m.start(), content_end + 1 + header.end(), clean(header.group(1))))

    def section_at(pos):
        inner = [s for s in spans if s[0] <= pos <= s[1]]
        return max(inner, key=lambda s: s[0])[2] if inner else section

    for start, _, title in sorted(spans):
        out.append((title, title, True, start, conditions(start)))
    for m in EVENT.finditer(body):
        if m.group(1) is not None:
            continue
        elif m.group(2) is not None:
            label = clean(m.group(3))
            here = section_at(m.start())
            if "\\(" not in label and label not in SKIPPED:
                out.append((here or "", label, False, m.start(), conditions(m.start())))
        elif m.group(4) is not None:
            nested = []
            walk(m.group(4), bodies, section_at(m.start()), nested, seen, conditions(m.start()))
            out.extend((sec, label, is_section, m.start(), c) for sec, label, is_section, _, c in nested)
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
    conditional = []
    for tab, root in TABS:
        out = []
        walk(root, bodies, None, out, frozenset())
        seen = set()
        for section, label, is_section, _, conds in out:
            key = (section, label)
            if key in seen:
                continue
            seen.add(key)
            kind = "section" if is_section else "setting"
            lines.append(f"        .init(tab: .{tab}, section: {swift_string(section)}, label: {swift_string(label)}, kind: .{kind}),")
            if conds:
                entry_id = f"{tab}|{section if not is_section else label}|{label}"
                conditional.append(f"        {swift_string(entry_id)}: {swift_string(' && '.join(conds))},")
    indexed = {re.search(r'label: "((?:[^"\\]|\\.)*)"', l).group(1) for l in lines}
    controls = set()
    for path in sorted(SETTINGS.glob("*.swift")):
        if path.name in (OUTPUT.name, "SettingsSearch.swift") or path.name.endswith("Sheet.swift"):
            continue
        for m in re.finditer(r'\b(?:Toggle|Picker|Stepper)\(\s*' + LABEL, path.read_text()):
            if "\\(" not in m.group(1):
                controls.add(m.group(1))
    unindexed = sorted(controls - indexed)
    OUTPUT.write_text(
        "// Generated by scripts/build-settings-index.py. Do not edit by hand.\n\n"
        "extension SettingsSearch {\n"
        "    static let index: [Entry] = [\n" + "\n".join(lines) + "\n    ]\n\n"
        "    static let unindexed: Set<String> = [\n" + "\n".join(f"        \"{u}\"," for u in unindexed) + "\n    ]\n\n"
        "    /// Entries the window shows only under a condition, by id, with the source of the condition. Each needs a\n"
        "    /// search gate (`SettingsSearchGates.swift`) unless SettingsSearchTests lists the condition as harmless.\n"
        "    static let conditional: [String: String] = [\n" + "\n".join(conditional) + "\n    ]\n}\n")
    print(f"{len(lines)} entries in {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    sys.exit(main())
