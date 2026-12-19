#!/usr/bin/env python3
"""Builds Resources/MacBenchmark/mac-benchmark.json, the catalogue of the Mac Benchmark.

It joins scripts/mac-benchmark/checks.yaml (eNGF's checks, texts and read-only probes) with the rules of a pinned
checkout of the NIST macOS Security Compliance Project (https://github.com/usnistgov/macos_security, CC BY 4.0): their
CIS recommendation numbers and levels per macOS version, and their discussion text, adapted, as the description.

    git clone https://github.com/usnistgov/macos_security /tmp/mscp
    git -C /tmp/mscp checkout 6be8866557dfd3b68c70cbf6b8b02dcf8c9a800d
    uv run --with pyyaml python3 scripts/build-mac-benchmark.py --mscp /tmp/mscp

Optional: --verify-cis DIR with the text of the CIS documents (pdftotext) compares numbers, levels and which
recommendations are manual, and fails when a text of the catalogue shares a run of eight words with a document. No
text of the documents is read into the catalogue.

The output is deterministic: the same checkout and checks give the same file.
"""
import argparse
import glob
import json
import pathlib
import re
import subprocess
import sys

import yaml

MSCP_COMMIT = "6be8866557dfd3b68c70cbf6b8b02dcf8c9a800d"
ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECKS = ROOT / "scripts" / "mac-benchmark" / "checks.yaml"
OUTPUT = ROOT / "Resources" / "MacBenchmark" / "mac-benchmark.json"

BENCHMARKS = [
    {"os": 15, "name": "CIS Apple macOS 15.0 Sequoia Benchmark", "version": "3.0.0",
     "document": "CIS_Apple_macOS_15.0_Sequoia_Benchmark_v3.0.0"},
    {"os": 26, "name": "CIS Apple macOS 26 Tahoe Benchmark", "version": "2.0.0",
     "document": "CIS_Apple_macOS_26_Tahoe_Benchmark_v2.0.0"},
    {"os": 27, "name": "CIS Apple macOS 27 Golden Gate Benchmark", "version": "1.0.0",
     "document": "CIS_Apple_macOS_27_Golden_Gate_Benchmark_v1.0.0"},
]

FORBIDDEN = {"\u2014": ", ", "\u2013": "-", "\u00b7": ",", "\u2022": ",", "\u2019": "'", "\u2018": "'",
             "\u201c": '"', "\u201d": '"', "\u00a0": " "}
SCOPES = {"managed", "user", "userHost", "allUsers"}
TESTS = {"equals", "atMost", "atLeast", "nonEmpty", "absent"}
COMMANDS = {"assetCacheStatus", "spctlStatus", "fdesetupStatus", "smbGuestStatus", "nfsdStatus", "csrutilStatus",
            "xprotectStatus"}
READERS = {"softwareUpdateCurrent", "firewallOn", "stealthModeOn", "airDropOff", "timeServerSet", "launchdJobLoaded",
           "printerSharingOff", "remoteManagementOff", "internetSharingOff", "mediaSharingOff", "timeMachineEncrypted",
           "locationServicesOn", "systemWideSettingsNeedAdmin", "hotCornersSecure", "sleepOnBattery",
           "powerSettingOff", "screenLockDelay", "passwordHintsRemoved", "securityAuditingOn", "installLogRetention",
           "auditFilesProtected", "homeFoldersPrivate", "fileIntegrityOn", "systemVolumeSealed",
           "applicationsNotWorldWritable", "passwordPolicy", "internalVolumesEncrypted", "externalVolumesEncrypted",
           "rootDisabled", "sessionUnlockOwnerOnly"}
HARDWARE = {"appleSilicon", "intel"}


def fail(message):
    sys.exit(f"build-mac-benchmark: {message}")


def clean(text):
    for bad, good in FORBIDDEN.items():
        text = text.replace(bad, good)
    if any(ord(c) > 0x7e and c not in "éèüöäß" for c in text):
        fail(f"unexpected character in {text!r}")
    return re.sub(r"[ \t]+", " ", text).strip()


def numbers(cis_id):
    return [int(part) for part in cis_id.split(".")]


def load_rules(mscp):
    rules = {}
    for path in sorted(glob.glob(str(mscp / "src/mscp/data/rules/**/*.yaml"), recursive=True)):
        with open(path, encoding="utf-8") as handle:
            rule = yaml.safe_load(handle)
        rules[rule["id"]] = rule
    if not rules:
        fail(f"no rules under {mscp}/src/mscp/data/rules")
    return rules


def references(rule, os_version):
    """The CIS numbers and levels a rule is cited under for one macOS version, in mSCP's order."""
    cited = (((rule.get("references") or {}).get("cis") or {}).get("benchmark") or {}).get(f"macos_{os_version}") or []
    out = []
    for entry in cited:
        match = re.fullmatch(r"(\d+(?:\.\d+)*)(?: \(level (\d)\))?", str(entry).strip())
        if not match:
            fail(f"{rule['id']}: reference {entry!r}")
        out.append((match.group(1), int(match.group(2)) if match.group(2) else None))
    return out


def odv(rule):
    value = (rule.get("odv") or {}).get("cis_lvl1")
    return None if value is None else str(value)


def discussion(rule):
    """The first paragraphs of the rule's discussion, with the markup, notes and tables taken out."""
    text = rule.get("discussion") or ""
    text = re.sub(r"\[source[^\]]*\]\n----\n.*?\n----\n?", "", text, flags=re.S)
    text = re.sub(r"\|===.*?\|===", "", text, flags=re.S)
    text = re.sub(r"\[NOTE\]\n====\n.*?\n====", "", text, flags=re.S)
    paragraphs = []
    for paragraph in re.split(r"\n\s*\n", text):
        paragraph = " ".join(line.strip() for line in paragraph.splitlines()).strip()
        if not paragraph or paragraph.endswith(":") or paragraph.startswith(("NOTE", "IMPORTANT", "WARNING", "[", "link:", "*")):
            continue
        paragraph = paragraph.replace("_MUST NOT_", "should not").replace("_MUST_", "should")
        paragraph = re.sub(r"_([^_]+)_", r"\1", paragraph)
        paragraph = re.sub(r"\+([^+]+)\+", r"\1", paragraph)
        paragraph = re.sub(r"link:\S+\[([^\]]*)\]", r"\1", paragraph)
        if odv(rule) is not None:
            paragraph = paragraph.replace("$ODV", odv(rule))
        if "$ODV" in paragraph:
            fail(f"{rule['id']}: $ODV without a value")
        paragraphs.append(paragraph.rstrip("'"))
    return paragraphs[:2]


def probe(spec, where):
    """One probe of checks.yaml in the form the app reads."""
    if not isinstance(spec, dict) or not spec:
        fail(f"{where}: probe {spec!r}")
    if "anyOf" in spec or "allOf" in spec:
        kind = "anyOf" if "anyOf" in spec else "allOf"
        return {"kind": kind, "probes": [probe(item, where) for item in spec[kind]]}
    scope = next((key for key in SCOPES if key in spec), None)
    if scope or "plist" in spec:
        tests = [key for key in TESTS if key in spec]
        if len(tests) != 1:
            fail(f"{where}: one test of {sorted(TESTS)} expected in {spec}")
        missing = spec.get("missing", "fail")
        if missing not in ("pass", "fail", "unreadable"):
            fail(f"{where}: missing {missing!r}")
        out = {"kind": "preference", "scope": scope, "domain": spec[scope]} if scope else {"kind": "plist", "path": spec["plist"]}
        out.update({"key": str(spec["key"]), "test": {tests[0]: spec[tests[0]]}, "missing": missing})
        return out
    if "command" in spec:
        if spec["command"] not in COMMANDS:
            fail(f"{where}: command {spec['command']!r}")
        return {"kind": "command", "command": spec["command"], "contains": [s.lower() for s in spec.get("contains", [])],
                "lacks": [s.lower() for s in spec.get("lacks", [])], "exits": spec.get("exits", [0])}
    if "launchd" in spec:
        return {"kind": "launchd", "label": spec["launchd"], "file": spec["file"]}
    if "files" in spec:
        if spec.get("expect") not in ("present", "absent"):
            fail(f"{where}: files expect {spec.get('expect')!r}")
        return {"kind": "files", "paths": spec["files"], "expect": spec["expect"]}
    if "reader" in spec:
        if spec["reader"] not in READERS:
            fail(f"{where}: reader {spec['reader']!r}")
        out = {"kind": "reader", "reader": spec["reader"]}
        if "value" in spec:
            out["argument"] = str(spec["value"])
        return out
    if spec.get("admin") is True:
        return {"kind": "admin"}
    fail(f"{where}: probe {spec}")


def automated_checks(overlay, rules):
    checks = []
    for entry in overlay["checks"]:
        where = entry["id"]
        for rule_id in entry["rules"]:
            if rule_id not in rules:
                fail(f"{where}: no mSCP rule {rule_id}")
        refs = {}
        for bench in BENCHMARKS:
            found = set()
            for rule_id in entry["rules"]:
                cited = references(rules[rule_id], bench["os"])
                if "pick" in entry and cited:
                    cited = [cited[entry["pick"]]]
                found.update(cited)
            if not found:
                continue
            if len(found) != 1:
                fail(f"{where}: macOS {bench['os']} cites {sorted(found)}")
            cis_id, level = found.pop()
            refs[str(bench["os"])] = {"cis": cis_id, "level": level}
        if not refs:
            fail(f"{where}: no macOS version cites its rules")
        if entry.get("hardware") not in (None, *HARDWARE):
            fail(f"{where}: hardware {entry['hardware']!r}")
        if "description" in entry:
            description = entry["description"]
        else:
            paragraphs = []
            for rule_id in entry["rules"]:
                for paragraph in discussion(rules[rule_id])[: 2 if len(entry["rules"]) == 1 else 1]:
                    if paragraph not in paragraphs:
                        paragraphs.append(paragraph.rstrip("'"))
            description = "\n\n".join(paragraphs)
        check = {"id": entry["id"], "title": entry["title"], "description": description,
                 "recommended": str(entry["recommended"]), "why": entry["why"], "change": entry["change"],
                 "rules": entry["rules"], "references": refs, "probes": [probe(p, where) for p in entry["probes"]]}
        for key in ("pane", "hardware"):
            if key in entry:
                check[key] = entry[key]
        checks.append(check)
    return checks


def manual_checks(overlay):
    checks = []
    for entry in overlay["manual"]:
        versions = entry.get("os", [bench["os"] for bench in BENCHMARKS])
        check = {"id": entry["id"], "title": entry["title"], "description": entry["why"], "recommended": "Checked by hand",
                 "why": entry["why"], "change": entry["change"], "rules": [],
                 "references": {str(v): {"cis": str(entry["cis"]), "level": entry["level"]} for v in versions},
                 "probes": []}
        for key in ("pane", "hardware"):
            if key in entry:
                check[key] = entry[key]
        checks.append(check)
    return checks


def check_coverage(checks, rules):
    """Each macOS version: every rule cited for it belongs to a check, and no CIS number is given twice."""
    used = {rule_id for check in checks for rule_id in check["rules"]}
    for bench in BENCHMARKS:
        version = str(bench["os"])
        for rule_id, rule in rules.items():
            if references(rule, bench["os"]) and rule_id not in used and not rule_id.startswith("supplemental"):
                fail(f"macOS {version}: rule {rule_id} is cited but in no check")
        seen = {}
        for check in checks:
            ref = check["references"].get(version)
            if ref is None:
                continue
            if ref["cis"] in seen:
                fail(f"macOS {version}: {ref['cis']} in {seen[ref['cis']]} and {check['id']}")
            seen[ref["cis"]] = check["id"]


SHARED_WORDS = 8


def words(text):
    return re.findall(r"[a-z0-9]+(?:'[a-z]+)?", text.lower().replace("\u2019", "'"))


def shared_runs(checks, document_text):
    """Texts of the catalogue that share a run of SHARED_WORDS words with a CIS document."""
    document = words(document_text)
    runs = {tuple(document[i:i + SHARED_WORDS]) for i in range(len(document) - SHARED_WORDS + 1)}
    found = []
    for check in checks:
        for key in ("title", "description", "recommended", "why", "change"):
            text = words(check[key])
            for i in range(len(text) - SHARED_WORDS + 1):
                if tuple(text[i:i + SHARED_WORDS]) in runs:
                    found.append(f"{check['id']} {key}: {' '.join(text[i:i + SHARED_WORDS])}")
                    break
    return found


def verify_cis(checks, directory):
    """Compares numbers, levels and manual or automated with the text of the CIS documents, and fails when a text of
    the catalogue shares a run of SHARED_WORDS words with one of them."""
    problems = 0
    for bench in BENCHMARKS:
        path = pathlib.Path(directory) / f"{bench['document']}.txt"
        if not path.exists():
            print(f"skipped macOS {bench['os']}: no {path.name}")
            continue
        document_text = path.read_text(encoding="utf-8", errors="replace")
        for found in shared_runs(checks, document_text):
            problems += 1
            print(f"macOS {bench['os']}: text shared with the document: {found}")
        lines = [line.lstrip("\f") for line in document_text.split("\n")]
        document = {}
        for index, line in enumerate(lines):
            if line.strip() != "Profile Applicability:":
                continue
            start = index - 1
            while start >= 0 and not re.match(r"^\d+(\.\d+)+ ", lines[start]):
                start -= 1
            heading = " ".join(lines[start:index])
            level = next((l.strip() for l in lines[index + 1:index + 6] if l.strip().startswith("Level")), "")
            document[heading.split(" ", 1)[0]] = (level[-1:], "(Automated)" in heading)
        ours = {c["references"][str(bench["os"])]["cis"]: (str(c["references"][str(bench["os"])]["level"]), bool(c["probes"]))
                for c in checks if str(bench["os"]) in c["references"]}
        for cis_id in sorted(set(document) | set(ours), key=numbers):
            if document.get(cis_id) != ours.get(cis_id):
                problems += 1
                print(f"macOS {bench['os']} {cis_id}: document {document.get(cis_id)}, catalogue {ours.get(cis_id)}")
        print(f"macOS {bench['os']}: {len(document)} recommendations in the document, {len(ours)} in the catalogue")
    if problems:
        fail(f"{problems} differences from the CIS documents")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mscp", required=True, type=pathlib.Path)
    parser.add_argument("--verify-cis")
    args = parser.parse_args()
    head = subprocess.run(["git", "-C", str(args.mscp), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != MSCP_COMMIT:
        fail(f"{args.mscp} is at {head or 'no commit'}, expected {MSCP_COMMIT}")
    with open(CHECKS, encoding="utf-8") as handle:
        overlay = yaml.safe_load(handle)
    rules = load_rules(args.mscp)
    checks = automated_checks(overlay, rules) + manual_checks(overlay)
    check_coverage(checks, rules)
    ids = [check["id"] for check in checks]
    if len(ids) != len(set(ids)):
        fail("an id is used twice")
    for check in checks:
        for key in ("title", "description", "recommended", "why", "change"):
            check[key] = "\n\n".join(clean(p) for p in check[key].split("\n\n"))
    checks.sort(key=lambda c: (numbers(min((r["cis"] for r in c["references"].values()), key=numbers)), c["id"]))
    if args.verify_cis:
        verify_cis(checks, args.verify_cis)
    catalogue = {
        "format": 1,
        "source": {"name": "NIST macOS Security Compliance Project", "url": "https://github.com/usnistgov/macos_security",
                   "commit": MSCP_COMMIT, "license": "CC BY 4.0"},
        "benchmarks": [{key: bench[key] for key in ("os", "name", "version")} for bench in BENCHMARKS],
        "sections": overlay["sections"],
        "checks": checks,
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(catalogue, indent=1, ensure_ascii=True, sort_keys=False) + "\n", encoding="utf-8")
    for bench in BENCHMARKS:
        version = str(bench["os"])
        chosen = [c for c in checks if version in c["references"]]
        print(f"macOS {version}: {len(chosen)} recommendations, {sum(1 for c in chosen if c['probes'])} automated")


if __name__ == "__main__":
    main()
