#!/usr/bin/env python3
"""Build, validate and scaffold detection packages.

Each package lives in detections/<id>/README.md. The README is the single
source of truth: any fenced code block preceded by a hidden marker

    <!-- deploy: <filename> -->

is extracted to detections/<id>/rules/<filename> so people can drop the file
straight into their tooling. Blocks that share a filename are concatenated.

Usage:
    python3 tools/build.py build          # regenerate rules/ and the README index
    python3 tools/build.py check          # validate everything; fail if rules/ is stale
    python3 tools/build.py new <id> --title "..." --blog URL [--cve CVE-...]...

Only the standard library and PyYAML are required. yara-python is used for
compiling YARA rules when installed (CI installs it); without it YARA gets a
structural check only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DET = ROOT / "detections"
REGISTRY = ROOT / "registry.yml"
TEMPLATE = ROOT / "templates" / "PACKAGE_TEMPLATE.md"
INDEX_START, INDEX_END = "<!-- index:start -->", "<!-- index:end -->"

BLOCK = 20
BASES = {"wazuh": 114000, "suricata": 1960000, "modsecurity": 10000}
LIMITS = {"wazuh": (100000, 120000), "suricata": (1, 4294967295), "modsecurity": (1, 99999)}
UINT32_MAX = 4294967295

MARKER = re.compile(r"^<!--\s*deploy:\s*([\w.\-]+)\s*-->\s*\n```[^\n]*\n(.*?)^```", re.S | re.M)


# --------------------------------------------------------------------------- registry

def load_registry() -> list[dict]:
    return yaml.safe_load(REGISTRY.read_text())["packages"]


def save_registry(pkgs: list[dict]) -> None:
    header = []
    for line in REGISTRY.read_text().splitlines():
        if line.startswith("packages:"):
            break
        header.append(line)
    REGISTRY.write_text("\n".join(header) + "\n" +
                        yaml.safe_dump({"packages": pkgs}, sort_keys=False, width=120, allow_unicode=True))


# --------------------------------------------------------------------------- extraction

def extract(pkg_dir: Path) -> dict[str, str]:
    """Return {filename: content} for every tagged block in the package README."""
    text = (pkg_dir / "README.md").read_text()
    files: dict[str, list[str]] = {}
    for name, body in MARKER.findall(text):
        files.setdefault(name, []).append(body.rstrip("\n"))
    out = {}
    for name, bodies in files.items():
        content = "\n\n".join(bodies) + "\n"
        if kind(name) == "wazuh" and "<group" not in content:
            # Wazuh refuses rules outside a <group>; wrap so the file loads as-is.
            gid = re.sub(r"[^a-z0-9]+", "_", pkg_dir.name.lower()).strip("_")
            content = f'<group name="{gid},">\n{content}</group>\n'
        header = ("# Generated from README.md by tools/build.py; edit the README, not this file.\n"
                  if kind(name) in {"suricata", "auditd", "modsecurity", "apache"} else "")
        out[name] = header + content
    return out


def kind(name: str) -> str:
    n = name.lower()
    if n.endswith((".yar", ".yara")):
        return "yara"
    if n.endswith(".xml"):
        return "wazuh"
    if n.endswith(".json"):
        return "misp"
    if n.endswith((".yml", ".yaml")):
        return "sigma"
    if n.endswith(".rules"):
        return "suricata" if "suricata" in n or "snort" in n else "auditd"
    if n.endswith(".conf"):
        return "modsecurity" if "modsec" in n or "coraza" in n else "apache"
    if n.endswith((".kql", ".spl", ".sh", ".ps1", ".sql")):
        return "query"
    return "other"


# --------------------------------------------------------------------------- validators

class Report:
    def __init__(self):
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def err(self, where, msg):
        self.errors.append(f"ERROR   {where}: {msg}")

    def warn(self, where, msg):
        self.warnings.append(f"warning {where}: {msg}")


def suricata_rules(content: str) -> list[str]:
    joined = re.sub(r"\\\n\s*", " ", content)
    return [l.strip() for l in joined.splitlines()
            if l.strip() and not l.strip().startswith("#")]


def check_suricata(where, content, rep, ids):
    for rule in suricata_rules(content):
        m = re.search(r"\bsid\s*:\s*(\d+)\s*;", rule)
        if not m:
            rep.err(where, f"rule without sid: {rule[:80]}")
            continue
        sid = int(m.group(1))
        if sid > UINT32_MAX:
            rep.err(where, f"sid {sid} exceeds uint32 ({UINT32_MAX}); Suricata will reject it")
        if not re.search(r"\brev\s*:\s*\d+\s*;", rule):
            rep.err(where, f"sid {sid} has no rev")
        if "msg:" not in rule:
            rep.err(where, f"sid {sid} has no msg")
        if rule.count("(") < 1 or not rule.rstrip().endswith(")"):
            rep.err(where, f"sid {sid}: rule options not closed with ')'")
        ids["suricata"].append(sid)


def check_wazuh(where, content, rep, ids):
    try:
        root = ET.fromstring(f"<wrapper>{content}</wrapper>")
    except ET.ParseError as e:
        rep.err(where, f"XML does not parse: {e}")
        return
    local = set()
    rules = root.iter("rule")
    for r in rules:
        rid = r.get("id")
        if not rid or not rid.isdigit():
            rep.err(where, f"rule with missing/non-numeric id: {rid!r}")
            continue
        rid = int(rid)
        local.add(rid)
        ids["wazuh"].append(rid)
        if r.find("description") is None:
            rep.err(where, f"rule {rid} has no <description>")
        lvl = r.get("level")
        if lvl is None or not lvl.isdigit() or not 0 <= int(lvl) <= 16:
            rep.err(where, f"rule {rid} level must be 0-16, got {lvl!r}")
    for r in root.iter("rule"):
        for tag in ("if_sid", "if_matched_sid"):
            for ref in r.findall(tag):
                for v in re.split(r"[,\s]+", (ref.text or "").strip()):
                    if v.isdigit() and int(v) >= 100000 and int(v) not in local:
                        rep.warn(where, f"rule {r.get('id')} {tag} {v} not defined in this package")


def check_modsec(where, content, rep, ids):
    for m in re.finditer(r"[\"',]id:(\d+)", content):
        ids["modsecurity"].append(int(m.group(1)))
    if "@inspectFile" in content:
        rep.warn(where, "@inspectFile references an external script; make sure the README says where it comes from")


AUDITD_OK = re.compile(r"^-(a|w|e|b|D|f|r|W|A|S|F|C|k|p|i|s|l|c|v|--backlog_wait_time|--loginuid-immutable)\b")


def check_auditd(where, content, rep, _ids):
    for n, line in enumerate(content.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if not AUDITD_OK.match(s):
            rep.err(where, f"line {n} is not an auditctl rule: {s[:70]}")
            continue
        if s.startswith(("-a", "-w")) and " -k " not in f" {s} " and "-F key=" not in s:
            rep.warn(where, f"line {n} has no -k key, so it can't be correlated: {s[:70]}")


def check_yara(where, content, rep, _ids):
    try:
        import yara  # type: ignore
    except ImportError:
        if not re.search(r"^\s*(private\s+|global\s+)*rule\s+\w+", content, re.M):
            rep.err(where, "no YARA rule found")
        if content.count("{") != content.count("}"):
            rep.err(where, "unbalanced braces")
        rep.warn(where, "yara-python not installed; structural check only (CI compiles)")
        return
    try:
        yara.compile(source=content)
    except yara.Error as e:  # SyntaxError and friends
        rep.err(where, f"YARA does not compile: {e}")


def check_misp(where, content, rep, _ids):
    try:
        d = json.loads(content)
    except json.JSONDecodeError as e:
        rep.err(where, f"JSON does not parse: {e}")
        return
    ev = d.get("Event")
    if not isinstance(ev, dict) or not ev.get("info"):
        rep.err(where, "MISP export must have Event.info")
        return
    uuids = []
    for a in ev.get("Attribute", []) + [a for o in ev.get("Object", []) for a in o.get("Attribute", [])]:
        if not a.get("type") or "value" not in a:
            rep.err(where, f"attribute missing type/value: {str(a)[:80]}")
        if a.get("uuid"):
            uuids.append(a["uuid"])
    dup = {u for u in uuids if uuids.count(u) > 1}
    if dup:
        rep.err(where, f"duplicate attribute uuids: {sorted(dup)[:3]}")


def check_sigma(where, content, rep, _ids):
    try:
        docs = [d for d in yaml.safe_load_all(content) if d]
    except yaml.YAMLError as e:
        rep.err(where, f"YAML does not parse: {e}")
        return
    for d in docs:
        missing = [k for k in ("title", "id", "logsource", "detection") if k not in d]
        if missing:
            rep.err(where, f"sigma rule {d.get('title', '?')!r} missing {missing}")


VALIDATORS = {"suricata": check_suricata, "wazuh": check_wazuh, "modsecurity": check_modsec,
              "auditd": check_auditd, "yara": check_yara, "misp": check_misp, "sigma": check_sigma}


# --------------------------------------------------------------------------- index

def index_markdown(pkgs: list[dict]) -> str:
    live = [p for p in pkgs if p["status"] in ("published", "draft")]
    backlog = [p for p in pkgs if p["status"] == "backlog"]
    lines = [INDEX_START, "",
             f"**{len(live)} packages** · {len(backlog)} blog posts awaiting a package "
             f"(see [registry.yml](registry.yml))", "",
             "| Package | What | Rule files | Blog |", "|---|---|---|---|"]
    for p in sorted(live, key=lambda p: p["blog"], reverse=True):
        files = sorted(extract(DET / p["id"]).keys())
        flist = ", ".join(f"[`{f}`](detections/{p['id']}/rules/{f})" for f in files) or "—"
        draft = " *(draft)*" if p["status"] == "draft" else ""
        posts = [f"[post]({p['blog']})"] + [f"[update]({q['blog']})" for q in pkgs
                                            if q.get("covered_by") == p["id"]]
        lines.append(f"| [{p['id']}](detections/{p['id']}/){draft} | {p['title']} | {flist} | "
                     f"{' · '.join(posts)} |")
    if backlog:
        lines += ["", "<details><summary>Backlog: covered on the blog, no package yet</summary>", "",
                  "| Package id | What | Blog |", "|---|---|---|"]
        for p in sorted(backlog, key=lambda p: p["blog"], reverse=True):
            lines.append(f"| {p['id']} | {p['title']} | [post]({p['blog']}) |")
        lines += ["", "</details>"]
    lines += ["", INDEX_END]
    return "\n".join(lines)


def update_index(pkgs, write: bool) -> bool:
    readme = ROOT / "README.md"
    text = readme.read_text()
    new = re.sub(re.escape(INDEX_START) + r".*?" + re.escape(INDEX_END),
                 lambda _: index_markdown(pkgs), text, flags=re.S)
    if write and new != text:
        readme.write_text(new)
    return new == text


# --------------------------------------------------------------------------- commands

def cmd_build(args) -> int:
    pkgs = load_registry()
    for p in pkgs:
        if p["status"] not in ("published", "draft"):
            continue
        d = DET / p["id"]
        rules = d / "rules"
        wanted = extract(d)
        rules.mkdir(exist_ok=True)
        for old in rules.iterdir():
            if old.name not in wanted:
                old.unlink()
        for name, content in wanted.items():
            (rules / name).write_text(content)
        print(f"built {p['id']}: {', '.join(sorted(wanted)) or 'no tagged blocks'}")
    update_index(pkgs, write=True)
    print("README index updated")
    return 0


def overlaps(a, b):
    return a[0] <= b[1] and b[0] <= a[1]


def cmd_check(args) -> int:
    rep = Report()
    pkgs = load_registry()
    seen = set()
    blocks = []  # (engine, range, pkg)
    for p in pkgs:
        pid = p.get("id")
        if pid in seen:
            rep.err("registry", f"duplicate id {pid}")
        seen.add(pid)
        if p.get("status") not in ("published", "draft", "backlog", "wontfix", "covered"):
            rep.err("registry", f"{pid}: bad status {p.get('status')!r}")
        for eng, rng in (p.get("rule_ids") or {}).items():
            if eng not in LIMITS or len(rng) != 2 or rng[0] > rng[1]:
                rep.err("registry", f"{pid}: bad rule_ids.{eng} {rng}")
                continue
            lo, hi = LIMITS[eng]
            if eng != "modsecurity" and not (lo <= rng[0] and rng[1] <= hi):
                rep.err("registry", f"{pid}: {eng} block {rng} outside {lo}-{hi}")
            for e2, r2, p2 in blocks:
                if e2 == eng and overlaps(rng, r2):
                    rep.err("registry", f"{pid}: {eng} block {rng} overlaps {p2} {r2}")
            blocks.append((eng, rng, pid))

    on_disk = {d.name for d in DET.iterdir() if d.is_dir()}
    for p in pkgs:
        exists = p["id"] in on_disk
        if p["status"] in ("published", "draft") and not exists:
            rep.err("registry", f"{p['id']} is {p['status']} but detections/{p['id']}/ is missing")
        if p["status"] == "covered":
            target = next((q for q in pkgs if q["id"] == p.get("covered_by")), None)
            if not target or target["status"] not in ("published", "draft"):
                rep.err("registry", f"{p['id']} is covered but covered_by={p.get('covered_by')!r} is not a live package")
        if p["status"] in ("backlog", "wontfix", "covered") and exists:
            rep.err("registry", f"detections/{p['id']}/ exists but registry status is {p['status']}")
    for name in on_disk - seen:
        rep.err("registry", f"detections/{name}/ has no registry entry")

    all_ids = {"suricata": {}, "wazuh": {}, "modsecurity": {}}
    for p in pkgs:
        if p["status"] not in ("published", "draft"):
            continue
        d = DET / p["id"]
        readme = (d / "README.md").read_text()
        for sec in ("## Detection Limitations", "## Key IoCs Reference"):
            if sec not in readme:
                rep.warn(p["id"], f"README has no '{sec}' section")
        if p["status"] == "published" and re.search(r"\bTODO\b|\{\{[A-Z_]+\}\}", readme):
            rep.err(p["id"], "published package still contains TODO / template placeholders")
        wanted = extract(d)
        if not wanted:
            rep.err(p["id"], "no <!-- deploy: ... --> tagged blocks in README")
        ids = {"suricata": [], "wazuh": [], "modsecurity": []}
        for name, content in wanted.items():
            where = f"{p['id']}/rules/{name}"
            on = d / "rules" / name
            if not on.exists() or on.read_text() != content:
                rep.err(where, "out of date with README; run `python3 tools/build.py build`")
            v = VALIDATORS.get(kind(name))
            if v:
                v(where, content, rep, ids)
        extra = {f.name for f in (d / "rules").glob("*")} - set(wanted) if (d / "rules").exists() else set()
        for f in extra:
            rep.err(f"{p['id']}/rules/{f}", "not generated from README; tag the block or delete the file")
        for eng, vals in ids.items():
            rng = (p.get("rule_ids") or {}).get(eng)
            for v in vals:
                if rng is None:
                    rep.err(p["id"], f"{eng} id {v} used but no rule_ids.{eng} block reserved in registry.yml")
                    break
                if not rng[0] <= v <= rng[1]:
                    rep.err(p["id"], f"{eng} id {v} outside reserved block {rng}")
                if v in all_ids[eng] and all_ids[eng][v] != p["id"]:
                    rep.err(p["id"], f"{eng} id {v} also used by {all_ids[eng][v]}")
                if vals.count(v) > 1:
                    rep.err(p["id"], f"{eng} id {v} used more than once")
                all_ids[eng][v] = p["id"]

    if not update_index(pkgs, write=False):
        rep.err("README.md", "index is stale; run `python3 tools/build.py build`")

    for line in rep.warnings + rep.errors:
        print(line)
    print(f"\n{len([p for p in pkgs if p['status'] in ('published','draft')])} packages checked: "
          f"{len(rep.errors)} error(s), {len(rep.warnings)} warning(s)")
    return 1 if rep.errors else 0


def next_block(pkgs, engine):
    used = [tuple(p["rule_ids"][engine]) for p in pkgs if engine in (p.get("rule_ids") or {})]
    start = BASES[engine]
    while any(overlaps((start, start + BLOCK - 1), u) for u in used):
        start += BLOCK
    if start + BLOCK - 1 > LIMITS[engine][1]:
        sys.exit(f"no free {engine} block left")
    return [start, start + BLOCK - 1]


def cmd_new(args) -> int:
    pkgs = load_registry()
    d = DET / args.id
    if d.exists():
        sys.exit(f"{d} already exists")
    entry = next((p for p in pkgs if p["id"] == args.id), None)
    if entry is None:
        if not (args.title and args.blog):
            sys.exit("new package not in registry: pass --title and --blog")
        entry = {"id": args.id, "title": args.title, "cves": args.cve or
                 ([args.id] if args.id.startswith("CVE-") else []), "blog": args.blog}
        pkgs.append(entry)
    entry["status"] = "draft"
    entry["rule_ids"] = entry.get("rule_ids") or {e: next_block(pkgs, e) for e in BASES}
    r = entry["rule_ids"]
    text = TEMPLATE.read_text()
    subs = {
        "ID": args.id, "TITLE": entry["title"], "BLOG": entry["blog"],
        "CVES": ", ".join(entry["cves"]) or "n/a", "DATE": dt.date.today().isoformat(),
        "KEY": re.sub(r"[^a-z0-9]+", "_", args.id.lower()).strip("_"),
        "YARA": re.sub(r"[^A-Za-z0-9]+", "_", args.id).strip("_"),
        "WAZUH": str(r["wazuh"][0] + 1), "WAZUH2": str(r["wazuh"][0] + 2),
        "SID": str(r["suricata"][0] + 1),
        "WAZUH_RANGE": f"{r['wazuh'][0]}–{r['wazuh'][1]}",
        "SID_RANGE": f"{r['suricata'][0]}–{r['suricata'][1]}",
        "MODSEC_RANGE": f"{r['modsecurity'][0]}–{r['modsecurity'][1]}",
    }
    for k, v in subs.items():
        text = text.replace("{{%s}}" % k, v)
    d.mkdir(parents=True)
    (d / "README.md").write_text(text)
    save_registry(sorted(pkgs, key=lambda p: p["blog"]))
    print(f"created {d}/README.md (status: draft)")
    print(f"reserved ids: {r}")
    print("fill in the README, then set status: published in registry.yml and run build + check")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    sub.add_parser("check")
    n = sub.add_parser("new")
    n.add_argument("id", help="folder name: primary CVE (CVE-2026-12345) or a slug for campaigns")
    n.add_argument("--title")
    n.add_argument("--blog")
    n.add_argument("--cve", action="append")
    args = ap.parse_args()
    return {"build": cmd_build, "check": cmd_check, "new": cmd_new}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
