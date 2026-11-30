#!/usr/bin/env python3
"""Static scan of one password-protected payload archive.

Unpacks the archive into a scratch directory, scans every member statically and
writes text reports only. Samples are never executed: they are read by 7za, hashed,
matched with YARA (yara-python), scanned by ClamAV (clamscan), parsed by capa and
FLOSS (static strings only). The scratch directory is deleted before exit and must
never be uploaded.

Exit codes
  0  archive decrypted, every member hash matches its name, reports written
  1  archive could not be opened or a member hash does not match its name
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter

import yara

SAMPLE_EXT = {".dll", ".exe", ".elf", ".sh", ".py", ".php", ".ps1", ".zip", ".txt", ".bin"}


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def magic_kind(path):
    with open(path, "rb") as f:
        head = f.read(4)
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    return "other"


def compile_yara(rule_dirs):
    filepaths, skipped = {}, []
    for rule_dir in rule_dirs:
        for root, dirs, files in os.walk(rule_dir):
            dirs[:] = [d for d in dirs if d != "_invalid"]
            for name in files:
                if not name.endswith((".yar", ".yara")):
                    continue
                full = os.path.join(root, name)
                key = os.path.splitext(os.path.relpath(full, rule_dir))[0].replace(os.sep, "_")
                filepaths[f"{os.path.basename(rule_dir)}_{key}"] = full
    compiled_ok = {}
    for ns, path in sorted(filepaths.items()):
        try:
            yara.compile(filepath=path)
            compiled_ok[ns] = path
        except yara.Error as exc:
            skipped.append({"rule_file": os.path.basename(path), "error": str(exc)[:200]})
    rules = yara.compile(filepaths=compiled_ok) if compiled_ok else None
    return rules, sorted(compiled_ok), skipped


def run(cmd, timeout):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except FileNotFoundError:
        return 127, "", f"not installed: {cmd[0]}"


def clamav_scan(directory):
    code, out, err = run(["clamscan", "-r", "--no-summary", "--infected", "--max-filesize=512M",
                          "--max-scansize=1G", directory], timeout=3600)
    findings = {}
    for line in out.splitlines():
        if ": " in line and line.endswith(" FOUND"):
            path, signature = line.rsplit(": ", 1)
            findings[os.path.basename(path)] = signature[: -len(" FOUND")]
    return {"exit": code, "findings": findings, "error": err.strip()[-300:] if code not in (0, 1) else ""}


def error_summary(err):
    """Last exception line of a traceback (or the last line), not source context."""
    lines = [ln.strip() for ln in (err or "").splitlines() if ln.strip()]
    for ln in reversed(lines):
        if ln.split(":")[0].split(" ")[0].endswith(("Error", "Exception", "Failure")) or ": " in ln and ln.split(":")[0].isidentifier():
            return ln[:300]
    return (lines[-1] if lines else "")[:300]


def capa_scan(path, rules_dir, timeout):
    code, out, err = run(["capa", "-j", "-r", rules_dir, path], timeout=timeout)
    if code != 0:
        return {"status": "error" if code != -1 else "timeout", "detail": error_summary(err)}
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return {"status": "error", "detail": "unparseable capa output"}
    rules = sorted((data.get("rules") or {}).keys())
    return {"status": "ok", "rule_count": len(rules), "capabilities": rules[:200]}


def floss_scan(path, timeout):
    code, out, err = run(["floss", "--only", "static", "-j", path], timeout=timeout)
    if code != 0:
        return {"status": "error" if code != -1 else "timeout", "detail": error_summary(err)}
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return {"status": "error", "detail": "unparseable floss output"}
    strings = (data.get("strings") or {}).get("static_strings") or []
    values = [s.get("string", "") for s in strings]
    return {"status": "ok", "static_string_count": len(values),
            "sample": [v[:120] for v in values[:40]]}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--archive", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--workdir", required=True, help="scratch directory on the runner; never uploaded")
    ap.add_argument("--reports", required=True, help="output directory for text reports")
    ap.add_argument("--rules", action="append", default=[], help="YARA rule directory (repeatable)")
    ap.add_argument("--capa-rules", required=True)
    ap.add_argument("--per-file-timeout", type=int, default=120)
    ap.add_argument("--skip-clamav", action="store_true", help="local tests only; CI always runs ClamAV")
    args = ap.parse_args(argv)

    os.makedirs(args.reports, exist_ok=True)
    stem = os.path.splitext(os.path.basename(args.archive))[0]
    scratch = tempfile.mkdtemp(prefix="unpack-", dir=args.workdir)
    result = {"archive": args.archive, "members": [], "errors": []}
    try:
        code, out, err = run(["7za", "t", f"-p{args.password}", args.archive], timeout=900)
        if code != 0:
            result["errors"].append(f"archive test failed (exit {code})")
            _write(args.reports, stem, result)
            return 1
        code, out, err = run(["7za", "x", f"-p{args.password}", "-y", f"-o{scratch}", args.archive], timeout=1800)
        if code != 0:
            result["errors"].append(f"extract failed (exit {code})")
            _write(args.reports, stem, result)
            return 1

        members = []
        for root, _, files in os.walk(scratch):
            for name in files:
                members.append(os.path.join(root, name))
        members.sort()

        integrity_fail = []
        for path in members:
            expected = os.path.splitext(os.path.basename(path))[0]
            actual = sha256_of(path)
            if actual != expected:
                integrity_fail.append(os.path.basename(path))
        result["member_count"] = len(members)
        result["integrity_mismatch"] = integrity_fail
        if integrity_fail:
            result["errors"].append(f"{len(integrity_fail)} member(s) do not match their sha256 name")

        rules, rule_files, rule_errors = compile_yara(args.rules)
        result["yara_rule_files"] = len(rule_files)
        result["yara_rule_compile_errors"] = rule_errors

        if args.skip_clamav:
            clam = {"exit": None, "findings": {}, "error": "skipped by --skip-clamav (local tests only)"}
        else:
            clam = clamav_scan(scratch)
        result["clamav"] = clam

        per_member = []
        kinds = Counter()
        for path in members:
            name = os.path.basename(path)
            kind = magic_kind(path)
            kinds[kind] += 1
            entry = {
                "member": os.path.relpath(path, scratch),
                "size": os.path.getsize(path),
                "kind": kind,
                "sha256_matches_name": name not in integrity_fail,
                "yara": [],
                "clamav": clam["findings"].get(name),
                "capa": None,
                "floss": None,
            }
            if rules is not None:
                try:
                    entry["yara"] = sorted({m.rule for m in rules.match(path, timeout=args.per_file_timeout)})
                except yara.Error as exc:
                    entry["yara_error"] = str(exc)[:200]
            if kind in ("pe", "elf"):
                entry["capa"] = capa_scan(path, args.capa_rules, args.per_file_timeout)
                entry["floss"] = floss_scan(path, args.per_file_timeout)
            per_member.append(entry)
        result["members"] = per_member
        result["kind_counts"] = dict(kinds)
        result["yara_hit_members"] = sum(1 for m in per_member if m["yara"])
        result["clamav_hit_members"] = sum(1 for m in per_member if m["clamav"])
        result["capa_ok"] = sum(1 for m in per_member if m["capa"] and m["capa"]["status"] == "ok")
        result["capa_not_ok"] = sum(1 for m in per_member if m["capa"] and m["capa"]["status"] != "ok")
        _write(args.reports, stem, result)
        return 1 if integrity_fail else 0
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _write(reports_dir, stem, result):
    with open(os.path.join(reports_dir, f"{stem}.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
    lines = [
        f"# Static scan: {os.path.basename(result['archive'])}",
        "",
        f"- members: {result.get('member_count', 0)}",
        f"- integrity mismatches: {len(result.get('integrity_mismatch', []))}",
        f"- YARA rule files: {result.get('yara_rule_files', 0)} (skipped {len(result.get('yara_rule_compile_errors', []))})",
        f"- YARA hit members: {result.get('yara_hit_members', 0)}",
        f"- ClamAV hit members: {result.get('clamav_hit_members', 0)}",
        f"- capa analysed: {result.get('capa_ok', 0)} ok, {result.get('capa_not_ok', 0)} not ok",
        f"- errors: {'; '.join(result.get('errors', [])) or 'none'}",
        "",
        "| member | kind | size | yara | clamav | capa rules |",
        "|---|---|---:|---|---|---:|",
    ]
    for m in result.get("members", []):
        capa_rules = m["capa"].get("rule_count", "") if m.get("capa") else ""
        lines.append(f"| `{m['member']}` | {m['kind']} | {m['size']} | "
                     f"{', '.join(m['yara']) or '-'} | {m['clamav'] or '-'} | {capa_rules} |")
    with open(os.path.join(reports_dir, f"{stem}.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
