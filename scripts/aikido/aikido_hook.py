#!/usr/bin/env python3
"""Local Aikido scans for git hooks (pre-commit, pre-push, post-commit).

Runs the scanners that Aikido's own MCP server (@aikidosec/mcp) downloads into
~/.cache/aikido-mcp, directly on the staged files, so no GitHub secret and no
GitHub CI job is involved:

  SAST         opengrep + Aikido rule pack      (no credential needed)
  secrets      aikido-local-scanner pre-commit-scan   (no credential needed)
  IaC          checkov                           (no credential needed)
  dependencies aikido-local-scanner ephemeral-scan    (needs the Aikido token
               the MCP already uses: AIKIDO_API_KEY env, or the env block of
               ~/.claude/settings.json; skipped with a warning when absent)

Only findings that are NEW compared to the base (HEAD for a commit, the merge
base for a push) and score >= AIKIDO_HOOK_MIN_SCORE (default 70 = high) block.
Candidates are confirmed through the Aikido MCP server (aikido_scan_paths) so
severities and the findings Aikido already triaged/ignored are honoured.

Scanner unavailable => fail-open with a loud warning and an event-log line
(AIKIDO_HOOK_STRICT=1 or `git config aikido.strict true` makes it fail-closed).
`git commit --no-verify` is the only bypass; post-commit logs every use.
"""
import base64
import concurrent.futures as cf
import datetime
import fnmatch
import getpass
import glob
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

VERSION = "1.0.0"
ZERO = "0" * 40
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 1500
MIN_SCORE_DEFAULT = 70
TOOL_TIMEOUT = {"opengrep": 120, "secrets": 60, "checkov": 120, "deps": 180, "mcp": 90}

DEFAULT_EXCLUDE = [
    "node_modules/*", "*/node_modules/*", "dist/*", "*/dist/*", "build/*", "*/build/*",
    "vendor/*", "*/vendor/*", "target/*", "*/target/*", ".git/*", ".grit/*", "graphify-out/*",
    "*.min.js", "*.min.css", "*.map", "*.lock", "*.lockb", "package-lock.json", "go.sum",
    "*.png", "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.ico", "*.pdf", "*.woff", "*.woff2",
    "*.ttf", "*.zip", "*.gz", "*.tar", "*.tgz", "*.jar", "*.bin", "*.so", "*.wasm",
]
DEP_FILES = re.compile(
    r"(^|/)(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|"
    r"bun\.lock|Cargo\.toml|Cargo\.lock|go\.mod|go\.sum|requirements[^/]*\.txt|Pipfile|Pipfile\.lock|"
    r"pyproject\.toml|poetry\.lock|uv\.lock|Gemfile|Gemfile\.lock|composer\.json|composer\.lock|"
    r"pom\.xml|build\.gradle(\.kts)?|packages\.lock\.json|[^/]+\.csproj)$")
IAC_FILES = re.compile(r"(^|/)(Dockerfile[^/]*|[^/]+\.dockerfile|[^/]+\.tf|[^/]+\.ya?ml)$")


class ToolUnavailable(Exception):
    pass


# ---------------------------------------------------------------- helpers
def put(path, data):
    """Write bytes or text to a path (scratch trees, markers, summaries)."""
    raw = data if isinstance(data, bytes) else data.encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        view = memoryview(raw)
        while view:
            view = view[os.write(fd, view):]
    finally:
        os.close(fd)


def jload(path):
    return json.loads(pathlib.Path(path).read_text())


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def say(msg=""):
    sys.stderr.write(msg + "\n")
    sys.stderr.flush()


def run(cmd, cwd=None, env=None, timeout=None, input=None):
    return subprocess.run(cmd, cwd=cwd, env=env, input=input, capture_output=True, timeout=timeout)


def git(*args, cwd=None, input=None, check=True):
    p = run(["git", *args], cwd=cwd, input=input)
    if check and p.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args), p.stderr.decode(errors="replace").strip()))
    return p.stdout


def git_text(*args, cwd=None):
    return git(*args, cwd=cwd).decode(errors="replace").strip()


def event_log_path():
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    d = os.path.join(base, "aikido-hooks")
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, "events.log")


def log_event(kind, repo, detail=""):
    try:
        who = "%s@%s" % (getpass.getuser(), socket.gethostname())
        with open(event_log_path(), "a") as f:
            f.write("%s | %s | %s | %s | %s\n" % (now(), kind, repo, who, detail))
    except Exception:
        pass


def strict(root):
    if os.environ.get("AIKIDO_HOOK_STRICT") == "1":
        return True
    p = run(["git", "config", "--get", "aikido.strict"], cwd=root)
    return p.stdout.decode().strip().lower() == "true"


def load_config(root):
    cfg = {}
    path = os.path.join(root, ".aikido-hook.json")
    try:
        if os.path.exists(path):
            cfg = jload(path)
        else:
            cfg = json.loads(git("show", "HEAD:.aikido-hook.json", cwd=root, check=True))
    except Exception:
        cfg = {}
    return cfg


def min_score(cfg):
    try:
        return int(os.environ.get("AIKIDO_HOOK_MIN_SCORE") or cfg.get("min_score") or MIN_SCORE_DEFAULT)
    except ValueError:
        return MIN_SCORE_DEFAULT


def repo_name(root, cfg):
    if cfg.get("repository_name"):
        return cfg["repository_name"]
    try:
        url = git_text("config", "--get", "remote.origin.url", cwd=root)
        return re.sub(r"\.git$", "", url.rstrip("/").split("/")[-1])
    except Exception:
        return os.path.basename(root)


def label(score):
    return "critical" if score >= 90 else "high" if score >= 70 else "medium" if score >= 40 else "low"


def plain(raw):
    """Last meaningful line of tool output, ANSI stripped, for one-line warnings."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", raw.decode(errors="replace"))
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return (lines[-1] if lines else "no output")[:160]


def norm_line(text):
    return " ".join(text.split())


# ---------------------------------------------------------------- tools
def cache_dir():
    return os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"), "aikido-mcp")


def _newest(pattern):
    hits = sorted(glob.glob(pattern), key=lambda p: [int(x) if x.isdigit() else 0 for x in re.split(r"[.\-/]", p)])
    return hits[-1] if hits else None


def find_tools():
    c = cache_dir()
    t = {
        "opengrep": _newest(os.path.join(c, "opengrep-*", "opengrep-cli")),
        "rules": os.path.join(c, "opengrep_rules") if os.path.isdir(os.path.join(c, "opengrep_rules")) else None,
        "checkov": _newest(os.path.join(c, "checkov-*", "checkov")),
        "scanner": _newest(os.path.join(c, "aikido-local-scanner", "*", "aikido-local-scanner")),
    }
    t["mcp"] = os.environ.get("AIKIDO_MCP_BIN") or _newest(
        os.path.join(os.path.expanduser("~"), ".npm", "_npx", "*", "node_modules", ".bin", "aikido-mcp"))
    return t


def api_key():
    k = os.environ.get("AIKIDO_API_KEY")
    if k:
        return k
    try:
        k = jload(os.path.join(os.path.expanduser("~"), ".claude", "settings.json")).get("env", {}).get("AIKIDO_API_KEY")
        if k:
            return k
    except Exception:
        pass
    try:
        return pathlib.Path(os.path.join(os.path.expanduser("~"), ".config", "aikido", "api-key")).read_text().strip() or None
    except Exception:
        return None


def api_url(key):
    regions = {"us": "https://bg.us.aikido.dev", "me": "https://bg.me.aikido.dev", "au": "https://bg.au.aikido.dev"}
    try:
        seg = key.split(".")[1]
        seg += "=" * (-len(seg) % 4)
        region = json.loads(base64.urlsafe_b64decode(seg)).get("region", "eu")
    except Exception:
        region = "eu"
    return regions.get(region, "https://ide.aikido.dev")


GIT_ENV_VARS = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_QUARANTINE_PATH")


def scratch_git_env():
    """Environment for git run inside a scratch directory. Hooks run with GIT_DIR / GIT_INDEX_FILE set, which would
    make `git init` / `git add` in a temp dir act on the REAL repository."""
    env = dict(os.environ)
    for k in GIT_ENV_VARS:
        env.pop(k, None)
    return env


def clean_env():
    env = scratch_git_env()
    env.pop("AIKIDO_SKIP_PRE_COMMIT", None)  # the scanner's own silent bypass is not honoured
    return env


# ---------------------------------------------------------------- change set
def parse_raw(out):
    """Parse `git diff --raw -z` into [(status, old_path, new_path, old_sha, new_sha, new_mode)]."""
    parts = out.split(b"\0")
    i, res = 0, []
    while i < len(parts) and parts[i].startswith(b":"):
        meta = parts[i][1:].decode().split()
        new_mode, old_sha, new_sha, status = meta[1], meta[2], meta[3], meta[4]
        if status[0] in "RC":
            old, new = parts[i + 1].decode(errors="replace"), parts[i + 2].decode(errors="replace")
            i += 3
        else:
            old = new = parts[i + 1].decode(errors="replace")
            i += 2
        res.append((status[0], old, new, old_sha, new_sha, new_mode))
    return res


def excluded(path, patterns):
    return any(fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(os.path.basename(path), pat) for pat in patterns)


def materialize(root, changes, patterns):
    """Write head and base blobs into two temp trees. Returns (tmp, headdir, basedir, files, skipped)."""
    tmp = tempfile.mkdtemp(prefix="aikido-hook-")
    head, base = os.path.join(tmp, "head"), os.path.join(tmp, "base")
    os.makedirs(head)
    os.makedirs(base)
    files, deleted = [], []
    skipped = 0
    for status, old, new, old_sha, new_sha, mode in changes:
        if status == "D":  # deleted file: scan the base side only, so removed findings count as cleared
            if not excluded(old, patterns):
                try:
                    bdata = git("cat-file", "blob", old_sha, cwd=root)
                    if len(bdata) <= MAX_FILE_BYTES and b"\0" not in bdata[:8000]:
                        bdst = os.path.join(base, old)
                        os.makedirs(os.path.dirname(bdst), exist_ok=True)
                        put(bdst, bdata)
                        deleted.append(old)
                except Exception:
                    pass
            continue
        if mode in ("120000", "160000") or excluded(new, patterns):
            continue
        try:
            data = git("cat-file", "blob", new_sha, cwd=root)
        except Exception:
            continue
        if len(data) > MAX_FILE_BYTES or b"\0" in data[:8000] or len(files) >= MAX_FILES:
            skipped += 1
            continue
        dst = os.path.join(head, new)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        put(dst, data)
        if status in "MRC" and set(old_sha) != {"0"}:
            try:
                bdata = git("cat-file", "blob", old_sha, cwd=root)
                bdst = os.path.join(base, new)  # base content filed under the NEW path so findings compare 1:1
                os.makedirs(os.path.dirname(bdst), exist_ok=True)
                put(bdst, bdata)
            except Exception:
                pass
        files.append(new)
    return tmp, head, base, files, skipped, deleted


# ---------------------------------------------------------------- scanners
def line_fp(tree, rel, line):
    try:
        lines = pathlib.Path(os.path.join(tree, rel)).read_text(errors="replace").splitlines()
        if 1 <= line <= len(lines):
            return norm_line(lines[line - 1])
    except Exception:
        pass
    return ""


def finding(kind, rule, rel, line, score, title, tree):
    rel = os.path.normpath(rel.lstrip("/")) if rel else rel
    return {"kind": kind, "rule": rule, "file": rel, "line": line, "score": score, "title": title,
            "fp": (rel, line_fp(tree, rel, line))}


def scan_sast(tools, tree):
    if not (tools["opengrep"] and tools["rules"]):
        raise ToolUnavailable("opengrep or its rule pack missing in %s" % cache_dir())
    if not os.listdir(tree):
        return []
    meta = {}
    try:
        meta = jload(os.path.join(tools["rules"], "rules_metadata", "metadata.json"))
    except Exception:
        pass
    p = run([tools["opengrep"], "--config", tools["rules"], "--sarif", "--experimental", "--quiet",
             "--disable-nosem", "--disable-version-check", "."], cwd=tree, timeout=TOOL_TIMEOUT["opengrep"])
    if p.returncode > 2 or not p.stdout.strip():
        raise ToolUnavailable("opengrep exit %s: %s" % (p.returncode, plain(p.stderr)))
    sarif = json.loads(p.stdout)
    out = []
    for r in sarif["runs"][0].get("results", []):
        if r.get("suppressions"):
            continue
        loc = r["locations"][0]["physicalLocation"]
        m = meta.get(r["ruleId"], {})
        out.append(finding("sast", r["ruleId"], loc["artifactLocation"]["uri"], loc["region"]["startLine"],
                           m.get("base_score", 50), m.get("title") or r["ruleId"], tree))
    return out


def scan_secrets(tools, tree):
    if not tools["scanner"]:
        raise ToolUnavailable("aikido-local-scanner missing in %s" % cache_dir())
    if not os.listdir(tree):
        return []
    work = tempfile.mkdtemp(prefix="aikido-sec-")
    try:
        r = os.path.join(work, "r")
        shutil.copytree(tree, r)
        genv = scratch_git_env()
        for step in (["git", "init", "-q", "."], ["git", "-c", "core.hooksPath=/dev/null", "add", "-A", "-f"]):
            if run(step, cwd=r, env=genv).returncode != 0:
                raise ToolUnavailable("could not stage the scratch tree for the secrets scan")
        if not os.path.isdir(os.path.join(r, ".git")):
            raise ToolUnavailable("scratch git repository missing")
        p = run([tools["scanner"], "pre-commit-scan", "."], cwd=r, env=clean_env(), timeout=TOOL_TIMEOUT["secrets"])
        text = p.stdout.decode(errors="replace")
        if p.returncode not in (0, 1):
            raise ToolUnavailable("pre-commit-scan exit %s: %s" % (p.returncode, plain(p.stderr)))
        out = []
        for blk in re.split(r"Secret #\d+:", text)[1:]:
            f = re.search(r"File:\s*(.+)", blk)
            ln = re.search(r"Line:\s*(\d+)", blk)
            d = re.search(r"Description:\s*(.+)", blk)
            if f and ln:
                out.append(finding("secret", "secret", f.group(1).strip(), int(ln.group(1)), 80,
                                   (d.group(1).strip() if d else "secret detected"), tree))
        if p.returncode == 1 and not out:
            raise ToolUnavailable("pre-commit-scan reported secrets but output could not be parsed")
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)


def scan_iac(tools, tree, files):
    iac = [f for f in files if IAC_FILES.search(f)]
    if not iac:
        return []
    if not tools["checkov"]:
        raise ToolUnavailable("checkov missing in %s" % cache_dir())
    work = tempfile.mkdtemp(prefix="aikido-iac-")
    try:
        n = 0
        src = os.path.join(work, "src")
        for f in iac:
            if os.path.exists(os.path.join(tree, f)):
                dst = os.path.join(src, f)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy(os.path.join(tree, f), dst)
                n += 1
        if not n:
            return []
        outdir = os.path.join(work, "out")
        os.makedirs(outdir)
        p = run([tools["checkov"], "--soft-fail", "--skip-download", "--no-fail-on-crash", "--skip-framework",
                 "secrets", "kustomize", "sca_image", "sca_package", "--output", "sarif", "--directory", src,
                 "--output-file-path", outdir], timeout=TOOL_TIMEOUT["checkov"])
        sf = os.path.join(outdir, "results_sarif.sarif")
        if p.returncode >= 1 or not os.path.exists(sf):
            raise ToolUnavailable("checkov exit %s" % p.returncode)
        out = []
        for r in jload(sf)["runs"][0].get("results", []):
            if r.get("suppressions"):
                continue
            loc = r["locations"][0]["physicalLocation"]
            uri = loc["artifactLocation"]["uri"]
            marker = os.path.basename(work) + "/src/"
            rel = uri.split(marker, 1)[1] if marker in uri else uri.lstrip("/")
            out.append(finding("iac", r["ruleId"], rel, loc["region"]["startLine"], None,
                               r.get("message", {}).get("text", r["ruleId"])[:120], tree))
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)


def dep_manifests(root, new_paths, source):
    """Collect manifests (+ same-directory sibling manifests) from `source`
    ('index' or a commit) for every changed manifest directory."""
    dirs = {os.path.dirname(p) for p in new_paths if DEP_FILES.search(p)}
    res = {}
    for d in dirs:
        spec = d if d else "."
        if source == "index":
            names = git("ls-files", "-z", "--", spec, cwd=root).split(b"\0")
        else:
            names = git("ls-tree", "-r", "-z", "--name-only", source, "--", spec, cwd=root).split(b"\0")
        for n in names:
            n = n.decode(errors="replace")
            if n and os.path.dirname(n) == d and DEP_FILES.search(n):
                try:
                    res[n] = git("show", (":" + n) if source == "index" else ("%s:%s" % (source, n)), cwd=root)
                except Exception:
                    pass
    return res


def scan_deps(tools, manifests, repo, key):
    if not manifests:
        return []
    if not tools["scanner"]:
        raise ToolUnavailable("aikido-local-scanner missing in %s" % cache_dir())
    if not key:
        raise ToolUnavailable("no Aikido token (AIKIDO_API_KEY) for the dependency scan")
    work = tempfile.mkdtemp(prefix="aikido-dep-")
    try:
        src = os.path.join(work, "src")
        for n, data in manifests.items():
            dst = os.path.join(src, n)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            put(dst, data)
        out = os.path.join(work, "out.json")
        env = clean_env()
        env["AIKIDO_API_KEY"] = key
        env["AIKIDO_API_URL"] = api_url(key)
        p = run([tools["scanner"], "ephemeral-scan", src, "--scan-types", "dependencies", "--repositoryname", repo,
                 "--result-output", out, "--tmpdirectory", os.path.join(work, "tmp")], env=env, timeout=TOOL_TIMEOUT["deps"])
        if not os.path.exists(out):
            raise ToolUnavailable("dependency scan failed (exit %s): %s" % (p.returncode, plain(p.stdout + p.stderr)))
        res = []
        for f in jload(out).get("findings", []):
            if f.get("type") not in (None, "open_source_dependency"):
                continue
            res.append({"kind": "dep", "rule": "dependency", "file": f.get("file", ""), "line": 0,
                        "score": f.get("aikido_severity", 50), "title": f.get("description") or f.get("title", ""),
                        "fp": (f.get("file", ""), f.get("description", ""))})
        return res
    finally:
        shutil.rmtree(work, ignore_errors=True)


def mcp_confirm(tools, headdir, files, repo):
    """Ask Aikido's MCP server (aikido_scan_paths) for severities + triage state of the candidate files."""
    cmd = [tools["mcp"]] if tools["mcp"] else ["npx", "-y", "@aikidosec/mcp"]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env=scratch_git_env())
    deadline = time.time() + TOOL_TIMEOUT["mcp"]

    def rpc(i, method, params):
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}) + "\n").encode())
        proc.stdin.flush()
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                break
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if m.get("id") == i:
                return m
        raise ToolUnavailable("MCP server did not answer in %ss" % TOOL_TIMEOUT["mcp"])

    try:
        rpc(1, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                              "clientInfo": {"name": "aikido-git-hook", "version": VERSION}})
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode())
        proc.stdin.flush()
        args = {"paths": [os.path.join(headdir, f) for f in files], "root": headdir, "repository_name": repo}
        m = rpc(2, "tools/call", {"name": "aikido_scan_paths", "arguments": args})
        result = m.get("result") or {}
        text = "".join(c.get("text", "") for c in result.get("content", []))
        if result.get("isError") or "error" in m:
            raise ToolUnavailable("MCP scan error: %s" % (text or m.get("error"))[:200] if text or m.get("error") else "MCP scan error")
        out = []
        for i in json.loads(text).get("issues", []):
            f = os.path.normpath(i["issue_file"])
            if not os.path.exists(os.path.join(headdir, f)) and f.startswith("aikido-mcp-") and os.sep in f:
                f = f.split(os.sep, 1)[1]  # IaC paths come back under the MCP's own temp dir
            out.append({"kind": "mcp", "rule": i["issue_rule_id"], "file": f, "line": i["issue_start_line"],
                        "score": i["issue_severity"], "title": i["issue_title"],
                        "fp": (f, line_fp(headdir, f, i["issue_start_line"]))})
        return out
    except (ValueError, KeyError) as e:
        raise ToolUnavailable("MCP answer unreadable: %s" % e)
    finally:
        try:
            proc.kill()
        except Exception:
            pass


# ---------------------------------------------------------------- engine
def multiset(findings):
    d = {}
    for f in findings:
        d[f["fp"]] = d.get(f["fp"], 0) + 1
    return d


def diff_findings(head, base):
    """Return (new, cleared_count) using multiset difference on (file, line text)."""
    bm = multiset(base)
    new = []
    for f in head:
        if bm.get(f["fp"], 0) > 0:
            bm[f["fp"]] -= 1
        else:
            new.append(f)
    return new, sum(bm.values())


def evaluate(root, changes, cfg, base_deps_always, source_head, source_base):
    """Scan head vs base. Returns dict(new, cleared, blocking, warnings, errors, files, threshold)."""
    repo = repo_name(root, cfg)
    patterns = DEFAULT_EXCLUDE + list(cfg.get("exclude", []))
    threshold = min_score(cfg)
    tools = find_tools()
    warnings, errors = [], []
    tmp, headdir, basedir, files, skipped, deleted = materialize(root, changes, patterns)
    try:
        if skipped:
            warnings.append("%d file(s) skipped (binary, > %d bytes, or over the %d-file cap)" % (skipped, MAX_FILE_BYTES, MAX_FILES))
        new_paths = [c[2] for c in changes if c[0] != "D"]
        has_deps = any(DEP_FILES.search(p) for p in new_paths)
        key = api_key() if has_deps else None

        def guarded(name, fn, *a):
            try:
                return fn(*a)
            except ToolUnavailable as e:
                errors.append("%s: %s" % (name, e))
            except subprocess.TimeoutExpired:
                errors.append("%s: timed out" % name)
            except Exception as e:  # noqa
                errors.append("%s: %s" % (name, e))
            return None

        jobs = {}
        with cf.ThreadPoolExecutor(max_workers=8) as ex:
            if files or deleted:
                for side_, d in (("head", headdir), ("base", basedir)):
                    jobs[("sast", side_)] = ex.submit(guarded, "sast", scan_sast, tools, d)
                    jobs[("secret", side_)] = ex.submit(guarded, "secrets", scan_secrets, tools, d)
                    jobs[("iac", side_)] = ex.submit(guarded, "iac", scan_iac, tools, d, files + deleted)
            if has_deps:
                hm = dep_manifests(root, new_paths, source_head)
                jobs[("dep", "head")] = ex.submit(guarded, "dependencies", scan_deps, tools, hm, repo, key)
                if base_deps_always and source_base:
                    jobs[("dep", "base")] = ex.submit(guarded, "dependencies(base)", scan_deps, tools,
                                                      dep_manifests(root, new_paths, source_base), repo, key)
            res = {k: v.result() for k, v in jobs.items()}

        def side(kinds, which):
            out, ok = [], True
            for k in kinds:
                if (k, which) in res:
                    r = res[(k, which)]
                    if r is None:
                        ok = False
                    out += r or []
            return out, ok

        kinds = ("sast", "secret", "iac")
        head, head_ok = side(kinds, "head")
        base, base_ok = side(kinds, "base")
        if head_ok and base_ok:
            new_code, cleared_code = diff_findings(head, base)
        else:
            new_code, cleared_code = (head if head_ok else []), 0
            if head_ok:
                warnings.append("base scan incomplete: every finding on changed files is counted as new")

        dhead, dok = side(("dep",), "head")
        new_deps, cleared_deps = dhead, 0
        if ("dep", "base") in res:
            dbase, dbok = side(("dep",), "base")
            if dok and dbok:
                new_deps, cleared_deps = diff_findings(dhead, dbase)

        cand = [f for f in new_code if f["kind"] in ("secret", "iac") or (f["kind"] == "sast" and f["score"] >= threshold)]
        blocking_dep = [f for f in new_deps if f["score"] >= threshold]
        if blocking_dep and ("dep", "base") not in res and source_base:
            # a pre-existing CVE must not block an unrelated manifest edit: diff against the base manifests
            dbase = guarded("dependencies(base)", scan_deps, tools, dep_manifests(root, new_paths, source_base), repo, key)
            if dbase is not None and dok:
                new_deps, cleared_deps = diff_findings(dhead, dbase)
                blocking_dep = [f for f in new_deps if f["score"] >= threshold]
        blocking = []
        if cand:
            cfiles = sorted({f["file"] for f in cand})
            try:
                confirmed = mcp_confirm(tools, headdir, cfiles, repo)
                basefp = multiset(base)
                for f in confirmed:
                    if f["score"] >= threshold:
                        if basefp.get(f["fp"], 0) > 0:
                            basefp[f["fp"]] -= 1
                        else:
                            blocking.append(f)
            except (ToolUnavailable, OSError, subprocess.SubprocessError) as e:
                errors.append("MCP confirmation unavailable (%s); blocking on the local severities" % e)
                blocking = [f for f in cand if f["kind"] in ("secret", "sast")]
        blocking += blocking_dep
        errors[:] = list(dict.fromkeys(errors))
        return {"new": new_code + new_deps, "cleared": cleared_code + cleared_deps, "blocking": blocking,
                "warnings": warnings, "errors": errors, "files": files, "threshold": threshold}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def report_block(what, result):
    say("")
    say("aikido-hook: %s BLOCKED: %d new finding(s) at or above score %d (high/critical)"
        % (what, len(result["blocking"]), result["threshold"]))
    for f in result["blocking"][:25]:
        loc = "%s:%s" % (f["file"], f["line"]) if f["line"] else f["file"]
        say("  [%s %s] %s  %s" % (f["score"], label(f["score"]), loc, (f["title"] or "")[:110]))
    if len(result["blocking"]) > 25:
        say("  ... %d more" % (len(result["blocking"]) - 25))
    for e in result["errors"]:
        say("  note: " + e)
    say("Fix the finding, or triage it in Aikido (ignoring needs Xore's OK). Do not suppress it in code.")
    say("Emergency only: git %s --no-verify (the bypass is logged)." % ("commit" if what == "commit" else "push"))
    say("")


def unavailable(root, what, errors, repo):
    st = strict(root)
    say("")
    say("aikido-hook: WARNING: %s scan did NOT fully run (%s):" % (what, "fail-closed" if st else "fail-open, continuing"))
    for e in errors:
        say("  - %s" % e)
    say("  Diagnose: python3 %s status   |   re-prime the scanners: python3 %s prime" % (sys.argv[0], sys.argv[0]))
    say("")
    log_event("UNAVAILABLE", repo, ("%s: %s" % (what, "; ".join(errors)))[:300])
    return 1 if st else 0


# ---------------------------------------------------------------- commands
def mark_ran(marker):
    try:
        put(marker, now())
    except OSError:
        pass


def cmd_pre_commit():
    t0 = time.time()
    root = git_text("rev-parse", "--show-toplevel")
    cfg = load_config(root)
    repo = repo_name(root, cfg)
    marker = git_text("rev-parse", "--git-path", "aikido-precommit-ran", cwd=root)
    try:  # a stale marker from a blocked attempt must not hide a later --no-verify commit
        os.remove(marker)
    except OSError:
        pass
    has_head = run(["git", "rev-parse", "-q", "--verify", "HEAD"], cwd=root).returncode == 0
    changes = parse_raw(git("diff", "--cached", "--raw", "-z", "-M", "--diff-filter=ACMR", "--no-abbrev", cwd=root))
    if not changes:
        mark_ran(marker)
        return 0
    res = evaluate(root, changes, cfg, False, "index", "HEAD" if has_head else None)
    dt = time.time() - t0
    if res["blocking"]:
        report_block("commit", res)
        log_event("BLOCK", repo, "%d finding(s) in %d file(s), %.1fs" % (len(res["blocking"]), len(res["files"]), dt))
        return 1
    for w in res["warnings"]:
        say("aikido-hook: note: " + w)
    if res["errors"]:
        rc = unavailable(root, "commit", res["errors"], repo)
        if rc == 0:
            mark_ran(marker)
        return rc
    mark_ran(marker)
    say("aikido-hook: ok (%d file(s), %d new finding(s) below the block threshold, %.1fs)"
        % (len(res["files"]), len(res["new"]), dt))
    log_event("PASS", repo, "%d file(s), %.1fs" % (len(res["files"]), dt))
    return 0


def default_base(root, remote):
    for ref in ("refs/remotes/%s/HEAD" % remote, "refs/remotes/%s/main" % remote, "refs/remotes/%s/master" % remote):
        if run(["git", "rev-parse", "-q", "--verify", ref], cwd=root).returncode == 0:
            return ref
    return None


def cmd_pre_push(args):
    remote = args[0] if args else "origin"
    root = git_text("rev-parse", "--show-toplevel")
    cfg = load_config(root)
    repo = repo_name(root, cfg)
    rc = 0
    lines = []
    for raw in sys.stdin.read().splitlines():
        try:
            lref, lsha, rref, rsha = raw.split()
        except ValueError:
            continue
        if lsha == ZERO or not lref.startswith("refs/heads/"):
            continue
        t0 = time.time()
        base = None
        dbranch = default_base(root, remote)
        if rsha != ZERO and dbranch and rref == "refs/heads/" + dbranch.rsplit("/", 1)[-1]:
            base = rsha if run(["git", "cat-file", "-e", rsha], cwd=root).returncode == 0 else None
        if base is None and dbranch:
            base = run(["git", "merge-base", lsha, dbranch], cwd=root).stdout.decode().strip() or None
        if base is None:
            say("aikido-hook: pre-push: no base to diff against for %s (fetch %s first); skipped" % (lref, remote))
            log_event("UNAVAILABLE", repo, "pre-push: no merge base for %s" % lref)
            continue
        changes = parse_raw(git("diff", "--raw", "-z", "-M", "--diff-filter=ACMRD", "--no-abbrev", base, lsha, cwd=root))
        if not changes:
            continue
        res = evaluate(root, changes, cfg, True, lsha, base)
        dt = time.time() - t0
        line = "Aikido: %d new / %d cleared" % (len(res["new"]), res["cleared"])
        if res["errors"]:
            line += " (INCOMPLETE: %s)" % ", ".join(e.split(":")[0] for e in res["errors"])
        lines.append("%s -> %s" % (lref.replace("refs/heads/", ""), line))
        say("aikido-hook: pre-push %s  [%d file(s), %.1fs]" % (line, len(res["files"]), dt))
        if res["blocking"]:
            report_block("push", res)
            log_event("BLOCK", repo, "push %s: %d finding(s), %.1fs" % (lref, len(res["blocking"]), dt))
            rc = 1
        elif res["errors"]:
            rc = rc or unavailable(root, "push", res["errors"], repo)
        else:
            log_event("PASS", repo, "push %s: %s, %.1fs" % (lref, line, dt))
    if lines:
        try:
            path = git_text("rev-parse", "--git-path", "aikido-pr-summary", cwd=root)
            put(path, "\n".join(lines) + "\n")
            say("aikido-hook: PR-body line written to %s" % path)
        except Exception:
            pass
        print("\n".join(lines))
    return rc


def cmd_post_commit():
    root = git_text("rev-parse", "--show-toplevel")
    marker = git_text("rev-parse", "--git-path", "aikido-precommit-ran", cwd=root)
    if os.path.exists(marker):
        try:
            os.remove(marker)
        except OSError:
            pass
        return 0
    gd = git_text("rev-parse", "--git-dir", cwd=root)
    gd = gd if os.path.isabs(gd) else os.path.join(root, gd)
    for state in ("CHERRY_PICK_HEAD", "REVERT_HEAD", "MERGE_HEAD", "MERGE_MSG", "rebase-merge", "rebase-apply"):
        if os.path.exists(os.path.join(gd, state)):
            return 0  # rebase / cherry-pick / merge / revert do not run pre-commit by design
    if len(git_text("rev-list", "--parents", "-n", "1", "HEAD", cwd=root).split()) > 2:
        return 0
    repo = repo_name(root, load_config(root))
    sha = git_text("rev-parse", "--short", "HEAD", cwd=root)
    branch = run(["git", "branch", "--show-current"], cwd=root).stdout.decode().strip() or "(detached)"
    log_event("BYPASS", repo, "commit %s on %s created without the pre-commit scan (--no-verify)" % (sha, branch))
    say("aikido-hook: commit %s was created WITHOUT the pre-commit Aikido scan (--no-verify). Logged to %s."
        % (sha, event_log_path()))
    return 0


def cmd_status():
    t = find_tools()
    print("aikido_hook %s  cache=%s" % (VERSION, cache_dir()))
    for k in ("opengrep", "rules", "checkov", "scanner", "mcp"):
        print("  %-9s %s" % (k, t[k] or "MISSING"))
    print("  token     %s" % ("present" if api_key() else "MISSING (dependency scan will be skipped)"))
    print("  events    %s" % event_log_path())
    return 0 if all(t[k] for k in ("opengrep", "rules", "checkov", "scanner")) else 1


def cmd_prime():
    """Populate ~/.cache/aikido-mcp through the official MCP server (it downloads Aikido's scanner binaries)."""
    tools = find_tools()
    tmp = tempfile.mkdtemp(prefix="aikido-prime-")
    try:
        put(os.path.join(tmp, "prime.py"), "print('prime')\n")
        mcp_confirm(tools, tmp, ["prime.py"], "prime")
    except Exception as e:
        print("prime failed: %s" % e)
        return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return cmd_status()


def main():
    if len(sys.argv) < 2:
        say(__doc__)
        return 2
    cmd, args = sys.argv[1], sys.argv[2:]
    try:
        if cmd == "pre-commit":
            return cmd_pre_commit()
        if cmd == "pre-push":
            return cmd_pre_push(args)
        if cmd == "post-commit":
            return cmd_post_commit()
        if cmd == "status":
            return cmd_status()
        if cmd == "prime":
            return cmd_prime()
    except Exception as e:  # a hook bug must be neither a silent pass nor a hard break
        root = os.getcwd()
        say("aikido-hook: INTERNAL ERROR in %s: %s" % (cmd, e))
        log_event("UNAVAILABLE", os.path.basename(root), "internal error in %s: %s" % (cmd, e))
        return 1 if strict(root) else 0
    say("unknown command %s" % cmd)
    return 2


if __name__ == "__main__":
    sys.exit(main())
