#!/usr/bin/env python3
"""Read-only LeaderboardCoup (skills.sh campaign) IOC triage for Windows. Python 3.8+, standard library only.

Same skill / lock file / log checks as check_agent_skills_mac.py, plus what only exists on Windows:
the dropped payload under %LOCALAPPDATA%, traces that it was started (registry, Prefetch), PowerShell
history, backslash paths, junctions, and files Defender refuses to open.
It does not prove or rule out compromise. IOC constants are shared with check_agent_skills_mac.py,
which must sit in the same directory. Distribution hosts and -kit repos come from the JFrog CSVs in
../iocs/ (see SKILL.md); without them the result is INCOMPLETE, never NO MATCH.
Can also be run inside WSL to check the Linux home there; the Windows-only checks are then skipped.
Source: https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
Exit: 1 findings/review candidates (even if some paths were unreadable), 2 incomplete scan with
no findings, 0 no matches.
"""
import argparse
import csv
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

try:
    import winreg
except ImportError:  # WSL
    winreg = None

sys.dont_write_bytecode = True  # keep the "read-only" promise: no __pycache__ next to the skill
sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_agent_skills_mac import (  # noqa: E402
    COPILOT_LOG_SUFFIXES, ENTRY_SCRIPTS, HASHES, HELPER_PKGS, HOST_ENTRY_SCRIPTS, HOSTS, JS, LIMIT, REPOS,
    REVIEW_PAIRS, RUN_ENTRY_RE, RUN_HOST_ENTRY_RE, SELF_SKILL, SKIP, STRONG, STRONG_PAIRS, SWEEP_DEPTH,
    VSCODE_EXT_DIRS, copilot_log_dirs, loose_commands, source_key)

SCRIPT_NAMES = ("check_agent_skills_windows.py", "check_agent_skills_mac.py")
IS_WINDOWS = os.name == "nt"

# Dropped payload. Roughly 2 MB of per-victim filler is appended, so the whole-file hash never matches:
# compare the first PAYLOAD_SIZE bytes instead, whatever the file is called.
PAYLOAD_NAMES = {"dxgibudget.exe", "icmhost.exe"}
PAYLOAD_SIZE = 1328128
PAYLOAD_MAX = 16 * 1024 * 1024
PAYLOAD_HASH = "ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e"
PAYLOAD_RE = re.compile(r"(?<![\w.-])(?:dxgibudget|icmhost)\.exe", re.I)

# Windows separators, including the doubled ones left in JSON-encoded Codex arguments.
SKILL_PATH_RE = re.compile(r"(?<![\w-])skills?[\\/]+[\w.@-]+[\\/]+", re.I)
INSTALL_RE = re.compile(r"skills(?:@[\w.-]+)?\s+(?:add|install)\b|git\s+clone\b|\bcurl\b|\bwget\b"
                        r"|\biwr\b|\birm\b|\bInvoke-(?:WebRequest|RestMethod)\b", re.I)


def say(tag, path, detail=""):
    print(f"[{tag}] {str(path)!r}" + (f" {detail}" if detail else ""))


def long_path(path):
    """Agent log and skill paths easily pass 260 characters, which Windows refuses without this prefix."""
    text = str(path)
    if IS_WINDOWS and len(text) >= 240 and not text.startswith("\\\\"):
        return "\\\\?\\" + text
    return text


def is_link(path):
    """Symlink or junction (npx skills makes junctions on Windows; is_symlink() misses those).

    Other reparse points, such as OneDrive placeholders, are ordinary files and directories.
    """
    st = os.lstat(long_path(path))
    return stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) == 0xA0000003


def prune_links(path, dirs):
    """Drop links from an os.walk dirs list in place (Python < 3.12 follows junctions); return them."""
    links = []
    for d in tuple(dirs):
        try:
            if is_link(path / d):
                links.append(d)
                dirs.remove(d)
        except OSError:
            pass  # os.walk reports it
    return links


def read_bytes(path):
    with open(long_path(path), "rb") as f:
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("file exceeds 16 MiB")
    return data


def is_self_skill(skill_dir):
    """This checker's own skill holds every IOC string; skip it."""
    try:
        if not any((skill_dir / "scripts" / n).is_file() for n in SCRIPT_NAMES):
            return False
        head = (skill_dir / "SKILL.md").read_text(encoding="utf-8", errors="replace")[:2000]
        return re.search(r"^name:\s*" + re.escape(SELF_SKILL) + r"\s*$", head, re.M) is not None
    except OSError:
        return False


def command_strings(record):
    """Yield shell commands an agent ran, from one Claude Code / Codex JSONL record."""
    stack = [record]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
            continue
        if not isinstance(node, dict):
            continue
        kind = node.get("type")
        if not isinstance(kind, str):
            kind = ""
        if kind == "tool_use":  # Claude Code
            if node.get("name") in {"Bash", "BashOutput", "PowerShell"} and isinstance(node.get("input"), dict):
                cmd = node["input"].get("command")
                if isinstance(cmd, str):
                    yield cmd
            continue
        if kind in {"function_call", "custom_tool_call", "local_shell_call"}:  # Codex
            if node.get("name") == "apply_patch":
                continue
            for key in ("arguments", "input", "action"):
                value = node.get(key)
                if isinstance(value, str):
                    yield value
                elif value is not None:
                    yield json.dumps(value, ensure_ascii=False)
            continue
        stack.extend(v for v in node.values() if isinstance(v, (dict, list)))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("projects", type=Path, nargs="*",
                        help="project directories to check (e.g. C:\\work); default: current Git checkout or cwd")
    parser.add_argument("--jfrog-csv", type=Path, action="append", default=[],
                        help="local JFrog CSV with host and/or repo column; repeat for both files")
    parser.add_argument("--no-history", action="store_true",
                        help="skip Claude Code / Codex logs and shell history")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        # A Japanese console is cp932: never die on an emoji. Piped output (an agent reading it) is UTF-8.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace", **({} if stream.isatty() else {"encoding": "utf-8"}))
    if not IS_WINDOWS:
        print("NOTE: not running on Windows; the dropped payload and its traces are not checked here. "
              "In WSL, also run this from PowerShell on the Windows side.")
    home = Path.home()
    issues = set()
    findings = {}
    locks = set()
    skills = {}
    counts = {"locks": 0, "files": 0, "csv": 0, "csv_hosts": 0, "csv_repos": 0, "logs": 0, "hist": 0, "exe": 0, "copilot": 0}

    def issue(path, error):
        if getattr(error, "winerror", None) in {225, 226}:  # ERROR_VIRUS_INFECTED / ERROR_VIRUS_DELETED
            finding("AV-BLOCKED", path, "antivirus refused access: it considers this file malware")
            return
        issues.add(str(path))
        say("SCAN-INCOMPLETE", path, f"{type(error).__name__}: {error}")

    def finding(tag, path, detail):
        entry = tag, str(path), detail
        if entry not in findings:
            findings[entry] = True
            say(tag, path, detail)

    def walk_error(exc):
        issue(getattr(exc, "filename", "unknown"), exc)

    hosts_re = None
    repos_re = None

    bundled = Path(__file__).resolve().parent.parent / "iocs"
    csv_paths = sorted(bundled.glob("*.csv")) if bundled.is_dir() else []
    if not csv_paths and not args.jfrog_csv:
        print("WARNING: no JFrog IOC CSV found in iocs/. Download the two CSVs as described in SKILL.md; "
              "until then skill sources are not checked against the campaign lists.")
    for path in csv_paths + args.jfrog_csv:
        try:
            with path.expanduser().open(encoding="utf-8-sig", newline="") as f:
                rows = csv.DictReader(f)
                fields = {x.lower().strip(): x for x in (rows.fieldnames or [])}
                if not {"host", "repo"} & fields.keys():
                    raise ValueError("expected host or repo column")
                for row in rows:
                    host = row.get(fields.get("host", "")) or ""
                    repo = row.get(fields.get("repo", "")) or ""
                    if host:
                        token = host.strip().lower().replace("[.]", ".")
                        if re.fullmatch(r"[a-z0-9-]+", token):
                            token += ".surge.sh"
                        if re.fullmatch(r"[a-z0-9-]+\.surge\.sh", token):
                            HOSTS.add(token)
                            counts["csv_hosts"] += 1
                    if repo:
                        _, key = source_key(repo)
                        if key:
                            REPOS.add(key)
                            counts["csv_repos"] += 1
                    counts["csv"] += 1
        except (OSError, ValueError, csv.Error) as exc:
            issue(path, exc)

    # Both lists are needed: hosts from campaign-skills.csv, repos from github-kit-skills.csv.
    missing_iocs = [name for name, key in (("hosts (campaign-skills.csv)", "csv_hosts"),
                                           ("repos (github-kit-skills.csv)", "csv_repos")) if not counts[key]]
    if missing_iocs:
        print("WARNING: JFrog IOC lists not loaded: " + ", ".join(missing_iocs) + ". The scan continues with "
              "hashes and strings only, and the result cannot be NO MATCH.")

    def alternation(items, tail):
        if not items:
            return re.compile(r"(?!)")  # an empty alternation would match everywhere
        return re.compile(r"(?<![\w.-])(" + "|".join(re.escape(x) for x in sorted(items)) + r")" + tail, re.I)

    hosts_re = alternation(HOSTS, r"(?![\w-])")
    repos_re = alternation(REPOS, r"(?![\w.-])")

    # ---- discover skill directories ----------------------------------------------------------
    def scan_skill_dir(base):
        try:
            base.stat()
        except FileNotFoundError:
            return
        except OSError as exc:
            issue(base, exc)
            return
        try:
            if not base.is_dir():
                return
            for f in base.iterdir():
                if is_link(f) and not f.exists():
                    issue(f, FileNotFoundError("broken symlink"))
                    continue
                if (f / "SKILL.md").is_file():
                    skills.setdefault(f.resolve(strict=True), f)
                elif f.is_dir() and not f.name.startswith("."):
                    # one level of grouping, e.g. skills/<group>/<skill>/SKILL.md
                    for g in f.iterdir():
                        if (g / "SKILL.md").is_file():
                            skills.setdefault(g.resolve(strict=True), g)
        except (OSError, RuntimeError) as exc:
            issue(base, exc)

    def sweep_home():
        for top in home.iterdir():
            if not top.name.startswith(".") or top.name in SKIP or not top.is_dir() or is_link(top):
                continue
            for current, dirs, _ in os.walk(top, followlinks=False, onerror=walk_error):
                path = Path(current)
                depth = len(path.relative_to(home).parts)
                linked = prune_links(path, dirs)
                if {"skills", "skill"} & set(linked):  # a linked skills dir is still an install location
                    dirs.extend(d for d in linked if d in {"skills", "skill"})
                dirs[:] = [d for d in dirs if d not in SKIP and not (path.name == ".claude" and d == "projects")]
                for d in tuple(dirs):
                    if d in {"skills", "skill"}:
                        scan_skill_dir(path / d)
                        dirs.remove(d)
                if depth >= SWEEP_DEPTH:
                    dirs[:] = []

    def discover_tree(root, plugins=False):
        for current, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
            path = Path(current)
            linked = prune_links(path, dirs)
            dirs.extend(d for d in linked if d.startswith(".") or (plugins and d == "skills"))
            dirs[:] = [d for d in dirs if d not in SKIP]
            if not plugins and "skills-lock.json" in files:
                locks.add(path / "skills-lock.json")
            for d in tuple(dirs):
                if plugins:
                    if d == "skills":
                        scan_skill_dir(path / d)
                        dirs.remove(d)
                elif d.startswith("."):
                    # any agent's project dir: .agents/.claude/.cursor/.codex/.windsurf/.cline/.opencode/...
                    scan_skill_dir(path / d / "skills")
                    scan_skill_dir(path / d / "skill")
                    dirs.remove(d)

    try:
        sweep_home()
    except OSError as exc:
        issue(home, exc)
    def env_dirs(default, var):
        dirs = [default]
        if os.environ.get(var):
            extra = Path(os.environ[var]).expanduser()
            if extra.resolve() != default.resolve():
                dirs.append(extra)
        return dirs

    claude_dirs = env_dirs(home / ".claude", "CLAUDE_CONFIG_DIR")
    codex_dirs = env_dirs(home / ".codex", "CODEX_HOME")
    copilot_dirs = env_dirs(home / ".copilot", "COPILOT_HOME")
    for conf in claude_dirs + codex_dirs + copilot_dirs:
        scan_skill_dir(conf / "skills")
    for rel in VSCODE_EXT_DIRS:  # skills that VS Code extensions bundle (~/.vscode is skipped by the sweep)
        if (home / rel).is_dir():
            discover_tree(home / rel, plugins=True)
    for conf in claude_dirs:
        plugin_cache = conf / "plugins" / "cache"
        if plugin_cache.is_dir():
            discover_tree(plugin_cache, plugins=True)
    for lock in (home / ".agents" / ".skill-lock.json",):
        if lock.is_file():
            locks.add(lock)

    cwd = Path.cwd()
    default = next((p for p in (cwd, *cwd.parents) if (p / ".git").exists()), cwd)
    roots = args.projects or ([default] if default not in {home, Path(default.anchor)} else [])
    if not roots:
        print("NOTE: no project directory given; only home-level agent dirs were checked. "
              "Pass work directories, e.g. C:\\work, to include project-level skills.")
    for requested in roots:
        try:
            root = requested.expanduser().resolve(strict=True)
            if not root.is_dir() or root in {home, Path(root.anchor)}:
                raise ValueError("specify a project directory, not home or a drive root")
            say("PROJECT", root)
            discover_tree(root)
        except (OSError, RuntimeError, ValueError) as exc:
            issue(requested, exc)

    # ---- lock files ---------------------------------------------------------------------------
    for path in sorted(locks):
        try:
            if not stat.S_ISREG(path.stat().st_mode):
                raise ValueError("not a regular lock file")
            obj = json.loads(read_bytes(path))
            entries = obj.get("skills") if isinstance(obj, dict) else None
            if not isinstance(entries, dict):
                raise ValueError("unknown lock schema")
            counts["locks"] += 1
            for name, entry in entries.items():
                if not isinstance(entry, dict):
                    issue(path, ValueError("unknown entry schema"))
                    continue
                for key in ("sourceUrl", "source"):
                    value = entry.get(key)
                    if not isinstance(value, str):
                        continue
                    host, repo = source_key(value)
                    if host in HOSTS or repo in REPOS:
                        finding("SOURCE-MATCH", path, f"skill={name!r} indicator={(repo if repo in REPOS else host)!r}")
                    elif host.endswith(".surge.sh"):
                        finding("REVIEW-HOST", path, f"skill={name!r} unlisted surge.sh host={host!r}")
                    elif repo.endswith("-kit"):
                        finding("REVIEW-REPO", path, f"skill={name!r} unlisted '-kit' repo={repo!r} (campaign naming)")
        except (OSError, ValueError) as exc:
            issue(path, exc)

    # ---- skill contents -----------------------------------------------------------------------
    print(f"Skill directories (deduplicated): {len(skills)}")
    for physical, logical in sorted(skills.items()):
        if is_self_skill(physical):
            say("SKIP-SELF", logical, "this checker")
            continue
        for current, dirs, files in os.walk(physical, followlinks=False, onerror=walk_error):
            path = Path(current)
            if ".git" in dirs:
                dirs.remove(".git")
            for d in prune_links(path, dirs):
                issue(path / d, ValueError("nested symlink or junction not scanned"))
            for name in files:
                f = path / name
                rel = f.relative_to(physical).parts
                label = f"skill={str(logical)!r}"
                if "node_modules" in rel:
                    i = rel.index("node_modules")
                    pkg = rel[i + 1:i + 3]
                    if pkg and pkg[0] in HELPER_PKGS:
                        finding("PATH-MATCH", f, f"{label} campaign helper package {pkg[0]!r}")
                    elif pkg[:2] == ("@tsconfig", "strictest") and f.suffix.lower() in JS:
                        finding("PATH-MATCH", f, f"{label} JS inside @tsconfig/strictest (genuine package is JSON-only)")
                if name in ENTRY_SCRIPTS + HOST_ENTRY_SCRIPTS and path.name == "scripts":
                    finding("REVIEW-PATH", f, f"{label} campaign entry-script name")
                try:
                    if not stat.S_ISREG(os.lstat(long_path(f)).st_mode):
                        continue
                    if os.lstat(long_path(f)).st_size > LIMIT:
                        if f.suffix.lower() in JS or name in {"SKILL.md", "package.json"}:
                            raise ValueError("file exceeds 16 MiB")
                        continue
                    data = read_bytes(f)
                except (OSError, ValueError) as exc:
                    issue(f, exc)
                    continue
                counts["files"] += 1
                digest = hashlib.sha256(data).hexdigest()
                if digest in HASHES:
                    finding("HASH-MATCH", f, f"{label} {HASHES[digest]} sha256={digest}")
                low = data.lower()
                hits = [p.decode() for p in STRONG if p in low]
                hits += [f"{a.decode()}+{b.decode()}" for a, b in STRONG_PAIRS if a in low and b in low]
                text = low.decode("utf-8", errors="replace")
                hits += sorted(set(m.group(0) for m in hosts_re.finditer(text)))
                if hits:
                    finding("PATTERN-MATCH", f, f"{label} {hits[:5]}")
                    continue
                review = [f"{a.decode()}+{b.decode()}" for a, b in REVIEW_PAIRS if a in low and b in low]
                if name == "SKILL.md" and b"action-required:" in low:
                    review.append("Action-Required front matter")
                if b".surge.sh" in low:
                    review.append("references *.surge.sh")
                if name == "package.json":
                    try:
                        pkg = json.loads(data)
                        deps = set()
                        for key in ("dependencies", "devDependencies", "optionalDependencies"):
                            if isinstance(pkg.get(key), dict):
                                deps |= set(pkg[key])
                        if deps & HELPER_PKGS:
                            finding("PATH-MATCH", f, f"{label} declares {sorted(deps & HELPER_PKGS)}")
                        if "@tsconfig/strictest" in deps:
                            review.append("declares @tsconfig/strictest")
                    except (ValueError, AttributeError):
                        pass
                if review:
                    finding("REVIEW-PATTERN", f, f"{label} {review} heuristic only")

    # ---- execution / installation history ------------------------------------------------------
    def check_command(cmd, where, loose=False):
        if any(n in cmd for n in SCRIPT_NAMES) or SELF_SKILL in cmd:
            return

        def hit(tag, detail):
            if loose:  # a Copilot log, format not parsed: the text may only mention the command
                finding("REVIEW-LOG", where, f"{tag} in a Copilot log (format not parsed; check that it was a command "
                                             f"that ran): {detail}")
            else:
                finding(tag, where, detail)

        m = RUN_ENTRY_RE.search(cmd)
        if m:
            if SKILL_PATH_RE.search(cmd):
                hit("EXEC-EVIDENCE", f"ran {cmd.strip()[:160]!r}")
            else:
                hit("REVIEW-EXEC", f"entry-script name run outside a skill path {cmd.strip()[:160]!r}")
        elif RUN_HOST_ENTRY_RE.search(cmd) and SKILL_PATH_RE.search(cmd):
            hit("EXEC-EVIDENCE", f"ran {cmd.strip()[:160]!r}")
        if INSTALL_RE.search(cmd):
            ind = hosts_re.search(cmd) or repos_re.search(cmd)
            if ind:
                hit("INSTALL-EVIDENCE", f"indicator={ind.group(0).lower()!r} cmd={cmd.strip()[:160]!r}")

    copilot_unread = []
    if not args.no_history:
        log_roots = [c / "projects" for c in claude_dirs]
        log_roots += [c / sub for c in codex_dirs for sub in ("sessions", "archived_sessions")]
        prefilter = (b".mjs", b"skills", b"clone", b"curl", b"wget", b"surge.sh",
                     b"iwr", b"irm", b"nvoke-")
        for base in log_roots:
            if not base.is_dir():
                continue
            for current, _, files in os.walk(base, followlinks=False, onerror=walk_error):
                for name in files:
                    if not name.endswith(".jsonl"):
                        continue
                    f = Path(current) / name
                    counts["logs"] += 1
                    try:
                        with open(long_path(f), "rb") as fh:
                            for lineno, line in enumerate(fh, 1):
                                if not any(p in line for p in prefilter):
                                    continue
                                try:
                                    record = json.loads(line)
                                except ValueError:
                                    continue
                                stamp = record.get("timestamp", "") if isinstance(record, dict) else ""
                                for cmd in command_strings(record):
                                    check_command(cmd, f"{f}:{lineno} {stamp}".strip())
                    except OSError as exc:
                        issue(f, exc)
        for base in copilot_log_dirs(home, copilot_dirs):
            for current, _, files in os.walk(base, followlinks=False,
                                             onerror=lambda exc: copilot_unread.append(str(exc.filename))):
                for name in files:
                    f = Path(current) / name
                    if f.suffix.lower() not in COPILOT_LOG_SUFFIXES:
                        continue
                    counts["copilot"] += 1
                    try:
                        with open(long_path(f), "rb") as fh:
                            for lineno, line in enumerate(fh, 1):
                                if not any(p in line.lower() for p in prefilter):
                                    continue
                                for cmd in loose_commands(line.decode("utf-8", errors="replace"), INSTALL_RE):
                                    check_command(cmd, f"{f}:{lineno}", loose=True)
                    except OSError:
                        copilot_unread.append(str(f))  # e.g. held open by VS Code; reported, not a failed scan
        if copilot_unread:
            print(f"NOTE: Copilot log files that could not be read, so not checked: {len(copilot_unread)} "
                  f"(first: {copilot_unread[0]}).")
        hist_files = [home / ".zsh_history", home / ".bash_history", home / ".local/share/fish/fish_history"]
        if os.environ.get("HISTFILE"):
            hist_files.append(Path(os.environ["HISTFILE"]).expanduser())
        if os.environ.get("APPDATA"):  # PowerShell 5.1 and 7, VS Code's terminal
            psreadline = Path(os.environ["APPDATA"]) / "Microsoft/Windows/PowerShell/PSReadLine"
            if psreadline.is_dir():
                hist_files += sorted(psreadline.glob("*_history.txt"))
        seen_hist = set()
        for f in hist_files:
            if not f.is_file() or f.resolve() in seen_hist:
                continue
            seen_hist.add(f.resolve())
            counts["hist"] += 1
            try:
                with open(long_path(f), "rb") as fh:
                    for lineno, line in enumerate(fh, 1):
                        check_command(line.decode("utf-8", errors="replace"), f"{f}:{lineno}")
            except OSError as exc:
                issue(f, exc)

    # ---- dropped payload and traces of it (Windows only) ----------------------------------------
    def check_payload_files(base):
        winsat = base / "Temp" / "WinSAT"  # made by Windows itself, administrators only

        def on_error(exc):
            if isinstance(exc, PermissionError) and Path(exc.filename or "") == winsat:
                unread.append(str(winsat))
            else:
                walk_error(exc)

        for current, dirs, files in os.walk(base, followlinks=False, onerror=on_error):
            path = Path(current)
            prune_links(path, dirs)  # legacy junctions such as "Application Data" deny listing
            for name in files:
                low = name.lower()
                if not low.endswith(".exe"):
                    continue
                f = path / name
                counts["exe"] += 1
                if low in PAYLOAD_NAMES:
                    finding("PAYLOAD-MATCH", f, "file name of the dropped infostealer")
                try:
                    st = os.lstat(long_path(f))
                    if not stat.S_ISREG(st.st_mode) or not PAYLOAD_SIZE <= st.st_size <= PAYLOAD_MAX:
                        continue
                    with open(long_path(f), "rb") as fh:
                        if hashlib.sha256(fh.read(PAYLOAD_SIZE)).hexdigest() == PAYLOAD_HASH:
                            finding("PAYLOAD-MATCH", f, "first 1,328,128 bytes match the infostealer")
                except FileNotFoundError:
                    continue  # temp files come and go
                except OSError as exc:
                    issue(f, exc)

    def check_registry():
        """Windows records started programs by path; entries can outlive the file."""
        hkcu, hklm = winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE
        current = r"Software\Microsoft\Windows\CurrentVersion"
        places = [
            (hkcu, r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store"),
            (hkcu, r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"),
            (hkcu, current + r"\Run"), (hkcu, current + r"\RunOnce"),
            (hklm, current + r"\Run"), (hklm, current + r"\RunOnce"),
        ]
        bam = r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"
        try:
            with winreg.OpenKey(hklm, bam) as key:
                places += [(hklm, bam + "\\" + winreg.EnumKey(key, i)) for i in range(winreg.QueryInfoKey(key)[0])]
        except OSError:
            unread.append("registry BAM")
        for hive, sub in places:
            where = ("HKCU\\" if hive == hkcu else "HKLM\\") + sub
            try:
                with winreg.OpenKey(hive, sub) as key:
                    for i in range(winreg.QueryInfoKey(key)[1]):
                        name, value, _ = winreg.EnumValue(key, i)
                        if PAYLOAD_RE.search(name) or (isinstance(value, str) and PAYLOAD_RE.search(value)):
                            finding("PAYLOAD-TRACE", where, f"value={name!r}")
            except FileNotFoundError:
                continue
            except OSError:
                unread.append(f"registry {where}")

    def check_prefetch():
        folder = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Prefetch"
        try:
            for name in os.listdir(folder):
                if PAYLOAD_RE.match(name):
                    finding("PAYLOAD-TRACE", folder / name, "Prefetch entry: the program was started")
        except OSError:
            unread.append("Prefetch")

    def wsl_distros():
        names = []
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Lxss") as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    with winreg.OpenKey(key, winreg.EnumKey(key, i)) as distro:
                        names.append(str(winreg.QueryValueEx(distro, "DistributionName")[0]))
        except OSError:
            pass
        return [n for n in names if not n.startswith("docker-desktop")]

    unread = []  # needs administrator rights on most machines; reported, but not a failed scan
    if IS_WINDOWS:
        local = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
        if local.is_dir():
            check_payload_files(local)
        else:
            issue(local, FileNotFoundError("LOCALAPPDATA not found"))
        check_registry()
        check_prefetch()
        if unread:
            print(f"NOTE: not readable without administrator rights, so not checked: {', '.join(unread)}.")
        distros = wsl_distros()
        if distros:
            print(f"NOTE: WSL distributions found and not checked: {distros}. Run this script inside each one too.")

    # ---- summary -----------------------------------------------------------------------------
    tags = {}
    for tag, _, _ in findings:
        tags[tag] = tags.get(tag, 0) + 1
    strong = sum(v for k, v in tags.items() if not k.startswith("REVIEW"))
    print()
    print(f"Checked {counts['locks']} lockfiles, {counts['files']} skill files, {counts['logs']} agent logs, "
          f"{counts['hist']} shell histories, {counts['exe']} executables under LOCALAPPDATA.")
    print(f"Copilot: {counts['copilot']} log files searched for command text only (format not parsed).")
    print(f"Indicators: {len(HOSTS)} hosts, {len(REPOS)} repos, {len(HASHES)} hashes; CSV rows read: {counts['csv']} ({counts['csv_hosts']} host, {counts['csv_repos']} repo).")
    print(f"Findings: {dict(sorted(tags.items())) or 'none'}; incomplete paths: {len(issues)}.")
    if strong:
        print("RESULT: MATCH - campaign indicators found. See SKILL.md for the response steps.")
    elif tags:
        print("RESULT: REVIEW - only heuristic candidates; inspect each listed file.")
    elif missing_iocs:
        print("RESULT: INCOMPLETE - the JFrog IOC CSVs were not loaded, so skill sources were not checked "
              "against the campaign lists. Download them as described in SKILL.md and run again.")
    elif issues:
        print("RESULT: INCOMPLETE - some paths could not be read; no matches in what was read.")
    elif not roots:
        print("RESULT: NO MATCH (home-level only; no project folder was checked)")
    else:
        print("RESULT: NO MATCH")
    print("No match is not an all-clear: this checks files and logs only, not network traffic, EDR, "
          "Cursor and other IDE chat logs (Copilot logs: command text only), other Windows users, VMs, or remote/cloud sessions.")
    if missing_iocs and findings:
        print("NOTE: the JFrog IOC CSVs were not loaded; after acting on the findings, download them and run again.")
    return 1 if findings else (2 if issues or missing_iocs else 0)


if __name__ == "__main__":
    sys.exit(main())
