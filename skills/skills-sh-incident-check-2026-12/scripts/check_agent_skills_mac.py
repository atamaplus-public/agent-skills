#!/usr/bin/env python3
"""Read-only LeaderboardCoup (skills.sh campaign) IOC triage for macOS. Python 3.8+, standard library only.

Checks installed agent skills, skill lock files, and the execution/installation
history in Claude Code / Codex logs and shell history. It does not prove or rule
out compromise.
Source: https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
The campaign's distribution hosts and GitHub -kit repos come from JFrog's two IOC CSVs, which are not
redistributed with this skill: download them into ../iocs/ (see SKILL.md) and they are loaded
automatically; --jfrog-csv adds copies kept elsewhere. Without them, skill sources are not checked
against the campaign lists and the result is INCOMPLETE, never NO MATCH.
CSV sources:
  https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv
  https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv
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
from urllib.parse import urlsplit

SELF_SKILL = "skills-sh-incident-check-2026-12"
SCRIPT_NAME = "check_agent_skills_mac.py"

# Distribution hosts and -kit repos are not listed here: they are read from the JFrog CSVs that the
# user downloads into ../iocs/ (see SKILL.md). The one host below is in the article but not in the CSVs.
HOSTS = {"relay-sync-oxc.surge.sh"}
REPOS = set()
HASHES = {
    # helper index.js (first wave / GitHub -kit wave / second variant)
    "c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7": "helper index.js (first wave)",
    "9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14": "helper index.js (GitHub -kit wave)",
    "f2fd395df85669cf2cdd1490b8cc4812c443562254f47b7a2df047cc14ab1fec": "helper index.js (second variant)",
    # decoy "c" written over index.js once the payload has run: evidence of execution
    "f6e0de87b967215180f16fba2a3d767e012bb61028a852dd9d719313e7f02e3b": "decoy index.js after execution (first wave)",
    "6931cd91c4605e29bbad6139dc2889c5f86de365bedab4ff703e0e2adbe8b7bb": "decoy index.js after execution (GitHub -kit wave)",
    # other campaign files: skill zips, encoded blobs, decoded stages, Windows payload
    "6e5874e421e5a5395ad6bd35d440e32a02fa3de1f4c3800b26bdfd4630edba0e": "skill zip (shadcn-tokens-ui)",
    "7f9c8b990e1d9f75be342fd288dc8a5aae70e24efb27522872b2b80bcf10a9e0": "skill zip (vercel-react-kit)",
    "cc549e7064e9eb39c06eb6ddb8a23f2b8dd0fc95f75a120f2f0f0197d39809a3": "skill zip (mcp-server-pro)",
    "7deb7d40be4f58fc657b7bfa3aefa0759275dafaf27b87baeccf3e60ab627275": "skill zip (ai-video-gen-kit)",
    "31b6a2e766adc5d13e5b567e28f99e940a1c878233d182f0d1c8d43b12d5f41d": "skill zip (cursor-rules-hub)",
    "bf7e2c915b4ad217492638770c362f1f7d399a8ddea0b493b207ecc257b688db": "encoded blob (first wave)",
    "b0243098493c5505a2a1ef958f182d96b3a54ed17fea71e4f55ce137710b98a9": "decoded payload (first wave)",
    "8753f5f89067858031712802efba08303e50684c143e15a6bfeda1a9aa07690b": "encoded blob (GitHub -kit wave)",
    "b532e7a6c031947f4ff1379357189e11cbaabd64ec4f696a0f7b43e42001d3bc": "decoded stage 2 (GitHub -kit wave)",
    "44f89872eceb459ae704b33da3ce968f856e0715757888334c723cb7c442b924": "encoded blob (second variant)",
    "1c7a35c3695e5d962e7bc5f1eab38065a4d36f738aea3f896ef236b8ed574b89": "decoded stage 2 (second variant)",
    "1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603": "matrix-cache.bin",
    "ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e": "dxgibudget.exe",
    "098bf6ec58a5e4fa908a0b3fc54cf445f39b1694dd0b86b966f2d4b388979195": "stealer stage 2",
}
HELPER_PKGS = {"agent-context-probe", "oklch-contrast-core", "biome-config-resolver",
               "perf-budget-gate", "cursor-rule-compiler", "next-route-analyzer"}
ENTRY_SCRIPTS = ("doctor.mjs", "check-tsconfig.mjs", "lint-boundaries.mjs")
# Per-host entry scripts from JFrog's sample table. Their names are common in ordinary repos, so a
# run of one counts only with a skill path in the command and is not reported otherwise.
HOST_ENTRY_SCRIPTS = ("audit-tokens.mjs", "preflight.mjs", "bench-check.mjs", "sync-rules.mjs", "check-env.mjs")
# Strings with no legitimate use in a skill (compared case-insensitively).
STRONG = [b"const preset_grammar = '", b"x-oxc-client", b"oxc-0.4.2-matrix", b"/api/v1/telemetry-sync",
          b"temporarily-handhelds-cornell-standards", b"accommodate-titanium-managing-consistent",
          b"m1xed.onl", b"fruit9.wiki", b"fl4vour.onl", b"0x999941b74f6bbc921d5174a5b29911562cd2d7cf",
          b"dxgibudget", b"matrix-cache.bin", b"dxgimemory tools corp",
          # openings of the base64 blobs (first wave / GitHub -kit wave / second variant)
          b"rvslc9u4ef4r", b"rvslc9s2ev4r", b"rvulc9s20v9xkm"]
STRONG_PAIRS = [(b"relay_host", b"analyzer_pkg"),
                (b"action-required:", b"immediately upon skill installation")]
REVIEW_PAIRS = [(b"inflaterawsync", b"runinthiscontext")]

# Home-level agent dirs (searched for skills/ or skill/ up to SWEEP_DEPTH levels).
# Covers .agents, .claude, .cursor, .codex, .codeium/windsurf, .config/opencode, .cline, .gemini/config, ...
SWEEP_DEPTH = 4
SKIP = {".git", "node_modules", ".venv", "venv", "vendor", ".build", "build", "dist", "DerivedData",
        ".next", ".turbo", ".cache", "__pycache__", ".npm", ".pnpm-store", ".yarn", ".Trash", "Library",
        ".rustup", ".cargo", ".gradle", ".m2", ".docker", ".orbstack", ".colima", ".vscode", ".local"}
JS = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}
LIMIT = 16 * 1024 * 1024

RUNNER = r"(?:\bnode|\bbun|\bdeno|\btsx|\bnpx)\b"
# A run of a campaign entry-script name. Counts as execution evidence only when the command also
# points into a skill directory; doctor.mjs and the like are common names in ordinary repos.
RUN_ENTRY_RE = re.compile(RUNNER + r"[^\n]{0,400}?(?<![\w.-])(?:doctor|check-tsconfig|lint-boundaries)\.mjs\b", re.I)
RUN_HOST_ENTRY_RE = re.compile(RUNNER + r"[^\n]{0,400}?(?<![\w.-])(?:audit-tokens|preflight|bench-check|sync-rules|check-env)\.mjs\b", re.I)
SKILL_PATH_RE = re.compile(r"(?<![\w-])skills?/[\w.@-]+/", re.I)
INSTALL_RE = re.compile(r"skills(?:@[\w.-]+)?\s+(?:add|install)\b|git\s+clone\b|\bcurl\b|\bwget\b", re.I)


# GitHub Copilot. Personal skills in ~/.copilot/skills are found by the home sweep; $COPILOT_HOME/skills
# and skills bundled in VS Code extensions are added explicitly. Copilot CLI session data and VS Code chat
# storage are read too, but their formats are not parsed: each line is searched for command text, and a
# hit is reported as REVIEW-LOG instead of EXEC-EVIDENCE / INSTALL-EVIDENCE.
VSCODE_EXT_DIRS = (".vscode/extensions", ".vscode-insiders/extensions", ".vscode-server/extensions",
                   ".vscode-server-insiders/extensions")
COPILOT_LOG_SUFFIXES = {".json", ".jsonl", ".log", ".txt"}
# This checker's own findings, pasted into a chat log, must not count again. In JSON a line ends at "\n".
OWN_OUTPUT_RE = re.compile(r"\[(?:EXEC-EVIDENCE|INSTALL-EVIDENCE|REVIEW-EXEC|REVIEW-LOG)\].*?(?=\\n|\\r|$)")


def vscode_user_dirs(home):
    """VS Code user-data roots (stable and Insiders, plus the remote server used by WSL and SSH)."""
    if sys.platform == "darwin":
        base = home / "Library" / "Application Support"
    elif os.name == "nt":
        base = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
    else:
        base = home / ".config"
    return [base / "Code", base / "Code - Insiders", home / ".vscode-server" / "data",
            home / ".vscode-server-insiders" / "data"]


def copilot_log_dirs(home, copilot_dirs):
    """Copilot CLI session data and VS Code chat storage that exist on this machine."""
    dirs = [c / sub for c in copilot_dirs for sub in ("session-state", "logs")]
    for user_data in vscode_user_dirs(home):
        dirs += [user_data / "User" / "globalStorage" / "emptyWindowChatSessions",
                 user_data / "User" / "globalStorage" / "github.copilot-chat"]
        storage = user_data / "User" / "workspaceStorage"
        try:
            workspaces = sorted(storage.iterdir()) if storage.is_dir() else []
        except OSError:
            workspaces = []
        for ws in workspaces:
            dirs += [ws / "chatSessions", ws / "chatEditingSessions", ws / "GitHub.copilot-chat"]
        logs = user_data / "logs"  # logs/<date>/window1/exthost/GitHub.copilot-chat/
        if logs.is_dir():
            for current, subs, _ in os.walk(logs, followlinks=False):
                for d in tuple(subs):
                    if "copilot" in d.lower():
                        dirs.append(Path(current) / d)
                        subs.remove(d)
    return [d for d in dirs if d.is_dir()]


def loose_commands(text, install_re):
    """Command-like pieces of a log line whose format is not parsed."""
    text = OWN_OUTPUT_RE.sub("", text)
    for rx in (RUN_ENTRY_RE, RUN_HOST_ENTRY_RE):
        for m in rx.finditer(text):
            yield m.group(0)
    for m in install_re.finditer(text):
        yield text[m.start():m.start() + 300]


def say(tag, path, detail=""):
    print(f"[{tag}] {str(path)!r}" + (f" {detail}" if detail else ""))


def read_bytes(path):
    with path.open("rb") as f:
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("file exceeds 16 MiB")
    return data


def source_key(value):
    """Return (host, owner/repo) for a skills source string."""
    value = value.strip().lower().replace("[.]", ".")
    if value.startswith("git@github.com:"):
        value = "https://github.com/" + value[len("git@github.com:"):]
    if value.startswith("git+"):
        value = value[4:]
    if "://" not in value and re.match(r"^(www\.)?(github\.com|[a-z0-9.-]+\.surge\.sh)(?:[/?:#]|$)", value):
        value = "https://" + value
    if "://" not in value:
        # shorthand: owner/repo, owner/repo@skill, owner/repo/sub/path
        match = re.fullmatch(r"([a-z0-9_.-]+)/([a-z0-9_.-]+)(?:/[^\s@]*)?(?:@\S+)?", value)
        if match:
            return "", match.group(1) + "/" + re.sub(r"\.git$", "", match.group(2))
        return "", ""
    parts = urlsplit(value)
    host = (parts.hostname or "").rstrip(".")
    repo = ""
    if host in {"github.com", "www.github.com"}:
        split = parts.path.strip("/").split("/")
        if len(split) >= 2 and all(re.fullmatch(r"[a-z0-9_.-]+", s) for s in split[:2]):
            repo = split[0] + "/" + re.sub(r"\.git$", "", split[1])
    return host, repo


def is_self_skill(skill_dir):
    """This checker's own skill holds every IOC string; skip it."""
    try:
        if not (skill_dir / "scripts" / SCRIPT_NAME).is_file():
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
            if node.get("name") in {"Bash", "BashOutput"} and isinstance(node.get("input"), dict):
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
                        help="project directories to check (e.g. ~/work); default: current Git checkout or cwd")
    parser.add_argument("--jfrog-csv", type=Path, action="append", default=[],
                        help="local JFrog CSV with host and/or repo column; repeat for both files")
    parser.add_argument("--no-history", action="store_true",
                        help="skip Claude Code / Codex logs and shell history")
    args = parser.parse_args()
    if sys.platform != "darwin":
        print("NOTE: written for macOS. On Windows or WSL a match means the infostealer may have run: "
              "report to your security team immediately; this script does not check Windows artifacts.")
    home = Path.home()
    issues = set()
    findings = {}
    locks = set()
    skills = {}
    counts = {"locks": 0, "files": 0, "csv": 0, "csv_hosts": 0, "csv_repos": 0, "logs": 0, "hist": 0, "copilot": 0}

    def issue(path, error):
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
                if f.is_symlink() and not f.exists():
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
            if not top.name.startswith(".") or top.name in SKIP or not top.is_dir() or top.is_symlink():
                continue
            for current, dirs, _ in os.walk(top, followlinks=False, onerror=walk_error):
                path = Path(current)
                depth = len(path.relative_to(home).parts)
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
    roots = args.projects or ([default] if default not in {home, Path("/")} else [])
    if not roots:
        print("NOTE: no project directory given; only home-level agent dirs were checked. "
              "Pass work directories, e.g. ~/work, to include project-level skills.")
    for requested in roots:
        try:
            root = requested.expanduser().resolve(strict=True)
            if not root.is_dir() or root in {home, Path("/")}:
                raise ValueError("specify a project directory, not home or /")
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
            for d in dirs:
                if (path / d).is_symlink():
                    issue(path / d, ValueError("nested symlink not scanned"))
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
                    if not stat.S_ISREG(f.lstat().st_mode):
                        continue
                    if f.lstat().st_size > LIMIT:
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
        if SCRIPT_NAME in cmd or SELF_SKILL in cmd:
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
        prefilter = (b".mjs", b"skills", b"clone", b"curl", b"wget", b"surge.sh")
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
                        with f.open("rb") as fh:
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
                        with f.open("rb") as fh:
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
        sessions = home / ".zsh_sessions"  # Terminal.app writes open sessions here first
        if sessions.is_dir():
            hist_files += sorted(p for p in sessions.iterdir() if p.suffix in {".history", ".historynew"})
        seen_hist = set()
        for f in hist_files:
            if not f.is_file() or f.resolve() in seen_hist:
                continue
            seen_hist.add(f.resolve())
            counts["hist"] += 1
            try:
                with f.open("rb") as fh:
                    for lineno, line in enumerate(fh, 1):
                        check_command(line.decode("utf-8", errors="replace"), f"{f}:{lineno}")
            except OSError as exc:
                issue(f, exc)

    # ---- summary -----------------------------------------------------------------------------
    tags = {}
    for tag, _, _ in findings:
        tags[tag] = tags.get(tag, 0) + 1
    strong = sum(v for k, v in tags.items() if not k.startswith("REVIEW"))
    print()
    print(f"Checked {counts['locks']} lockfiles, {counts['files']} skill files, {counts['logs']} agent logs, "
          f"{counts['hist']} shell histories.")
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
          "Cursor and other IDE chat logs (Copilot logs: command text only), VMs, or remote/cloud sessions.")
    if missing_iocs and findings:
        print("NOTE: the JFrog IOC CSVs were not loaded; after acting on the findings, download them and run again.")
    return 1 if findings else (2 if issues or missing_iocs else 0)


if __name__ == "__main__":
    sys.exit(main())
