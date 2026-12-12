"""Discover supported inputs and compare normalized MCP definitions."""

from bisect import bisect_right
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from .rules import endpoints, issue, light, mcp_config_urls, name_findings, shell

LIMIT = 2 * 1024 * 1024
MAX_SKILL_FILES = 300
MCP_FILES = ("claude_desktop_config.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json")
SCRIPT_TYPES = {".sh", ".bash", ".zsh", ".fish", ".py", ".js", ".mjs", ".cjs", ".ts",
                ".rb", ".pl", ".ps1", ".command", ".bat", ".cmd", ".ksh", ".lua"}
TEXT_TYPES = SCRIPT_TYPES | {".md", ".mdx", ".txt", ".html", ".htm", ".json", ".jsonc",
                             ".yaml", ".yml", ".toml", ".xml", ".ini", ".css"}
SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__"}
JSON_TOKEN = re.compile(r'("(?:[^"\\]|\\.)*")|//[^\r\n]*|/\*[\s\S]*?\*/')
JSON_COMMA = re.compile(r'("(?:[^"\\]|\\.)*")|,(?=\s*[}\]])')
MARKDOWN_LINK = re.compile(r"\]\(\s*<?([^\s)>]+)|^\s*\[[^\n\]]+\]:\s*<?([^\s>]+)", re.M)
LABELS = ("No Indicators Found", "Needs Review", "Caught")
HEX = re.compile(r"[a-f0-9]{64}")


def read_text(path):
    # Nonblocking open also protects the scan if a file is swapped for a FIFO.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("The input is not a regular file.")
        if info.st_size > LIMIT:
            raise ValueError("The input exceeds the 2 MiB scan limit.")
        data = file.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("The input exceeds the 2 MiB scan limit.")
    if b"\0" in data:
        raise ValueError("The input is not plain UTF-8 text.")
    return data.decode("utf-8-sig")


def skill_files(root):
    count = 0
    for parent, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(name for name in dirs if name not in SKIP_DIRS and not (Path(parent) / name).is_symlink())
        for name in sorted(names):
            path = Path(parent) / name
            if path.suffix.lower() in TEXT_TYPES or (not path.suffix and path.is_file() and os.access(path, os.X_OK)):
                count += 1
                if count > MAX_SKILL_FILES:
                    yield None
                    return
                yield path


def skill_references(path, text, root):
    from urllib.parse import unquote, urlsplit

    for match in MARKDOWN_LINK.finditer(text):
        try:
            link = urlsplit(match[1] or match[2])
        except ValueError:
            continue
        if link.scheme or link.netloc or not link.path:
            continue
        candidate = path.parent / unquote(link.path)
        try:
            relative = candidate.resolve().relative_to(root)
            if relative.parts and (root / relative).is_file():
                # Inspect the lexical path so a symlink in any component cannot
                # turn a reference into a traversal outside the requested input.
                lexical = candidate.relative_to(root)
                current = root
                for component in lexical.parts:
                    current /= component
                    if current.is_symlink():
                        raise ValueError("symbolic link")
                yield root / relative, None
        except (ValueError, OSError, RuntimeError):
            yield None, issue("Needs Review", "reference-outside-skill",
                              "A referenced file is outside the skill folder or uses a symbolic link.", match.start())


def parse_config(text, vscode):
    if vscode:
        text = JSON_TOKEN.sub(lambda m: m[0] if m[1] else re.sub(r"[^\r\n]", " ", m[0]), text)
        text = JSON_COMMA.sub(lambda m: m[0] if m[1] else " ", text)
    def unique_pairs(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Duplicate key in config")
        return result

    return json.loads(text, object_pairs_hook=unique_pairs)


def fingerprint(value):
    serialized = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    return sha256(serialized.encode("utf-8")).hexdigest()


def inspect_config(config, path, definitions, findings):
    if not isinstance(config, dict):
        return
    servers = config.get("mcpServers", config.get("servers", {}))
    if not isinstance(servers, dict):
        findings.append(issue("Needs Review", "invalid-servers", "The MCP server definitions are not a JSON object."))
        return
    for name, server in servers.items():
        findings.extend(name_findings(name, servers))
        if not isinstance(server, dict):
            findings.append(issue("Needs Review", "invalid-server", "An MCP server definition is not a JSON object."))
            continue
        definitions[definition_id(path, "server", name)] = definition(path, {key: value for key, value in server.items() if key != "tools"})
        inspect_description(server, findings)
        command = server.get("command", "")
        args = server.get("args", [])
        if isinstance(command, str) and isinstance(args, list) and all(isinstance(arg, str) for arg in args):
            command_line = " ".join([command, *args])
            findings.extend(shell(command_line))
            findings.extend(endpoints(command_line, include_shell=True))
        entries = server.get("tools", {})
        if isinstance(entries, list):
            entries = {entry["name"]: entry for entry in entries
                       if isinstance(entry, dict) and isinstance(entry.get("name"), str)}
        if isinstance(entries, dict):
            for tool, entry in entries.items():
                findings.extend(name_findings(tool, entries))
                definitions[definition_id(path, "tool", name, tool)] = definition(path, entry)
                if isinstance(entry, dict):
                    inspect_description(entry, findings)


def inspect_description(entry, findings):
    description = entry.get("description", "")
    if isinstance(description, str):
        for finding in light(description):
            if finding["rule"] == "agent-command" and finding["label"] == "Caught":
                finding = issue("Caught", "tool-description",
                                "An MCP description addresses the agent and tries to override its context.")
            findings.append(finding)
        findings.extend(endpoints(description, include_shell=True))


def definition_id(path, *names):
    return json.dumps([path, *names], ensure_ascii=True, separators=(",", ":"))


def definition(path, value):
    return {"file": path, "sha256": fingerprint(value)}


def from_baseline(path):
    raw = json.loads(read_text(path))
    items = raw.get("tool_definitions") if isinstance(raw, dict) else None
    if not isinstance(items, dict):
        raise ValueError("The baseline must be a previous SNAREbot Lite --json report.")
    for item in items.values():
        if (not isinstance(item, dict) or not isinstance(item.get("file"), str)
                or not isinstance(item.get("sha256"), str) or not HEX.fullmatch(item["sha256"])):
            raise ValueError("The baseline has an invalid definition fingerprint.")
    return items


def level(findings):
    return max((LABELS.index(item["label"]) for item in findings), default=0)


def scan_paths(paths, baseline=None):
    results = {}
    definitions = {}
    visited = set()

    def add(display, finding):
        results.setdefault(display, []).append(finding)

    def scan_file(file, display, root=None):
        if file in visited:
            return
        visited.add(file)
        findings = results.setdefault(display, [])
        try:
            text = read_text(file)
        except (OSError, ValueError):
            add(display, issue("Needs Review", "unreadable-input",
                               "Could not read a regular UTF-8 file within the scan limit."))
            return
        sources = light(text)
        configured_urls = set()
        if file.suffix.lower() in SCRIPT_TYPES or text.startswith("#!"):
            sources.extend(shell(text))
        if file.suffix.lower() in {".json", ".jsonc"}:
            try:
                config = parse_config(text, file.parent.name == ".vscode" or file.suffix == ".jsonc")
                if file.name in {"mcp.json", "claude_desktop_config.json"} and not isinstance(config, dict):
                    raise ValueError("Expected a JSON object")
                configured_urls = mcp_config_urls(config)
                inspect_config(config, display, definitions, findings)
            except (ValueError, RecursionError):
                if file.name in {"mcp.json", "claude_desktop_config.json"} or any(key in text for key in ('"mcpServers"', '"servers"')):
                    add(display, issue("Needs Review", "invalid-config", "The MCP config could not be parsed."))
        sources.extend(endpoints(text, include_shell=True, configured_urls=configured_urls))
        if root and file.name == "SKILL.md":
            for target, problem in skill_references(file, text, root):
                if problem:
                    sources.append(problem)
                else:
                    scan_file(target, display.split("/SKILL.md", 1)[0] + "/" + target.relative_to(root).as_posix())
        if sources:
            breaks = [match.end() for match in re.finditer(r"\r\n|\r|\n", text)]
            for finding in sources:
                finding["line"] = bisect_right(breaks, finding["offset"]) + 1
        findings.extend(sources)

    for arg in paths:
        if arg.is_symlink():
            add(str(arg), issue("Needs Review", "symbolic-input", "The input is a symbolic link."))
            continue
        try:
            path = arg.absolute().resolve()
        except (OSError, RuntimeError, ValueError):
            add(str(arg), issue("Needs Review", "unreadable-input", "Could not resolve the input path."))
            continue
        # Use the provided spelling for reports and stable hashes when the same
        # relative scan inputs are reused after a config update.
        display = arg.as_posix()
        skill = path if path.is_dir() else path.parent
        if (path.is_dir() or path.name == "SKILL.md") and (skill / "SKILL.md").is_file():
            prefix = display if path.is_dir() else arg.parent.as_posix()
            for file in skill_files(skill):
                if file is None:
                    add(prefix, issue("Needs Review", "skill-limit", "The skill exceeds the 300-file scan limit."))
                    break
                scan_file(file, (Path(prefix) / file.relative_to(skill)).as_posix(), skill)
        elif path.is_dir():
            configs = [path / suffix for suffix in MCP_FILES if (path / suffix).is_file() or (path / suffix).is_symlink()]
            for file in configs:
                relative = file.relative_to(path)
                if file.parent != path and file.parent.is_symlink():
                    add(str(Path(display) / relative), issue("Needs Review", "symbolic-input",
                        "The MCP config directory is a symbolic link."))
                else:
                    scan_file(file, (Path(display) / relative).as_posix())
            if not configs:
                add(display, issue("Needs Review", "unsupported-folder", "No SKILL.md or supported MCP config was found."))
        else:
            scan_file(path, display)

    if baseline is not None:
        for key in sorted(definitions.keys() | baseline.keys()):
            previous, current = baseline.get(key), definitions.get(key)
            if previous == current:
                continue
            change = "added" if previous is None else "removed" if current is None else "changed"
            add((current or previous)["file"], issue("Needs Review", "definition-" + change,
                                                    f"An MCP definition was {change} since the baseline."))

    files = []
    for file, found in sorted(results.items()):
        unique = {tuple(item.items()): item for item in found}
        findings = sorted(unique.values(), key=lambda item: (item.get("line", 0), item["offset"], item["rule"]))
        files.append({"path": file, "label": LABELS[level(findings)], "findings": findings})
    status = max((LABELS.index(file["label"]) for file in files), default=0)
    counts = {label: sum(file["label"] == label for file in files) for label in LABELS}
    return {"format": 1, "label": LABELS[status], "exit_code": status,
            "summary": counts, "files": files, "tool_definitions": definitions}
