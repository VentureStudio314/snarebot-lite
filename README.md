# SNAREbot Lite

SNAREbot Lite checks agent skill folders and MCP configs before you install or
trust them. It runs locally and sends nothing. It reads input as text and never
executes scripts or starts MCP servers.

## Download and run

Use Python 3.9 or later. Download the
[SNAREbot Lite 0.1.0 source ZIP](https://snarely.com/downloads/snarebot-lite-0.1.0.zip)
and its [SHA-256 file](https://snarely.com/downloads/snarebot-lite-0.1.0.zip.sha256).
From the download folder on macOS, verify the ZIP before extracting it.

```sh
shasum -a 256 -c snarebot-lite-0.1.0.zip.sha256
unzip snarebot-lite-0.1.0.zip
cd snarebot-lite-0.1.0
python3 -m snarebot_lite --version
python3 -m snarebot_lite ./example-skill ./claude_desktop_config.json
```

The module needs only Python's standard library. To install the optional
`snarebot-lite` console command offline, use an environment that already has
pip, setuptools 61 or newer, and wheel.

```sh
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install --no-index --no-build-isolation .
.venv/bin/snarebot-lite --json ./mcp.json
```

Remove the extracted folder to uninstall the module, or remove the virtual
environment to uninstall the console command. The scanner leaves source inputs
and reports you saved elsewhere in place. Save any reports you keep inside the
extracted folder somewhere else before removing it.

## Exit codes

| Code | Result |
| --- | --- |
| 0 | No Indicators Found |
| 1 | Needs Review |
| 2 | Caught |
| 64 | Command usage error or unreadable or invalid `--baseline` |

## What it checks

- A folder with a `SKILL.md`, or a direct path to that file, includes readable
  text, scripts and local Markdown-linked files inside the skill.
- Claude Desktop, Cursor and VS Code MCP files, or a JSON file with
  `mcpServers`. VS Code config accepts comments and trailing commas.
- Hidden HTML instructions, Unicode invisibles and direction controls, direct
  agent commands, encoded-content hints and URLs that appear to carry data.
- Look-alike MCP names, suspicious descriptions, executable download steps,
  shell startup writes, unpinned automatic npm installs and possible file or
  environment-variable transfers.

Results are **Caught**, **Needs Review**, or **No Indicators Found**. Exit
codes are 2, 1 and 0 respectively. Unreadable or unsupported inputs need review.
A clean result means these checks did not find an indicator. Sources larger
than 2 MiB and skills with more than 300 candidate files need review.

Save JSON to compare locally declared server and tool definitions later.
Use the same input path spelling in both runs.

```sh
python3 -m snarebot_lite --json ./mcp.json > previous.json
python3 -m snarebot_lite --baseline previous.json ./mcp.json
```

The report includes file paths and fingerprints, so keep it local if paths
are sensitive. Baselines reflect definitions declared in files, including changes
to arguments or configuration. Tools advertised only by a running server are
outside the scan.

SNAREbot Lite uses text and structure heuristics. It does not infer intent,
inspect archives or binaries, or scan arbitrary folders across your Mac. For
full Mac file and folder scanning, see [$9.99 SNAREbot](https://snarely.com/bots/snarebot/).
