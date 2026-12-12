# Security Policy

## Reporting a vulnerability

Please report security issues in SNAREbot Lite through the SNAREly contact
form at <https://snarely.com/bots/contact/>. Do not open a public issue for a
vulnerability. Include the version (`python3 -m snarebot_lite --version`), the
steps to reproduce, and a synthetic input that shows the problem.

We aim to acknowledge reports within 5 business days.

## Scope

SNAREbot Lite reads files as text, never executes them, and sends nothing over
the network. Reports we want to hear about include crashes or hangs on crafted
input, paths that escape the folder being scanned, and benign content labelled
**Caught**.

Missed detections are expected from a heuristic scanner. Please still send
them, but they are handled as rule improvements rather than vulnerabilities.

## Verifying a download

The official ZIP and its SHA-256 file are published at
<https://snarely.com/downloads/snarebot-lite-0.1.0.zip>. Verify the checksum
before you extract it.
