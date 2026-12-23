---
description: Reverse engineer a folder, file, archive, git repo or website and explain how it works
argument-hint: <path | git-url | website-url>
---
Use the `rea` skill to reverse engineer: $ARGUMENTS

Run the command for the shell you are using:

- bash or zsh (macOS, Linux): `python3 "${CLAUDE_PLUGIN_ROOT}/skills/rea/run_rea.py" "$ARGUMENTS" -o /tmp/rea-report.md`
- Git Bash (Windows): `python "${CLAUDE_PLUGIN_ROOT}/skills/rea/run_rea.py" "$ARGUMENTS" -o /tmp/rea-report.md`
- PowerShell (Windows): `python "${CLAUDE_PLUGIN_ROOT}/skills/rea/run_rea.py" "$ARGUMENTS" -o "$env:TEMP\rea-report.md"`

On Windows, if `python` isn't found, use `py -3` instead. Avoid `python3` there: it is often only a Microsoft Store shortcut.

REA prints the full path of the report when it finishes. Read the report at that path, open the key files it points to, then explain what it is, its architecture, every feature (mapped to files/routes), and how to run it.
