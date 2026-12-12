---
description: Reverse engineer a folder, file, archive, git repo or website and explain how it works
argument-hint: <path | git-url | website-url>
---
Use the `rea` skill to reverse engineer: $ARGUMENTS

Run `python3 ${CLAUDE_PLUGIN_ROOT}/skills/rea/run_rea.py "$ARGUMENTS" -o /tmp/rea-report.md`, read the report, open the key files it points to, then explain what it is, its architecture, every feature (mapped to files/routes), and how to run it.
