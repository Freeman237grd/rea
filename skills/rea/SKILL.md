---
name: rea
description: REA (Reverse Engineer Anything). Explains how a piece of software works and lists every feature it has. Use it when the user wants to understand, reverse engineer, audit the structure of, or rebuild a project, codebase, git repo, archive or app package (.zip, .tar.gz, .jar, .apk, .whl, browser extension), or a website. Triggers include "how does this work", "reverse engineer this", "explain this codebase", "what features does X have", "what is this site built with", and "build me the same thing".
---

# REA: Reverse Engineer Anything

REA is a static analyzer bundled with this skill. It is pure Python 3.9+ with no required dependencies.
It turns a target into a structured report, which you then explain to the user.

## Run it

`run_rea.py` sits next to this file. Call it with its absolute path:

```bash
python3 "<skill-dir>/run_rea.py" "<target>" -o /tmp/rea-report.md
python3 "<skill-dir>/run_rea.py" "<target>" --json -o /tmp/rea.json   # machine-readable
```

On Windows, use `python` (or `py -3` if `python` isn't found) instead of `python3`, which is often only a
Microsoft Store shortcut. In PowerShell, also write to the Windows temp folder, because `/tmp` doesn't exist there:

```powershell
python "<skill-dir>\run_rea.py" "<target>" -o "$env:TEMP\rea-report.md"
```

REA prints the full path of the report when it finishes. Read the report at that path.

`<target>` can be:
- a folder of source code
- an uploaded file: .zip, .tar.gz, .jar, .apk, .whl, a browser-extension zip, or a single source file
- a git URL such as `https://github.com/owner/repo` (needs network access and `git`)
- a website URL (needs network access)

If REA is pip-installed, `rea <target>` does the same thing.

## What the report contains

- detected type, languages and lines of code, frameworks, dependencies per ecosystem
- run commands (npm scripts, console scripts), entry points, Docker setup
- HTTP routes (Express, Flask, FastAPI, Django, NestJS, Spring, Go), environment variables, external URLs
- every function and class in every file, with docstrings, plus the import map and tests
- for websites: tech stack, server headers, forms, scripts, API calls in the JS, linked pages, third-party domains
- for packages: extension permissions, JAR manifest, wheel metadata, APK framework (Flutter / React Native / Cordova)

## Workflow

1. Run REA on the target and read the report. For large projects, read the summary and route sections first, then the per-file sections you need.
2. Explain to the user how it works:
   - **What it is**
   - **Architecture**: the components and how data and requests flow between them
   - **Feature list**: each feature mapped to the files or routes that implement it
   - **How to run it**
3. Open the key source files the report points to (entry points, route handlers) to confirm and deepen the explanation. The report is a map. Don't just repeat it back.
4. If the user wants their own version, write an original, clean-room implementation from the feature list. Use your own code, names and branding. Don't copy the original's code or assets. Then build it, run it and show it working.

## Limits

- Compiled native executables (.exe, ELF, Mach-O) aren't analyzed. Ask for the source instead.
- APK code stays compiled (DEX). REA lists the package contents and framework. For full code, run it on a `jadx` or `apktool` output folder.
- `--explain` asks the Anthropic API for an AI write-up and needs `ANTHROPIC_API_KEY`. Inside Claude you don't need it: you write the explanation yourself.
