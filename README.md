# REA: Reverse Engineer Anything

Point REA at software and it explains **how it works**: structure, languages, frameworks,
dependencies, entry points, HTTP routes, configuration, and every function and class, file by file.
It comes as a command-line tool, a **Claude Skill** and a **Claude Code plugin**.

## Install in Claude Code (plugin)

```bash
/plugin marketplace add Freeman237grd/rea
/plugin install rea@rea-marketplace
```

That gives you the `/rea <path-or-url>` command, and Claude also uses the skill automatically.

## Install in claude.ai (Skill)

Zip the `skills/rea` folder, then upload the zip in **Settings → Capabilities → Skills**.

## Install as a command-line tool

```bash
pip install -e '.[ai]'      # from this folder ('.[ai]' adds the optional AI explainer)
```

## Use

```bash
rea ./some-project                       # a source folder
rea app.zip                              # zip / tar.gz / .jar / .apk / .whl / browser extension
rea program.exe                          # compiled Windows, Linux or Mac program (read, never run)
rea https://github.com/user/repo         # clones and analyzes a git repo
rea https://some-website.com             # tech stack, forms, scripts, API calls
rea ./some-project -o report.md          # save the report
rea ./some-project --json                # raw machine-readable data
rea ./some-project --explain             # + AI explanation and rebuild plan (needs ANTHROPIC_API_KEY)
```

## What it finds

| Target | Findings |
|---|---|
| Source code (Python, JS/TS, Go, Rust, Java, Kotlin, Swift, Ruby, PHP, C#, C/C++…) | languages, frameworks, dependencies, run scripts, entry points, HTTP routes (Express, Flask, FastAPI, Django, NestJS, Spring, Go), env vars, external URLs, functions/classes per file, import map, tests, Docker setup |
| Archives & packages | safe unpacking (blocks path traversal and zip bombs), then everything above, plus extension permissions, JAR manifest, wheel metadata, APK framework (Flutter / React Native / Cordova) |
| Compiled programs (.exe, .dll, Linux ELF, Mac Mach-O) | type, processor, build tools (.NET, Go, Rust, PyInstaller, Electron…), version details, libraries and functions used, sections, URLs and readable text |
| Websites | title/meta, frameworks (React, Next.js, Vue, WordPress, Shopify…), server headers, forms, scripts, API calls in JS, linked pages, third-party domains |

## Compiled programs

REA reads compiled programs without running them. For full details, install the optional readers from this folder:

```bash
python -m pip install -r skills/rea/requirements-binary.txt
```

Without them you still get the readable text, URLs and recognised build tools. REA describes what a program is made of
and what it uses, but it doesn't recover the source code. If a program is inside a folder or archive, run REA on the file itself.
The report includes text found in the file, which can contain secrets, and `--explain` sends that text to the Anthropic API.
