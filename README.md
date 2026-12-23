# REA: Reverse Engineer Anything

Point REA at software and it explains **how it works**: structure, languages, frameworks,
dependencies, entry points, HTTP routes, configuration, and every function and class, file by file.
It comes as a command-line tool, a **Claude Skill** and a **Claude Code plugin**.

## Install in Claude Code (plugin)

```bash
/plugin marketplace add Freeman237grd/rea
/plugin install rea@rea-marketplace
```

That gives you the `/rea:rea <path-or-url>` command, and Claude also uses the skill automatically.

### On Windows (PowerShell)

You need [Python 3.9+](https://www.python.org/downloads/) (tick **Add python.exe to PATH** in the installer),
[Git for Windows](https://git-scm.com/download/win) and Claude Code. Check that these three print a version:

```powershell
python --version
git --version
claude --version
```

Then install the plugin:

```powershell
claude plugin marketplace add Freeman237grd/rea
claude plugin install rea@rea-marketplace
claude plugin list
```

Start a new Claude Code session, or run `/reload-plugins` in an open one, then try `/rea:rea C:\path\to\project`.

## Install as a personal skill (no plugin)

Use this instead of the plugin, not as well as it. Copy `skills/rea` into the `.claude/skills` folder in your home
folder to use it everywhere, or into a project's own `.claude/skills` folder to use it only there.

Windows (PowerShell):

```powershell
git clone https://github.com/Freeman237grd/rea
New-Item -ItemType Directory -Force "$HOME\.claude\skills" | Out-Null
Copy-Item -Recurse -Force .\rea\skills\rea "$HOME\.claude\skills"
```

macOS and Linux:

```bash
git clone https://github.com/Freeman237grd/rea
mkdir -p ~/.claude/skills && cp -r rea/skills/rea ~/.claude/skills/
```

## Install in claude.ai (Skill)

Zip the `skills/rea` folder, then upload the zip in **Settings → Capabilities → Skills**.

## Install as a command-line tool

```bash
pip install -e '.[ai]'      # from this folder ('.[ai]' adds the optional AI explainer)
```

On Windows, run `python -m pip install -e '.[ai]'` in PowerShell.

## Use

```bash
rea ./some-project                       # a source folder
rea app.zip                              # zip / tar.gz / .jar / .apk / .whl / browser extension
rea https://github.com/user/repo         # clones and analyzes a git repo
rea https://some-website.com             # tech stack, forms, scripts, API calls
rea ./some-project -o report.md          # save the report
rea ./some-project --json                # raw machine-readable data
rea ./some-project --explain             # + AI explanation and rebuild plan (needs ANTHROPIC_API_KEY)
```

In PowerShell, save reports with `-o report.md` rather than `> report.md`: Windows PowerShell can garble the
non-English characters and tree lines when it redirects output.

## What it finds

| Target | Findings |
|---|---|
| Source code (Python, JS/TS, Go, Rust, Java, Kotlin, Swift, Ruby, PHP, C#, C/C++…) | languages, frameworks, dependencies, run scripts, entry points, HTTP routes (Express, Flask, FastAPI, Django, NestJS, Spring, Go), env vars, external URLs, functions/classes per file, import map, tests, Docker setup |
| Archives & packages | safe unpacking (blocks path traversal and zip bombs), then everything above, plus extension permissions, JAR manifest, wheel metadata, APK framework (Flutter / React Native / Cordova) |
| Websites | title/meta, frameworks (React, Next.js, Vue, WordPress, Shopify…), server headers, forms, scripts, API calls in JS, linked pages, third-party domains |

Compiled native executables aren't analyzed. Run REA on the project's source instead.
