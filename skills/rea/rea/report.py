"""Render an analysis dict as a readable Markdown report."""
import json


def _list(items, n=40, fmt=str):
    items = list(items)
    out = [f"- {fmt(i)}" for i in items[:n]]
    if len(items) > n:
        out.append(f"- … and {len(items) - n} more")
    return "\n".join(out) or "_none found_"


def explain_how_it_works(r):
    """Heuristic plain-English summary (no AI needed)."""
    k = r.get("kind")
    s = []
    if k == "website":
        tech = ", ".join(r["technologies"]) or "no well-known framework detected"
        s.append(f"**{r.get('title') or r['url']}** is a website built with: {tech}.")
        if r["forms"]:
            s.append(f"It has {len(r['forms'])} form(s) that send user input to the server "
                     f"({', '.join(f['method'] + ' ' + (f['action'] or '(same page)') for f in r['forms'][:5])}).")
        if r["api_calls_in_js"] or r["api_paths"]:
            s.append("Its JavaScript calls backend APIs, so it's a client app talking to a server "
                     "(see *API calls* below).")
        else:
            s.append("No API calls were found in its JavaScript, so it's probably mostly static or server-rendered.")
        return "\n\n".join(s)
    src = r if k == "source-tree" else r.get("contents")
    if not src:
        return "_Nothing to summarise._"
    langs = list(src["languages"])
    name = src["project_meta"].get("name") or "This project"
    s.append(f"**{name}** is mainly written in **{langs[0] if langs else 'unknown'}**"
             + (f" (also {', '.join(langs[1:4])})" if len(langs) > 1 else "") + f", with {src['source_files']} source files.")
    if src["project_meta"].get("description"):
        s.append(f"It describes itself as: _{src['project_meta']['description']}_")
    fw = src["frameworks"]
    if fw:
        s.append(f"It's built on **{', '.join(fw)}**.")
    if src["routes"]:
        s.append(f"It exposes **{len(src['routes'])} HTTP route(s)**, so it runs as a web server/API. Requests come in "
                 "through those routes, go to handler functions, and those call into the rest of the code.")
    elif any(f in fw for f in ("React", "Vue", "Svelte", "Angular", "Next.js")):
        s.append("It's a front-end (browser) application.")
    if src["entry_points"]:
        s.append(f"Execution starts at: {', '.join('`' + e + '`' for e in src['entry_points'][:6])}.")
    if src["env_vars"]:
        s.append(f"It's configured through {len(src['env_vars'])} environment variable(s) such as "
                 + ", ".join("`" + e + "`" for e in list(src["env_vars"])[:6]) + ".")
    if src["tests"]:
        s.append(f"It has {len(src['tests'])} test file(s).")
    return "\n\n".join(s)


def render(r, ai_text=None):
    md = [f"# REA report: {r.get('target')}", "", f"**Detected type:** `{r.get('detected_type')}`", ""]
    md += ["## How it works (summary)", "", explain_how_it_works(r), ""]
    if ai_text:
        md += ["## In-depth explanation (AI)", "", ai_text, ""]

    if r.get("kind") == "website":
        md += ["## Technologies", "", _list(r["technologies"]), "",
               "## Server headers", "", _list(f"`{k}: {v[:120]}`" for k, v in r["server_headers"].items()), "",
               "## Meta tags", "", _list(f"`{k}`: {v[:150]}" for k, v in r["meta"].items()), "",
               "## Forms (user input → server)", "",
               _list(r["forms"], fmt=lambda f: f"{f['method']} `{f['action'] or '(same page)'}`: fields "
                     + ", ".join(f"{x['name']}({x['type']})" for x in f["fields"] if x["name"])), "",
               "## API calls found in JavaScript", "", _list(sorted(set(r["api_calls_in_js"]) | set(r["api_paths"]))), "",
               "## Scripts", "", _list(r["scripts"]), "",
               "## Pages linked", "", _list(r["internal_pages"], 30), "",
               "## External services / domains", "", _list(r["external_domains"]), ""]
        return "\n".join(md)

    if r.get("package"):
        md += ["## Package details", "", "```json", json.dumps(r["package"], indent=2, default=str)[:6000], "```", ""]
    if r.get("archive_listing"):
        md += [f"## Archive contents ({len(r['archive_listing'])} entries)", "",
               _list(r["archive_listing"], 40, lambda e: f"`{e['name']}` ({e['size']:,} B)"), ""]
    if r.get("note"):
        md += ["## Note", "", r["note"], ""]
    src = r if r.get("kind") == "source-tree" else r.get("contents")
    if not src:
        return "\n".join(md)

    md += ["## Project structure", "", "```", src["tree"], "```", "",
           "## Languages (lines of code)", "", _list(f"{k}: {v:,}" for k, v in src["languages"].items()), "",
           "## Frameworks and libraries", "", _list(src["frameworks"]), "",
           "## Dependencies", ""]
    for eco, deps in src["dependencies"].items():
        md += [f"**{eco}** ({len(deps)}): " + ", ".join(f"`{d}`" for d in deps[:60]) + (" …" if len(deps) > 60 else ""), ""]
    if not src["dependencies"]:
        md += ["_none declared_", ""]
    md += ["## How to run it", "", _list(f"`{k}` → `{v}`" for k, v in src["run_scripts"].items()), "",
           "## Entry points", "", _list(f"`{e}`" for e in src["entry_points"]), "",
           "## HTTP routes / API endpoints", "",
           _list(src["routes"], 80, lambda x: f"`{x['method']} {x['path']}` ({x['file']}:{x['line']})"), "",
           "## Configuration (environment variables)", "",
           _list(f"`{k}`, used in {', '.join(v[:3])}" for k, v in src["env_vars"].items()), "",
           "## External URLs referenced", "", _list(src["external_urls"], 40), "",
           "## Every feature by file (functions and classes)", ""]
    for f in sorted(src["files"], key=lambda f: f["path"]):
        syms = f.get("symbols") or []
        md.append(f"### `{f['path']}` ({f['language']}, {f['lines']} lines)" + (" ⭐ entry point" if f.get("is_entry_point") else ""))
        if f.get("summary"):
            md.append(f"_{f['summary']}_")
        if syms:
            for s in syms[:60]:
                if "kind" in s:
                    extra = f"({', '.join(s.get('args', []))})" if s["kind"] == "function" else \
                            (f": methods {', '.join(s['methods'][:15])}" if s.get("methods") else "")
                    md.append(f"- {s['kind']} **{s['name']}**{extra}, line {s['line']}" + (f": {s['doc']}" if s.get("doc") else ""))
                else:
                    md.append(f"- **{s['name']}**, line {s['line']}")
            if len(syms) > 60:
                md.append(f"- … {len(syms) - 60} more")
        else:
            md.append("- _(no top-level functions/classes)_")
        imps = src["import_graph"].get(f["path"])
        if imps:
            md.append(f"- imports: {', '.join('`' + i + '`' for i in imps[:20])}")
        md.append("")
    md += ["## Tests", "", _list(src["tests"], 30), "", "## Config files", "", _list(src["config_files"], 30), ""]
    return "\n".join(md)
