"""Analyze a source tree: languages, frameworks, dependencies, entry points,
functions/classes, HTTP routes, env vars, and a module dependency map."""
import ast
import bisect
import io
import json
import os
import re
import tokenize
from collections import Counter, defaultdict

from .detect import is_text, text_indicators

LANG_BY_EXT = {
    ".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go", ".rs": "Rust", ".java": "Java",
    ".kt": "Kotlin", ".swift": "Swift", ".rb": "Ruby", ".php": "PHP", ".cs": "C#",
    ".c": "C", ".h": "C/C++ header", ".cpp": "C++", ".cc": "C++", ".hpp": "C++",
    ".dart": "Dart", ".lua": "Lua", ".sh": "Shell", ".sql": "SQL", ".html": "HTML",
    ".css": "CSS", ".scss": "SCSS", ".vue": "Vue", ".svelte": "Svelte", ".scala": "Scala",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next",
             "target", ".idea", ".vscode", "vendor", ".tox", ".mypy_cache", "coverage"}
MAX_FILE = 1_000_000

FRAMEWORKS = {
    "react": "React", "next": "Next.js", "vue": "Vue", "svelte": "Svelte", "@angular/core": "Angular",
    "express": "Express", "fastify": "Fastify", "@nestjs/core": "NestJS", "koa": "Koa",
    "electron": "Electron", "react-native": "React Native", "socket.io": "Socket.IO",
    "prisma": "Prisma ORM", "mongoose": "Mongoose (MongoDB)", "sequelize": "Sequelize ORM",
    "flask": "Flask", "django": "Django", "fastapi": "FastAPI", "sqlalchemy": "SQLAlchemy",
    "celery": "Celery", "pandas": "pandas", "torch": "PyTorch", "tensorflow": "TensorFlow",
    "anthropic": "Anthropic SDK", "openai": "OpenAI SDK", "langchain": "LangChain",
    "stripe": "Stripe", "tailwindcss": "Tailwind CSS", "vite": "Vite", "webpack": "Webpack",
    "jest": "Jest", "pytest": "pytest", "github.com/gin-gonic/gin": "Gin", "actix-web": "Actix Web",
    "tokio": "Tokio", "spring-boot": "Spring Boot", "laravel/framework": "Laravel", "rails": "Rails",
}

ROUTE_PATTERNS = [
    re.compile(r"\b(?:app|router|server|api)\.(get|post|put|patch|delete|all|use)\(\s*[\"'`]([^\"'`]+)"),   # express/fastify
    re.compile(r"@(?:\w+\.)?(get|post|put|patch|delete|route|api_route)\(\s*[\"']([^\"']+)"),              # flask/fastapi
    re.compile(r"\bpath\(\s*[\"']([^\"']*)[\"']\s*,\s*([\w.]+)"),                                          # django
    re.compile(r"@(Get|Post|Put|Patch|Delete|RequestMapping|GetMapping|PostMapping)\(\s*[\"']?([^\"')]*)"),# nest/spring
    re.compile(r"\.(GET|POST|PUT|PATCH|DELETE|HandleFunc|Handle)\(\s*\"([^\"]+)"),                         # go
]
ENV_PATTERNS = [
    re.compile(r"process\.env\.([A-Z_][A-Z0-9_]*)"),
    re.compile(r"process\.env\[[\"']([A-Z_][A-Z0-9_]*)"),
    re.compile(r"os\.(?:environ\.get|getenv|environ\[)\(?\s*[\"']([A-Z_][A-Z0-9_]*)"),
    re.compile(r"(?:os\.Getenv|env::var|getenv|System\.getenv|ENV\[)\(?\s*[\"']([A-Z_][A-Z0-9_]*)"),
    re.compile(r"import\.meta\.env\.([A-Z_][A-Z0-9_]*)"),
]
SYMBOL_PATTERNS = {
    "JavaScript": [re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(\w+)", re.M),
                   re.compile(r"^\s*(?:export\s+)?(?:const|let)\s+(\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>", re.M),
                   re.compile(r"^\s*(?:export\s+)?(?:default\s+)?class\s+(\w+)", re.M)],
    "Go": [re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)", re.M), re.compile(r"^type\s+(\w+)\s+(?:struct|interface)", re.M)],
    "Rust": [re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)", re.M),
             re.compile(r"^\s*(?:pub\s+)?(?:struct|enum|trait)\s+(\w+)", re.M)],
    "Java": [re.compile(r"^\s*(?:public|private|protected)?\s*(?:abstract\s+|final\s+)?(?:class|interface|enum|record)\s+(\w+)", re.M),
             re.compile(r"^\s*(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\],\s]+\s+(\w+)\s*\(", re.M)],
    "Ruby": [re.compile(r"^\s*def\s+(?:self\.)?(\w+[?!]?)", re.M), re.compile(r"^\s*(?:class|module)\s+(\w+)", re.M)],
    "PHP": [re.compile(r"function\s+(\w+)\s*\("), re.compile(r"^\s*(?:abstract\s+|final\s+)?class\s+(\w+)", re.M)],
    "C#": [re.compile(r"^\s*(?:public|private|internal|protected)?\s*(?:static\s+|partial\s+|abstract\s+)*class\s+(\w+)", re.M)],
    "C": [re.compile(r"^[\w\s\*]+?\b(\w+)\s*\([^;]*\)\s*\{", re.M)],
}
SYMBOL_PATTERNS["TypeScript"] = SYMBOL_PATTERNS["JavaScript"]
SYMBOL_PATTERNS["Kotlin"] = [re.compile(r"^\s*(?:\w+\s+)*fun\s+(?:<[^>]+>\s*)?(\w+)", re.M),
                             re.compile(r"^\s*(?:\w+\s+)*class\s+(\w+)", re.M)]
SYMBOL_PATTERNS["Swift"] = [re.compile(r"^\s*(?:\w+\s+)*func\s+(\w+)", re.M),
                            re.compile(r"^\s*(?:\w+\s+)*(?:class|struct|protocol|enum)\s+(\w+)", re.M)]
SYMBOL_PATTERNS["C++"] = SYMBOL_PATTERNS["C"]

IMPORT_PATTERNS = {
    "JavaScript": re.compile(r"(?:import\s[^\"']*?from\s*|import\s*\(\s*|require\(\s*)[\"']([^\"']+)"),
    "Go": re.compile(r"^\s*(?:import\s+)?\"([\w./-]+)\"", re.M),
    "Rust": re.compile(r"^\s*use\s+([\w:]+)", re.M),
    "Java": re.compile(r"^\s*import\s+([\w.]+)", re.M),
}
IMPORT_PATTERNS["TypeScript"] = IMPORT_PATTERNS["JavaScript"]
IMPORT_PATTERNS["Kotlin"] = IMPORT_PATTERNS["Java"]

ENTRY_NAMES = {"main.py", "app.py", "__main__.py", "manage.py", "wsgi.py", "server.py", "cli.py",
               "index.js", "server.js", "app.js", "main.js", "index.ts", "main.ts", "server.ts",
               "main.go", "main.rs", "lib.rs", "Main.java", "Program.cs", "index.html", "index.php"}
SKIP_SYMBOLS = {"if", "for", "while", "switch", "return", "catch"}


def walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            yield os.path.join(dirpath, fn)


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_FILE:
            return None
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    return raw.decode("utf-8", "replace") if is_text(raw[:4096]) else None


def first_line(s):
    return s.strip().splitlines()[0][:160] if s and s.strip() else None


def python_symbols(text):
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return [], [], None
    syms, imports = [], []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            syms.append({"kind": "function", "name": node.name, "line": node.lineno,
                         "args": [a.arg for a in node.args.args], "doc": first_line(ast.get_docstring(node))})
        elif isinstance(node, ast.ClassDef):
            methods = [n.name for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            syms.append({"kind": "class", "name": node.name, "line": node.lineno,
                         "methods": methods, "doc": first_line(ast.get_docstring(node))})
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append("." * node.level + node.module)
    return syms, imports, first_line(ast.get_docstring(tree))


def regex_symbols(lang, text):
    syms = []
    for rx in SYMBOL_PATTERNS.get(lang, []):
        for m in rx.finditer(text):
            if m.group(1) not in SKIP_SYMBOLS:
                syms.append({"name": m.group(1), "line": text.count("\n", 0, m.start()) + 1})
    seen, out = set(), []
    for s in sorted(syms, key=lambda s: s["line"]):
        if s["name"] not in seen:
            seen.add(s["name"])
            out.append(s)
    return out


# Strings are matched too, so that a "//" or "/*" inside one isn't taken for a comment.
_STRING = r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`"
_SLASH_COMMENT = r"(?<![:\\])//[^\n]*|(?<!\\)/\*.*?\*/"
_HASH_COMMENT = r"(?<!\S)\#(?!\[)[^\n]*"
_HTML_COMMENT = r"<!--.*?-->"
COMMENT_STYLES = {"Ruby": _HASH_COMMENT, "Shell": _HASH_COMMENT, "PHP": f"{_SLASH_COMMENT}|{_HASH_COMMENT}"}
COMMENT_STYLES.update(dict.fromkeys(("HTML", "Vue", "Svelte"), f"{_HTML_COMMENT}|{_SLASH_COMMENT}"))
COMMENT_STYLES.update(dict.fromkeys(("JavaScript", "TypeScript", "Go", "Rust", "Java", "Kotlin", "Swift", "C#", "C",
                                     "C/C++ header", "C++", "Dart", "SCSS", "Scala"), _SLASH_COMMENT))
COMMENT_RES = {lang: re.compile(f"{_STRING}|(?P<comment>{rx})", re.S) for lang, rx in COMMENT_STYLES.items()}


def non_code_spans(lang, text):
    """Sorted (start, end) offsets that aren't live code: comments, and for Python string literals too."""
    if lang != "Python":
        rx = COMMENT_RES.get(lang)
        return [m.span() for m in rx.finditer(text) if m.group("comment")] if rx else []
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]
    skip = {tokenize.COMMENT, tokenize.STRING, getattr(tokenize, "FSTRING_MIDDLE", None)}
    spans = []
    try:
        for t in tokenize.generate_tokens(io.StringIO(text.replace("\ufeff", " ", 1)).readline):
            if t.type in skip:
                spans.append((line_starts[t.start[0] - 1] + t.start[1], line_starts[t.end[0] - 1] + t.end[1]))
    except (tokenize.TokenError, SyntaxError):
        pass  # broken source: keep what was found before the error
    return spans


def in_spans(pos, spans):
    i = bisect.bisect_right(spans, (pos, float("inf"))) - 1
    return i >= 0 and spans[i][0] <= pos < spans[i][1]


def parse_manifests(root):
    """Read dependency manifests: package.json, requirements, pyproject, go.mod, Cargo.toml, etc."""
    deps, scripts, meta = {}, {}, {}
    def add(eco, names):
        deps.setdefault(eco, set()).update(n for n in names if n)

    for path in walk(root):
        name, rel = os.path.basename(path), os.path.relpath(path, root)
        if name not in {"package.json", "requirements.txt", "pyproject.toml", "go.mod", "Cargo.toml",
                        "Gemfile", "composer.json", "pom.xml", "build.gradle", "build.gradle.kts",
                        "Pipfile", "Dockerfile", "docker-compose.yml", "docker-compose.yaml"}:
            continue
        text = read_text(path)
        if not text:
            continue
        if name == "package.json":
            try:
                pj = json.loads(text)
            except json.JSONDecodeError:
                continue
            add("npm", list(pj.get("dependencies", {})) + list(pj.get("devDependencies", {})))
            for k, v in (pj.get("scripts") or {}).items():
                scripts[f"{rel}: npm run {k}"] = v
            for k in ("name", "description", "main", "bin", "version"):
                if pj.get(k) and rel == "package.json":
                    meta[k] = pj[k]
        elif name == "requirements.txt":
            add("pip", [re.split(r"[<>=!~\[; ]", l.strip())[0] for l in text.splitlines()
                        if l.strip() and not l.startswith(("#", "-"))])
        elif name == "pyproject.toml":
            block = re.search(r"dependencies\s*=\s*\[(.*?)\]", text, re.S)
            if block:
                add("pip", [re.split(r"[<>=!~\[; ]", d)[0] for d in re.findall(r"[\"']([^\"']+)[\"']", block.group(1))])
            for m in re.finditer(r"^\s*([\w-]+)\s*=\s*\"([\w.]+:\w+)\"", text, re.M):
                scripts[f"{rel}: command `{m.group(1)}`"] = m.group(2)
            nm = re.search(r"^name\s*=\s*\"([^\"]+)\"", text, re.M)
            if nm and "name" not in meta:
                meta["name"] = nm.group(1)
        elif name == "Pipfile":
            add("pip", re.findall(r"^([\w-]+)\s*=", text, re.M))
        elif name == "go.mod":
            add("go", re.findall(r"^\s*([\w.\-]+/[\w./\-]+)\s+v", text, re.M))
            mod = re.search(r"^module\s+(\S+)", text, re.M)
            if mod:
                meta.setdefault("name", mod.group(1))
        elif name == "Cargo.toml":
            m = re.search(r"\[dependencies\](.*?)(?:\n\[|\Z)", text, re.S)
            if m:
                add("cargo", re.findall(r"^([\w-]+)\s*=", m.group(1), re.M))
        elif name == "Gemfile":
            add("gem", re.findall(r"^\s*gem\s+[\"']([^\"']+)", text, re.M))
        elif name == "composer.json":
            try:
                add("composer", list(json.loads(text).get("require", {})))
            except json.JSONDecodeError:
                pass
        elif name == "pom.xml":
            add("maven", re.findall(r"<artifactId>([^<]+)</artifactId>", text)[1:])
        elif name.startswith("build.gradle"):
            add("gradle", [d.split(":")[1] for d in re.findall(r"[\"']([\w.\-]+:[\w.\-]+)(?::[^\"']*)?[\"']", text)])
        elif name == "Dockerfile":
            meta.setdefault("docker", {})[rel] = {
                "base_images": re.findall(r"^FROM\s+(\S+)", text, re.M | re.I),
                "exposed_ports": re.findall(r"^EXPOSE\s+(.+)$", text, re.M | re.I),
                "cmd": re.findall(r"^(?:CMD|ENTRYPOINT)\s+(.+)$", text, re.M | re.I),
            }
        elif name.startswith("docker-compose"):
            meta.setdefault("compose_services", re.findall(r"^  (\w[\w-]*):\s*$", text, re.M))
    return {k: sorted(v) for k, v in deps.items()}, scripts, meta


def analyze_tree(root):
    root = os.path.abspath(root)
    lang_lines, files = Counter(), []
    routes, envs, all_indicators = [], defaultdict(set), defaultdict(set)
    import_graph = {}
    tests, configs, docs = [], [], []
    total_files = 0

    for path in walk(root):
        total_files += 1
        rel = os.path.relpath(path, root)
        base = os.path.basename(path).lower()
        ext = os.path.splitext(path)[1].lower()
        if re.search(r"(^|/)(tests?|__tests__|spec)(/|$)|(_test|\.test|\.spec)\.\w+$|^test_", rel):
            tests.append(rel)
        if base in {"readme.md", "readme", "readme.rst", "changelog.md", "contributing.md"} or rel.startswith("docs/"):
            docs.append(rel)
        if ext in {".yml", ".yaml", ".toml", ".ini", ".cfg"} or base.startswith(".env"):
            configs.append(rel)
        lang = LANG_BY_EXT.get(ext)
        if not lang:
            continue
        text = read_text(path)
        if text is None:
            continue
        lines = text.count("\n") + 1
        lang_lines[lang] += lines
        entry = {"path": rel, "language": lang, "lines": lines}

        if lang == "Python":
            syms, imports, doc = python_symbols(text)
            entry["symbols"], entry["summary"] = syms, doc
            if '__name__ == "__main__"' in text or "__name__ == '__main__'" in text:
                entry["is_entry_point"] = True
        else:
            entry["symbols"] = regex_symbols(lang, text)
            rx = IMPORT_PATTERNS.get(lang)
            imports = rx.findall(text) if rx else []
        if imports:
            import_graph[rel] = sorted(set(imports))
        if base in {n.lower() for n in ENTRY_NAMES}:
            entry["is_entry_point"] = True

        non_code, file_routes = non_code_spans(lang, text), []
        for rx in ROUTE_PATTERNS:
            for m in rx.finditer(text):
                if in_spans(m.start(), non_code):
                    continue  # an example in a comment or string, not a real route
                if rx is ROUTE_PATTERNS[2]:  # django path("x/", view)
                    method, p = "VIEW " + m.group(2), "/" + m.group(1)
                else:
                    method, p = m.group(1).upper(), m.group(2) or "/"
                if method in {"ROUTE", "API_ROUTE", "REQUESTMAPPING", "HANDLEFUNC", "HANDLE", "USE"}:
                    method = "ANY" if method != "USE" else "MIDDLEWARE"
                method = method.replace("MAPPING", "")
                if p.startswith(("/", "*")) or method.startswith("VIEW") or rx is ROUTE_PATTERNS[3]:
                    route = {"method": method, "path": p, "file": rel, "line": text.count("\n", 0, m.start()) + 1}
                    if route not in file_routes:  # "@app.get(" matches two patterns
                        file_routes.append(route)
        routes += file_routes
        for rx in ENV_PATTERNS:
            for v in rx.findall(text):
                envs[v].add(rel)
        for k, vals in text_indicators(text).items():
            all_indicators[k].update(vals)
        files.append(entry)

    deps, scripts, meta = parse_manifests(root)
    flat_deps = {d.lower() for v in deps.values() for d in v}
    for f in files:
        for imp in import_graph.get(f["path"], []):
            flat_deps.add(imp.split(".")[0].split("/")[0].lower())
    frameworks = sorted({label for key, label in FRAMEWORKS.items() if key.lower() in flat_deps})

    readme = None
    for d in docs:
        if os.path.basename(d).lower().startswith("readme"):
            readme = (read_text(os.path.join(root, d)) or "")[:4000]
            break

    return {
        "kind": "source-tree",
        "root": root,
        "total_files": total_files,
        "source_files": len(files),
        "languages": dict(lang_lines.most_common()),
        "project_meta": meta,
        "frameworks": frameworks,
        "dependencies": deps,
        "run_scripts": scripts,
        "entry_points": [f["path"] for f in files if f.get("is_entry_point")],
        "routes": routes[:300],
        "env_vars": {k: sorted(v) for k, v in sorted(envs.items())},
        "external_urls": sorted(all_indicators.get("urls", []))[:100],
        "api_paths": sorted(all_indicators.get("api_paths", []))[:100],
        "tests": tests[:200],
        "config_files": configs[:100],
        "docs": docs[:50],
        "readme_excerpt": readme,
        "files": files,
        "import_graph": import_graph,
        "tree": build_tree(root),
    }


def build_tree(root, max_depth=3, max_entries=25):
    lines = [os.path.basename(root) + "/"]
    def rec(d, prefix, depth):
        try:
            entries = sorted(e for e in os.listdir(d) if e not in SKIP_DIRS and not e.startswith(".git"))
        except OSError:
            return
        shown = entries[:max_entries]
        for i, e in enumerate(shown):
            last = i == len(shown) - 1 and len(entries) <= max_entries
            p = os.path.join(d, e)
            lines.append(prefix + ("└── " if last else "├── ") + e + ("/" if os.path.isdir(p) else ""))
            if os.path.isdir(p) and depth < max_depth:
                rec(p, prefix + ("    " if last else "│   "), depth + 1)
        if len(entries) > max_entries:
            lines.append(prefix + f"└── … {len(entries) - max_entries} more")
    rec(root, "", 1)
    return "\n".join(lines[:400])
