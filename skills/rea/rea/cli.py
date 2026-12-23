"""REA command-line interface.

  rea <target>            analyze a folder, file, archive/app package, git URL or website
  rea <target> -o out.md  write the Markdown report to a file
  rea <target> --json     print the raw analysis as JSON
  rea <target> --explain  add an AI-written explanation + rebuild plan (needs Anthropic credentials)
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from . import __version__
from .archive import package_info, safe_extract
from .detect import sniff, text_indicators
from .report import render
from .source import analyze_tree, read_text

ARCHIVE_KINDS = {"zip", "jar", "apk", "wheel", "browser-extension", "office-document", "tar", "gzip", "bzip2", "xz"}
GIT_RE = re.compile(r"^(?:https?://(?:github\.com|gitlab\.com|bitbucket\.org)/[\w.-]+/[\w.-]+/?$|git@|.*\.git$)")


def analyze(target, workdir):
    if GIT_RE.match(target):
        dest = os.path.join(workdir, "repo")
        subprocess.run(["git", "clone", "--depth", "1", "--quiet", target, dest], check=True)
        r = analyze_tree(dest)
        r.update(target=target, detected_type="git repository")
        return r
    if target.startswith(("http://", "https://")):
        from .web import analyze_url
        r = analyze_url(target)
        r.update(target=target, detected_type="website")
        return r
    if os.path.isdir(target):
        r = analyze_tree(target)
        r.update(target=target, detected_type="source folder")
        return r
    if not os.path.isfile(target):
        raise SystemExit(f"rea: not found: {target}")

    kind = sniff(target)
    r = {"target": target, "detected_type": kind, "kind": "file", "size": os.path.getsize(target)}
    if kind in ARCHIVE_KINDS:
        dest = os.path.join(workdir, "unpacked")
        r["archive_listing"] = safe_extract(target, dest)
        r["package"] = package_info(kind, dest)
        r["contents"] = analyze_tree(dest)
    elif kind == "text":
        tmp = os.path.join(workdir, "single")
        os.makedirs(tmp)
        shutil.copy(target, tmp)
        r["contents"] = analyze_tree(tmp)
        r["indicators"] = text_indicators(read_text(target) or "")
    else:
        r["note"] = (f"`{kind}` files are compiled or binary data. REA explains source code, projects, "
                     "archives, app packages and websites. If you have the project's source, point REA at that instead.")
    return r


def main(argv=None):
    ap = argparse.ArgumentParser(prog="rea", description="REA: Reverse Engineer Anything. Explain how software works.")
    ap.add_argument("target", help="folder, file, archive/app package (.zip .jar .apk .whl .tar.gz), git URL, or website URL")
    ap.add_argument("-o", "--output", help="write the Markdown report to this file")
    ap.add_argument("--json", action="store_true", help="output raw JSON instead of Markdown")
    ap.add_argument("--explain", action="store_true", help="add an AI explanation and rebuild plan using Claude")
    ap.add_argument("-V", "--version", action="version", version=f"rea {__version__}")
    a = ap.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="rea-") as wd:
        try:
            r = analyze(a.target, wd)
        except subprocess.CalledProcessError:
            sys.exit("rea: git clone failed")
        except Exception as e:  # noqa: BLE001
            sys.exit(f"rea: {type(e).__name__}: {e}")

    ai_text = None
    if a.explain:
        from .ai import explain
        print("rea: asking Claude for an in-depth explanation…", file=sys.stderr)
        ai_text, err = explain(r)
        if err:
            print(f"rea: {err}", file=sys.stderr)

    out = json.dumps(r, indent=2, default=str) if a.json else render(r, ai_text)
    if a.output:
        with open(a.output, "w", encoding="utf-8") as f:
            f.write(out)
        print(f"rea: report written to {os.path.abspath(a.output)}", file=sys.stderr)
    else:
        # Piped output on Windows defaults to a legacy code page (cp1252), which can't encode the report.
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        print(out)


if __name__ == "__main__":
    main()
