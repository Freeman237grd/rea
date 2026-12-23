"""End-to-end: analyze a folder, a zip and a tar.gz, and print or save the report."""
import io
import json
import tarfile
import zipfile

import pytest

from rea.archive import safe_extract
from rea.cli import analyze


def make_zip(project, path):
    with zipfile.ZipFile(path, "w") as z:
        for f in sorted(project.rglob("*")):
            if f.is_file():
                z.write(f, f.relative_to(project).as_posix())
    return path


def make_targz(project, path):
    with tarfile.open(path, "w:gz") as t:
        t.add(project, arcname="demo")
    return path


def check_project(tree, prefix=""):
    assert tree["source_files"] == 2
    assert tree["languages"] == {"Python": 14}
    assert "Flask" in tree["frameworks"]
    assert tree["dependencies"] == {"pip": ["flask"]}
    assert list(tree["env_vars"]) == ["DEMO_KEY"]
    assert [(r["method"], r["path"], r["line"]) for r in tree["routes"]] == [("ANY", "/hello", 7)]
    app = next(f for f in tree["files"] if f["path"].endswith("app.py") and f["summary"])
    assert app["summary"] == "Demo web app."
    assert [s["name"] for s in app["symbols"]] == ["hello"]


def test_folder(project, tmp_path):
    r = analyze(str(project), str(tmp_path / "work"))
    assert r["detected_type"] == "source folder"
    check_project(r)


def test_zip(project, tmp_path):
    archive = make_zip(project, tmp_path / "demo.zip")
    r = analyze(str(archive), str(tmp_path / "work"))
    assert r["detected_type"] == "zip"
    assert "src/app.py" in [m["name"] for m in r["archive_listing"]]
    check_project(r["contents"])


def test_targz(project, tmp_path):
    archive = make_targz(project, tmp_path / "demo.tar.gz")
    r = analyze(str(archive), str(tmp_path / "work"))
    assert r["detected_type"] == "gzip"
    assert "demo/src/app.py" in [m["name"] for m in r["archive_listing"]]
    check_project(r["contents"])


def test_paths_use_forward_slashes(project, tmp_path):
    """Reports read the same on every system, and files in tests/ are recognised as tests."""
    r = analyze(str(project), str(tmp_path / "work"))
    assert [f["path"] for f in r["files"]] == ["src/app.py", "tests/test_app.py"]
    assert r["entry_points"] == ["src/app.py"]
    assert r["tests"] == ["tests/test_app.py"]


@pytest.mark.parametrize("make, name", [(None, None), (make_zip, "demo.zip"), (make_targz, "demo.tar.gz")],
                         ids=["folder", "zip", "targz"])
def test_print_report_without_output_file(project, tmp_path, run_rea, make, name):
    target = make(project, tmp_path / name) if make else project
    p = run_rea(target)
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    out = p.stdout.decode("utf-8")
    assert out.startswith("# REA report: ")
    assert "└── " in out
    assert "/hello" in out


def test_save_report(project, tmp_path, run_rea):
    out = tmp_path / "report.md"
    p = run_rea(project, "-o", out)
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    assert p.stdout == b""
    assert "└── " in out.read_text(encoding="utf-8")


def test_json(project, run_rea):
    p = run_rea(project, "--json")
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    check_project(json.loads(p.stdout.decode("utf-8")))


def test_missing_target(tmp_path, run_rea):
    p = run_rea(tmp_path / "nope")
    assert p.returncode != 0
    assert b"not found" in p.stderr


def test_zip_path_traversal_is_refused(tmp_path):
    bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad, "w") as z:
        z.writestr("../evil.txt", "x")
    with pytest.raises(ValueError, match="unsafe path"):
        safe_extract(str(bad), str(tmp_path / "out"))
    assert not (tmp_path / "evil.txt").exists()


def test_targz_path_traversal_is_refused(tmp_path):
    bad = tmp_path / "bad.tar.gz"
    with tarfile.open(bad, "w:gz") as t:
        info = tarfile.TarInfo("../evil.txt")
        info.size = 1
        t.addfile(info, io.BytesIO(b"x"))
    with pytest.raises(ValueError, match="unsafe path"):
        safe_extract(str(bad), str(tmp_path / "out"))
    assert not (tmp_path / "evil.txt").exists()
