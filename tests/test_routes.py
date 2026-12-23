"""HTTP routes come from live code, not from examples in comments or strings."""
import pytest

from conftest import REPO
from rea.report import render
from rea.source import analyze_tree


def routes(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return [(r["method"], r["path"], r["line"]) for r in analyze_tree(str(tmp_path))["routes"]]


def test_rea_is_not_a_web_server():
    r = analyze_tree(str(REPO))
    assert r["routes"] == []
    assert "web server" not in render(dict(r, target="rea", detected_type="source folder")).split("## Project structure")[0]


@pytest.mark.parametrize("name, text", [
    ("a.py", 'x = 1  # django path("x/", view)\n'),
    ("a.py", '"""Usage:\n\n@app.get("/doc")\n"""\n'),
    ("a.py", "sample = '@app.get(\"/string\")'\n"),
    ("a.js", '// app.get("/old", handler)\n'),
    ("a.ts", '/*\n * router.post("/old", handler)\n */\n'),
    ("a.go", '// r.GET("/old", handler)\n'),
    ("A.java", '// @GetMapping("/old")\n'),
    ("a.html", '<!-- <script>app.get("/old", h)</script> -->\n'),
])
def test_examples_are_ignored(tmp_path, name, text):
    assert routes(tmp_path, name, text) == []


@pytest.mark.parametrize("name, text, expected", [
    ("a.py", '# é comment\n@app.get("/real")  # path("x/", view)\ndef f(): pass\n', [("GET", "/real", 2)]),
    ("a.py", 'urlpatterns = [path("users/", views.users)]\n', [("VIEW views.users", "/users/", 1)]),
    ("a.py", '@app.get("/before")\ndef f(: broken "\n', [("GET", "/before", 1)]),
    ("a.js", 'const u = "http://x.io"; app.get("/real", h) // note\n', [("GET", "/real", 1)]),
    ("a.js", 'app.use("/static/*", s)\napp.get("/a", h)\n/* end */\n', [("MIDDLEWARE", "/static/*", 1), ("GET", "/a", 2)]),
    ("a.go", 'r.GET("/real", handler)\n', [("GET", "/real", 1)]),
    ("A.java", '@GetMapping("/real")\n', [("GET", "/real", 1)]),
])
def test_real_routes_are_found(tmp_path, name, text, expected):
    assert routes(tmp_path, name, text) == expected
