import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

FILES = {
    "README.md": "# Demo\n",
    "requirements.txt": "flask>=3\n",
    "src/app.py": (
        '"""Demo web app."""\n'
        "import os\n"
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        'KEY = os.getenv("DEMO_KEY")\n'
        "\n"
        '@app.route("/hello")\n'
        "def hello():\n"
        '    """Say hello."""\n'
        '    return "hi"\n'
    ),
    "tests/test_app.py": "def test_hello():\n    assert True\n",
}


@pytest.fixture
def project(tmp_path):
    """A small Flask project in a folder."""
    root = tmp_path / "demo"
    for name, text in FILES.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


@pytest.fixture
def run_rea():
    """Run REA the way a person does: a separate process, with the system's own output encoding."""
    def run(*args):
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "PYTHONUTF8")}
        return subprocess.run([sys.executable, str(REPO / "skills" / "rea" / "run_rea.py"), *map(str, args)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=120)
    return run
