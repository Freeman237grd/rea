"""Compiled programs are described without being run. The samples are tiny files built here, byte by byte."""
import builtins
import struct
import sys

import pytest

from rea.cli import analyze
from rea.detect import sniff
from rea.report import render

TEXT = b"Hello from the sample program\0https://example.com/api\0" + "Wide text sample".encode("utf-16-le") + b"\0\0"


def make_pe():
    """A 64-bit Windows program with one section that imports WS2_32.dll!send."""
    base = 0x1000  # where the section is loaded; it sits at 0x200 in the file
    body = struct.pack("<5I", base + 40, 0, 0, base + 80, base + 40) + bytes(20)  # import table, then its end marker
    body += struct.pack("<2Q", base + 60, 0) + bytes(4)
    body += b"\0\0send\0" + bytes(13) + b"WS2_32.dll\0" + TEXT
    body = body.ljust(0x200, b"\0")
    dirs = [(0, 0), (base, 40)] + [(0, 0)] * 14
    optional = struct.pack("<HBB5IQ2I6H4I2H4Q2I", 0x20B, 14, 0, 0x200, 0, 0, base, base, 0x140000000, 0x1000, 0x200,
                           6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    optional += b"".join(struct.pack("<2I", *d) for d in dirs)
    head = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0"
    head += struct.pack("<2H3I2H", 0x8664, 1, 0, 0, 0, len(optional), 0x22) + optional
    head += struct.pack("<8s6I2HI", b".text", 0x200, base, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    return head.ljust(0x200, b"\0") + body


def make_elf():
    """A 64-bit Linux program with no libraries."""
    head = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    head += struct.pack("<2HI3QI6H", 2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    size = 120 + len(TEXT)
    return head + struct.pack("<2I6Q", 1, 5, 0, 0x400000, 0x400000, size, size, 0x1000) + TEXT


def make_macho():
    """A 64-bit ARM Mac program that loads libsqlite3."""
    name = b"/usr/lib/libsqlite3.dylib".ljust(32, b"\0")
    command = struct.pack("<6I", 0xC, 24 + len(name), 24, 0, 0, 0) + name
    return struct.pack("<4sIIIIIII", b"\xcf\xfa\xed\xfe", 0x0100000C, 0, 2, 1, len(command), 0, 0) + command + TEXT


SAMPLES = {
    "pe": (make_pe, "pefile", "Windows PE", "AMD64"),
    "elf": (make_elf, "elftools", "Linux/Unix ELF", "x64"),
    "macho": (make_macho, "macholib", "Mac Mach-O", "ARM64"),
}


@pytest.fixture(params=SAMPLES)
def sample(request, tmp_path):
    make, module, fmt, arch = SAMPLES[request.param]
    path = tmp_path / "sample.bin"
    path.write_bytes(make())
    return path, module, fmt, arch


def check_text(b):
    assert "Hello from the sample program" in b["strings"]
    assert "Wide text sample" in b["strings"]
    assert b["urls"] == ["https://example.com/api"]


def test_details(sample, tmp_path):
    path, module, fmt, arch = sample
    pytest.importorskip(module)
    r = analyze(str(path), str(tmp_path))
    b = r["binary"]
    assert "warning" not in b
    assert (b["format"], b["architectures"], b["file_type"]) == (fmt, [arch], "program")
    check_text(b)
    report = render(r)
    assert f"compiled program in {fmt} format for {arch}" in report
    assert "Hello from the sample program" in report


def test_windows_imports(tmp_path):
    pytest.importorskip("pefile")
    path = tmp_path / "app.exe"
    path.write_bytes(make_pe())
    b = analyze(str(path), str(tmp_path))["binary"]
    assert b["imports"] == [{"library": "WS2_32.dll", "functions": ["send"]}]
    assert b["likely_uses"] == ["network or internet access"]
    assert b["interface"] == "command line"


def test_mac_libraries(tmp_path):
    pytest.importorskip("macholib")
    path = tmp_path / "app"
    path.write_bytes(make_macho())
    b = analyze(str(path), str(tmp_path))["binary"]
    assert [i["library"] for i in b["imports"]] == ["/usr/lib/libsqlite3.dylib"]
    assert b["likely_uses"] == ["a database"]


def test_without_optional_readers(sample, tmp_path, monkeypatch):
    path, _, fmt, _ = sample
    real_import = builtins.__import__

    def no_readers(name, *args, **kwargs):
        if name.split(".")[0] in ("pefile", "elftools", "macholib"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_readers)
    r = analyze(str(path), str(tmp_path))
    assert r["binary"]["format"] == fmt
    assert not r["binary"]["details_read"]
    check_text(r["binary"])
    assert "pip install pefile pyelftools macholib" in render(r)


def test_damaged_files_still_get_a_report(sample, tmp_path):
    path, module, _, _ = sample
    pytest.importorskip(module)
    data = path.read_bytes()
    for size in range(8, len(data), 7):
        path.write_bytes(data[:size])
        render(analyze(str(path), str(tmp_path)))


def test_the_running_python(tmp_path):
    """A real program on whichever system runs the tests."""
    pytest.importorskip("pefile")
    pytest.importorskip("elftools")
    pytest.importorskip("macholib")
    b = analyze(sys.executable, str(tmp_path))["binary"]
    assert "warning" not in b
    assert b["file_type"] == "program"
    assert b["imports"] and b["sections"]


def test_universal_mac_programs_are_not_java_classes(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"\xca\xfe\xba\xbe" + struct.pack(">I", 2) + bytes(40))
    assert sniff(str(path)) == "native-executable (Mach-O)"
    path.write_bytes(b"\xca\xfe\xba\xbe" + struct.pack(">I", 65) + bytes(40))
    assert sniff(str(path)) == "data"
