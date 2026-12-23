"""File type detection and lightweight text indicators."""
import re
import zipfile

MAGIC = [
    (b"\x7fELF", "native-executable (ELF)"),
    (b"MZ", "native-executable (Windows)"),
    (b"\xcf\xfa\xed\xfe", "native-executable (Mach-O)"),
    (b"\xce\xfa\xed\xfe", "native-executable (Mach-O)"),
    (b"\x00asm", "wasm"),
    (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"%PDF", "pdf"),
    (b"\x89PNG", "image"), (b"\xff\xd8\xff", "image"), (b"GIF8", "image"),
    (b"SQLite format 3\x00", "sqlite"),
]

def sniff(path):
    with open(path, "rb") as f:
        head = f.read(4096)
    for magic, label in MAGIC:
        if head.startswith(magic):
            return zip_kind(path) if label == "zip" else label
    # Universal Mach-O shares its first bytes with Java classes, whose next number (the version) is 45 or more.
    if head.startswith(b"\xca\xfe\xba\xbe") and 0 < int.from_bytes(head[4:8], "big") < 45:
        return "native-executable (Mach-O)"
    if len(head) > 262 and head[257:262] == b"ustar":
        return "tar"
    return "text" if is_text(head) else "data"

def zip_kind(path):
    try:
        names = set(zipfile.ZipFile(path).namelist())
    except zipfile.BadZipFile:
        return "zip"
    if "AndroidManifest.xml" in names:
        return "apk"
    if "META-INF/MANIFEST.MF" in names:
        return "jar"
    if any(n.endswith(".dist-info/WHEEL") for n in names):
        return "wheel"
    if "manifest.json" in names:
        return "browser-extension"
    if "[Content_Types].xml" in names:
        return "office-document"
    return "zip"

def is_text(data):
    if not data:
        return True
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return sum(32 <= b < 127 or b in (9, 10, 13) for b in data) / len(data) > 0.95

URL_RE = re.compile(r"\bhttps?://[^\s\"'<>`)\]}]{4,}", re.I)
ENDPOINT_RE = re.compile(r"[\"'`](/(?:api|v\d|graphql|auth|oauth|login|users?)(?:/[\w\-{}:.]+)*)[\"'`]")

def text_indicators(text):
    out = {}
    urls = sorted(set(URL_RE.findall(text)))
    if urls:
        out["urls"] = urls[:100]
    eps = sorted(set(ENDPOINT_RE.findall(text)))
    if eps:
        out["api_paths"] = eps[:100]
    return out
