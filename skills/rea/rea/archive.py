"""Safely unpack archives / app packages (zip, jar, apk, wheel, extension, tar.*) for analysis."""
import json
import os
import re
import tarfile
import zipfile

MAX_TOTAL = 500 * 1024 * 1024
MAX_MEMBERS = 50000


def safe_extract(path, dest):
    """Extract an archive into dest, refusing path traversal, links and zip bombs."""
    dest = os.path.realpath(dest)
    os.makedirs(dest, exist_ok=True)
    total = 0
    listing = []

    def target(name):
        t = os.path.realpath(os.path.join(dest, name))
        if not t.startswith(dest + os.sep):
            raise ValueError(f"unsafe path in archive: {name}")
        return t

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for i in z.infolist()[:MAX_MEMBERS]:
                total += i.file_size
                if total > MAX_TOTAL:
                    raise ValueError("archive too large when unpacked")
                listing.append({"name": i.filename, "size": i.file_size})
                if i.is_dir():
                    continue
                t = target(i.filename)
                os.makedirs(os.path.dirname(t), exist_ok=True)
                with z.open(i) as src, open(t, "wb") as out:
                    out.write(src.read())
    elif tarfile.is_tarfile(path):
        with tarfile.open(path) as tf:
            for m in tf.getmembers()[:MAX_MEMBERS]:
                if not (m.isfile() or m.isdir()):
                    continue  # skip links/devices
                total += m.size
                if total > MAX_TOTAL:
                    raise ValueError("archive too large when unpacked")
                listing.append({"name": m.name, "size": m.size})
                t = target(m.name)
                if m.isdir():
                    os.makedirs(t, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(t), exist_ok=True)
                with tf.extractfile(m) as src, open(t, "wb") as out:
                    out.write(src.read())
    else:
        raise ValueError("not a supported archive")
    return listing


def package_info(kind, root):
    """Extra, package-specific facts about an unpacked app package."""
    info = {}
    if kind == "browser-extension":
        try:
            with open(os.path.join(root, "manifest.json"), encoding="utf-8") as f:
                m = json.load(f)
            info = {k: m.get(k) for k in ("name", "version", "description", "manifest_version",
                                          "permissions", "host_permissions", "background",
                                          "content_scripts", "action", "browser_action") if m.get(k)}
        except (OSError, ValueError):
            pass
    elif kind == "jar":
        mf = os.path.join(root, "META-INF", "MANIFEST.MF")
        if os.path.exists(mf):
            with open(mf, encoding="utf-8", errors="replace") as f:
                info["manifest"] = dict(re.findall(r"^([\w-]+):\s*(.+)$", f.read(), re.M))
        classes = [os.path.relpath(os.path.join(d, f), root) for d, _, fs in os.walk(root) for f in fs if f.endswith(".class")]
        info["class_count"] = len(classes)
        info["packages"] = sorted({os.path.dirname(c).replace(os.sep, ".") for c in classes})[:100]
    elif kind == "wheel":
        for d in os.listdir(root):
            if d.endswith(".dist-info"):
                meta = os.path.join(root, d, "METADATA")
                if os.path.exists(meta):
                    with open(meta, encoding="utf-8", errors="replace") as f:
                        txt = f.read()
                    info["metadata"] = dict(re.findall(r"^(Name|Version|Summary|Home-page):\s*(.+)$", txt, re.M))
                    info["requires"] = re.findall(r"^Requires-Dist:\s*(.+)$", txt, re.M)
                ep = os.path.join(root, d, "entry_points.txt")
                if os.path.exists(ep):
                    with open(ep, encoding="utf-8") as f:
                        info["entry_points"] = f.read()
    elif kind == "apk":
        names = [os.path.relpath(os.path.join(d, f), root) for d, _, fs in os.walk(root) for f in fs]
        info["dex_files"] = [n for n in names if n.endswith(".dex")]
        info["native_libs"] = sorted({n.split(os.sep)[1] for n in names if n.startswith("lib" + os.sep) and n.count(os.sep) >= 2})
        info["assets"] = [n for n in names if n.startswith("assets" + os.sep)][:100]
        info["note"] = ("The manifest and code are compiled (binary XML / DEX). For a full decompile, "
                        "install jadx or apktool and run REA on their output folder.")
        if any("flutter" in n for n in names):
            info["framework"] = "Flutter"
        elif any(n.endswith("index.android.bundle") for n in names):
            info["framework"] = "React Native"
        elif any("www" + os.sep + "index.html" in n for n in names):
            info["framework"] = "Cordova / Capacitor (web app inside)"
    return info
