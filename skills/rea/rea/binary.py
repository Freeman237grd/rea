"""Describe compiled programs (Windows PE, Linux ELF, Mac Mach-O) without running them.

pefile, pyelftools and macholib are optional (see requirements-binary.txt). Without them REA still
reports the readable text, URLs and build tools it can recognise.
"""
import re

from .detect import text_indicators

MAX_SCAN = 64 * 1024 * 1024  # bytes searched for text
MAX_STRINGS = 2000
MAX_FUNCTIONS = 500  # per library, and for exports
INSTALL_HINT = "python -m pip install pefile pyelftools macholib"

ASCII_RE = re.compile(rb"[\x20-\x7e]{6,300}")
UTF16_RE = re.compile(rb"(?<![\x20-\x7e])(?:[\x20-\x7e]\x00){6,300}")

# Bytes left behind by common build tools and packagers.
BUILD_MARKERS = [
    (b"MEI\014\013\012\013\016", "PyInstaller (packaged Python program)"),
    (b"\xff Go buildinf:", "Go"),
    (b"/rustc/", "Rust"),
    (b"Electron/", "Electron (web app packaged for the desktop)"),
    (b"Nullsoft Install System", "NSIS installer"),
    (b"Inno Setup Setup Data", "Inno Setup installer"),
    (b"UPX!", "UPX (compressed, so most details are hidden)"),
]

# What a program probably does, judged by the system libraries it uses.
PURPOSES = [
    (r"ws2_32|wsock32|winhttp|wininet|libcurl|cfnetwork|network\.framework", "network or internet access"),
    (r"user32|gdi32|comctl32|libgtk|libqt|qt\dgui|appkit|libx11|uikit", "windows and other on-screen interface"),
    (r"\b[bn]crypt\.dll|crypt32|libcrypto|libssl|security\.framework", "encryption or certificates"),
    (r"d3d\d|dxgi|opengl|libgl\b|vulkan|metal\.framework", "graphics (3D or GPU)"),
    (r"winmm|dsound|xaudio|libasound|libpulse|coreaudio|avfoundation", "sound or media"),
    (r"sqlite|odbc|libpq|libmysql", "a database"),
    (r"winspool|libcups", "printing"),
]


def _text(value):
    return value.decode("utf-8", "replace").strip("\x00") if isinstance(value, bytes) else str(value)


def find_strings(data):
    """Readable text in the file, in order, without duplicates or obvious noise."""
    found = [(m.start(), m.group().decode("ascii")) for m in ASCII_RE.finditer(data)]
    found += [(m.start(), m.group().decode("utf-16-le")) for m in UTF16_RE.finditer(data)]
    out = {}
    for _, s in sorted(found):
        s = s.strip()
        wordy = sum(c.isalnum() or c in " ._-/" for c in s)
        if len(s) >= 6 and re.search(r"[A-Za-z]{4}", s) and wordy >= 0.8 * len(s):
            out[s] = None
    return list(out)


def read_pe(path):
    import pefile
    pe = pefile.PE(path, fast_load=True)
    try:
        dirs = pefile.DIRECTORY_ENTRY
        pe.parse_data_directories([dirs[f"IMAGE_DIRECTORY_ENTRY_{n}"]
                                   for n in ("IMPORT", "DELAY_IMPORT", "EXPORT", "RESOURCE")])

        def has(name):
            i = dirs[f"IMAGE_DIRECTORY_ENTRY_{name}"]
            table = pe.OPTIONAL_HEADER.DATA_DIRECTORY
            return i < len(table) and table[i].Size > 0

        machine = pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, "unknown")
        subsystem = pefile.SUBSYSTEM_TYPE.get(pe.OPTIONAL_HEADER.Subsystem, "")
        out = {
            "format": "Windows PE",
            "architectures": [str(machine).replace("IMAGE_FILE_MACHINE_", "")],
            "file_type": "library (DLL)" if pe.is_dll() else "driver" if pe.is_driver() else "program",
            "interface": None if pe.is_dll() else {"IMAGE_SUBSYSTEM_WINDOWS_GUI": "windowed",
                                                   "IMAGE_SUBSYSTEM_WINDOWS_CUI": "command line"}.get(subsystem),
            "signature_present": has("SECURITY"),
            "sections": [{"name": _text(s.Name), "size": s.SizeOfRawData} for s in pe.sections],
        }
        libs = []
        for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            for e in getattr(pe, attr, []):
                libs.append({"library": _text(e.dll), "functions": [
                    _text(i.name) if i.name else f"#{i.ordinal}" for i in e.imports[:MAX_FUNCTIONS]]})
        out["imports"] = libs
        exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        out["exports"] = [_text(s.name) for s in exports.symbols if s.name][:MAX_FUNCTIONS] if exports else []
        info = {}
        for group in getattr(pe, "FileInfo", None) or []:
            for entry in group:
                for table in getattr(entry, "StringTable", []):
                    info.update({_text(k): _text(v).strip() for k, v in table.entries.items()})
        out["version_info"] = {k: v for k, v in info.items() if v}
        out["built_with"] = [".NET"] if has("COM_DESCRIPTOR") else []
        return out
    finally:
        pe.close()


def read_elf(path):
    from elftools.elf.dynamic import DynamicSection, DynamicSegment
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as f:
        elf = ELFFile(f)
        sections = [s for s in elf.iter_sections() if s.name]
        segments = list(elf.iter_segments())
        interpreter = any(s["p_type"] == "PT_INTERP" for s in segments)
        kinds = {"ET_EXEC": "program", "ET_DYN": "program" if interpreter else "library (.so)",
                 "ET_REL": "object file", "ET_CORE": "crash dump"}
        dynamic = next((s for s in sections if isinstance(s, DynamicSection)), None) \
            or next((s for s in segments if isinstance(s, DynamicSegment)), None)
        libs, flags = [], 0
        for tag in dynamic.iter_tags() if dynamic else []:
            if tag.entry.d_tag == "DT_NEEDED":
                libs.append({"library": tag.needed, "functions": []})
            elif tag.entry.d_tag == "DT_FLAGS_1":
                flags = tag.entry.d_val
        file_type = kinds.get(elf["e_type"], "unknown")
        if flags & 0x08000000:  # DF_1_PIE: a statically linked program that looks like a library
            file_type = "program"
        table = elf.get_section_by_name(".dynsym")
        symbols = table.iter_symbols() if table else \
            dynamic.iter_symbols() if isinstance(dynamic, DynamicSegment) else []
        imported, exported = [], []
        for s in symbols:
            if s.name and s["st_info"]["type"] in ("STT_FUNC", "STT_NOTYPE", "STT_GNU_IFUNC"):
                (imported if s["st_shndx"] == "SHN_UNDEF" else exported).append(s.name)
        if imported:  # ELF doesn't say which library each function comes from
            libs.append({"library": None, "functions": imported[:MAX_FUNCTIONS]})
        comment = elf.get_section_by_name(".comment")
        compilers = [_text(c) for c in comment.data()[:4096].split(b"\0") if c] if comment else []
        return {
            "format": "Linux/Unix ELF",
            "architectures": [elf.get_machine_arch()],
            "file_type": file_type,
            "sections": [{"name": s.name, "size": s["sh_size"]} for s in sections],
            "imports": libs,
            "exports": exported[:MAX_FUNCTIONS],
            "built_with": sorted(set(compilers)),
            "debug_info": any(s.name in (".debug_info", ".zdebug_info") for s in sections),
        }


def read_macho(path):
    from macholib.mach_o import CPU_TYPE_NAMES, LC_CODE_SIGNATURE, MH_BUNDLE, MH_DYLIB, MH_EXECUTE, MH_OBJECT
    from macholib.MachO import MachO
    from macholib.SymbolTable import SymbolTable
    macho = MachO(path)
    head = macho.headers[0]  # a universal file holds the same program once per processor type
    sections = []
    for _, cmd, data in head.commands:
        if hasattr(cmd, "segname"):
            sections += [{"name": f"{_text(s.segname)},{_text(s.sectname)}", "size": s.size}
                         for s in data if hasattr(s, "sectname")]
    libs = [{"library": name, "functions": []} for _, _, name in head.walkRelocatables()]
    imported, exported = [], []
    try:
        table = SymbolTable(macho, header=head)
        imported = [_text(n) for _, n in table.undefsyms or []]
        exported = [_text(n) for _, n in table.extdefsyms or []]
    except Exception:  # noqa: BLE001 - some valid files have no symbol table
        pass
    if imported:
        libs.append({"library": None, "functions": imported[:MAX_FUNCTIONS]})
    return {
        "format": "Mac Mach-O",
        "architectures": [str(CPU_TYPE_NAMES.get(h.header.cputype, h.header.cputype)) for h in macho.headers],
        "file_type": {MH_EXECUTE: "program", MH_DYLIB: "library (.dylib)", MH_BUNDLE: "plug-in",
                      MH_OBJECT: "object file"}.get(head.header.filetype, "unknown"),
        "signature_present": any(c.cmd == LC_CODE_SIGNATURE for c, _, _ in head.commands),
        "sections": sections,
        "imports": libs,
        "exports": exported[:MAX_FUNCTIONS],
        "built_with": [],
    }


READERS = {"native-executable (Windows)": ("Windows PE", read_pe),
           "native-executable (ELF)": ("Linux/Unix ELF", read_elf),
           "native-executable (Mach-O)": ("Mac Mach-O", read_macho)}


def analyze_binary(path, kind):
    """Read a compiled program's structure. Only reads the file: nothing in it is ever run."""
    name, reader = READERS[kind]
    out = {"format": name, "details_read": False, "built_with": []}
    try:
        out.update(reader(path), details_read=True)
    except ImportError:
        out["warning"] = f"Install the optional readers to see libraries, sections and version details: `{INSTALL_HINT}`"
    except Exception as e:  # noqa: BLE001 - damaged or hostile files can fail anywhere in the parsers
        out["warning"] = f"The file's structure could not be read, so it may be damaged or protected ({type(e).__name__}: {e})."

    with open(path, "rb") as f:
        data = f.read(MAX_SCAN)
        out["text_scan_truncated"] = bool(f.read(1))
    out["built_with"] += [label for marker, label in BUILD_MARKERS if marker in data]
    libraries = " ".join(i["library"] for i in out.get("imports", []) if i["library"]).lower()
    out["likely_uses"] = [label for rx, label in PURPOSES if re.search(rx, libraries)]
    strings = find_strings(data)
    out.update(text_indicators("\n".join(strings)))
    out["string_count"] = len(strings)
    out["strings"] = strings[:MAX_STRINGS]
    return out
