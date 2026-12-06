# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Louis
# Extrait une application PyInstaller (CArchive + PYZ) SANS l'exécuter, puis désassemble le code de l'utilisateur.
# Usage : python3 -I -c <ce script> <exécutable> <dossier de sortie>
import sys, os, struct, zlib, marshal, dis, io, json, re

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
exe, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
data = open(exe, "rb").read()
res = {"ok": False, "pyver": None, "files": [], "user": [], "notes": []}

pos = data.rfind(MAGIC)
if pos < 0:
    res["notes"].append("signature PyInstaller introuvable")
    print(json.dumps(res)); sys.exit(0)

# cookie 2.1+ : magic(8) pkg_len(I) toc_off(I) toc_len(i) pyvers(i) pylib(64s)
try:
    _, pkg_len, toc_off, toc_len, pyvers, pylib = struct.unpack("!8sIIii64s", data[pos:pos + 88])
    cookie_size = 88
except struct.error:
    _, pkg_len, toc_off, toc_len, pyvers = struct.unpack("!8sIIii", data[pos:pos + 24]); cookie_size = 24
start = pos + cookie_size - pkg_len
res["pyver"] = pyvers
major, minor = (pyvers // 100, pyvers % 100) if pyvers >= 100 else (pyvers // 10, pyvers % 10)

entries = []
p = start + toc_off
end = p + toc_len
while p < end:
    elen, off, dlen, ulen, flag, tc = struct.unpack("!iIIIBc", data[p:p + 18])
    name = data[p + 18:p + elen].split(b"\0", 1)[0].decode("utf-8", "replace")
    entries.append((name, off, dlen, ulen, flag, tc.decode("latin1")))
    p += elen

def blob(off, dlen, flag):
    b = data[start + off:start + off + dlen]
    return zlib.decompress(b) if flag else b

def safe(n):
    n = n.replace("\\", "/")
    return "/".join(x for x in n.split("/") if x not in ("", ".", ".."))

# magic du .pyc cible : pris dans l'en-tête d'un PYZ s'il existe
pyc_magic = None
user = []
STD = set(getattr(sys, "stdlib_module_names", ()))
SKIP = ("PyInstaller", "pyimod", "pkg_resources", "setuptools", "_distutils_hack", "encodings", "importlib", "site-packages")

def is_user(mod):
    top = mod.split(".")[0]
    return top not in STD and not top.startswith(SKIP) and not mod.startswith(SKIP)

def write_pyc(path, code, magic):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb").write(magic + b"\0" * 12 + code)

for name, off, dlen, ulen, flag, tc in entries:
    try:
        b = blob(off, dlen, flag)
    except Exception as e:
        res["notes"].append("entrée illisible %s : %s" % (name, e)); continue
    if tc in ("z", "Z"):  # PYZ
        if b[:4] != b"PYZ\0":
            continue
        pyc_magic = b[4:8]
        toc_pos = struct.unpack("!i", b[8:12])[0]
        try:
            toc = marshal.loads(b[toc_pos:])
        except Exception as e:
            res["notes"].append("table PYZ illisible (marshal d'une autre version de Python : %s)" % e); continue
        items = toc.items() if isinstance(toc, dict) else toc
        for mod, (ispkg, o, l) in items:
            mod = mod.decode() if isinstance(mod, bytes) else mod
            code = zlib.decompress(b[o:o + l])
            rel = safe(mod.replace(".", "/")) + ("/__init__" if ispkg else "") + ".pyc"
            fn = os.path.join(out, "PYZ", rel)
            write_pyc(fn, code, pyc_magic)
            if is_user(mod):
                user.append((mod, fn))
        continue
    safe_name = safe(name) or "entry"
    fn = os.path.join(out, "files", safe_name)
    os.makedirs(os.path.dirname(fn), exist_ok=True)
    if tc == "s":  # script d'entrée : code marshalé sans en-tête
        fn += ".pyc"
        write_pyc(fn, b, pyc_magic or b"\0\0\0\0")
        if not name.startswith(("pyiboot", "pyi_rth")):
            user.append((name, fn))
    else:
        open(fn, "wb").write(b)
    res["files"].append({"name": name, "type": tc, "size": len(b)})

same = (sys.version_info.major, sys.version_info.minor) == (major, minor)
res["ok"] = True
res["same_python"] = same
res["target_python"] = "%d.%d" % (major, minor)
res["running_python"] = "%d.%d" % sys.version_info[:2]
res["magic"] = pyc_magic.hex() if pyc_magic else ""
for mod, fn in user:
    item = {"module": mod, "pyc": os.path.relpath(fn, out), "dis": ""}
    if same:
        try:
            code = marshal.loads(open(fn, "rb").read()[16:])
            buf = io.StringIO(); dis.dis(code, file=buf)
            txt = buf.getvalue()
            consts = sorted({c for c in re.findall(r"\(('(?:[^'\\]|\\.){4,}'|\"(?:[^\"\\]|\\.){4,}\")\)", txt)})
            item["dis"] = txt
        except Exception as e:
            item["error"] = str(e)
    res["user"].append(item)
print(json.dumps(res))
