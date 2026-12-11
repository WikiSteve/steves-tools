#!/usr/bin/env python3
"""Offline Android 16K verifier: ZIP data-offset alignment + ELF PT_LOAD p_align.

Usage: align16k_verify.py [--json] APK
Exit 0 = all .so pass both checks, 1 = any fail, 2 = error.
Stdlib only. Read-only: never writes to the APK.
"""
import hashlib, json, struct, sys, zipfile
from pathlib import Path

PAGE16 = 16384

def elf_ptload(data_head: bytes, total_size: int, sha: str):
    out = {"sha256": sha, "size": total_size}
    if len(data_head) < 64 or data_head[:4] != b"\x7fELF":
        out["error"] = "not_elf"; return out
    ei_class, ei_data = data_head[4], data_head[5]
    if ei_data != 1:
        out["error"] = "non_little_endian_unsupported"; return out
    if ei_class == 1:  # ELF32: parse for reporting; 16K grading applies to 64-bit ABIs only
        e_type, e_machine = struct.unpack_from("<HH", data_head, 16)
        e_phoff, = struct.unpack_from("<I", data_head, 28)
        e_phentsize, e_phnum = struct.unpack_from("<HH", data_head, 42)
        out["e_machine"] = e_machine; out["machine_name"] = {40: "ARM32"}.get(e_machine, str(e_machine))
        segs = []
        for i in range(e_phnum):
            p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz, p_flags, p_align = struct.unpack_from("<IIIIIIII", data_head, e_phoff + i * e_phentsize)
            if p_type != 1: continue
            congruent = (p_vaddr % p_align == p_offset % p_align) if p_align > 1 else True
            segs.append({"index": i, "flags": p_flags, "p_offset": p_offset, "p_vaddr": p_vaddr, "p_filesz": p_filesz, "p_align": p_align, "align_ok_16k": p_align >= PAGE16, "congruent": congruent})
        out["pt_load"] = segs
        out["elf_16k_ok"] = bool(segs) and all(x["align_ok_16k"] and x["congruent"] for x in segs)
        out["max_pt_load_align"] = max((x["p_align"] for x in segs), default=0)
        out["graded_16k"] = False
        return out
    if ei_class != 2:
        out["error"] = f"elf_class_{ei_class}_unsupported"; return out
    e_type, e_machine, _ver, _entry, e_phoff, _shoff, _flags, _ehsize, e_phentsize, e_phnum, _shentsize, _shnum, _shstrndx = struct.unpack_from("<HHIQQQIHHHHHH", data_head, 16)
    out["e_machine"] = e_machine
    out["machine_name"] = {183: "AArch64", 62: "x86-64"}.get(e_machine, str(e_machine))
    segs = []
    need = e_phoff + e_phentsize * e_phnum
    if len(data_head) < need:
        out["error"] = "truncated_program_headers_in_head"; return out
    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, p_align = struct.unpack_from("<IIQQQQQQ", data_head, e_phoff + i * e_phentsize)
        if p_type != 1:  # PT_LOAD
            continue
        congruent = (p_vaddr % p_align == p_offset % p_align) if p_align > 1 else True
        segs.append({"index": i, "flags": p_flags, "p_offset": p_offset, "p_vaddr": p_vaddr,
                     "p_filesz": p_filesz, "p_align": p_align, "align_ok_16k": p_align >= PAGE16,
                     "congruent": congruent})
    out["pt_load"] = segs
    out["elf_16k_ok"] = bool(segs) and all(s["align_ok_16k"] and s["congruent"] for s in segs)
    out["max_pt_load_align"] = max((s["p_align"] for s in segs), default=0)
    out["graded_16k"] = e_machine in (183, 62)
    return out

def analyze(path: Path):
    result = {"apk": str(path), "apk_sha256": None, "libs": []}
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    result["apk_sha256"] = h.hexdigest()
    with zipfile.ZipFile(path) as zf, path.open("rb") as raw:
        # map filename -> local data offset by parsing local headers via ZipInfo.header_offset
        for info in zf.infolist():
            if not info.filename.endswith(".so"):
                continue
            # local header: PK.. + 26 fixed bytes after signature fields; data follows name+extra
            raw.seek(info.header_offset)
            header = raw.read(30)
            if len(header) != 30 or header[:4] != b"PK\x03\x04":
                raise zipfile.BadZipFile("invalid native entry header")
            name_size, extra_size = struct.unpack_from("<HH", header, 26)
            data_off = info.header_offset + 30 + name_size + extra_size
            # stream .so: hash + first 256KiB for ELF parse
            sha = hashlib.sha256(); head = bytearray(); total = 0
            with zf.open(info, "r") as fh:
                while True:
                    chunk = fh.read(1 << 16)
                    if not chunk: break
                    sha.update(chunk); total += len(chunk)
                    if len(head) < 262144: head += chunk[:262144 - len(head)]
            elf = elf_ptload(bytes(head), total, sha.hexdigest())
            stored = info.compress_type == zipfile.ZIP_STORED
            entry = {
                "name": info.filename,
                "compress_type": "stored" if stored else "deflated",
                "zip_data_offset": data_off,
                "zip_align_4096": (data_off % 4096 == 0) if data_off >= 0 else None,
                "zip_align_16k": (data_off % PAGE16 == 0) if (data_off >= 0 and stored) else None,
                "elf": elf,
            }
            entry["graded_16k"] = bool(elf.get("graded_16k"))
            abi = info.filename.split("/")[1] if info.filename.startswith("lib/") else None
            expected_64 = {"arm64-v8a": 183, "x86_64": 62}.get(abi)
            abi_ok = expected_64 is None or (
                entry["graded_16k"] and elf.get("e_machine") == expected_64
            )
            entry["lib_ok"] = (
                "error" not in elf
                and abi_ok
                and (not entry["graded_16k"] or elf["elf_16k_ok"])
                and entry["zip_align_16k"] is not False
            )
            result["libs"].append(entry)
    result["all_ok"] = all(l["lib_ok"] for l in result["libs"])  # vacuous true if no native libs
    result["failing_libs"] = [l["name"] for l in result["libs"] if not l["lib_ok"]]
    return result

def main(argv):
    args = [a for a in argv[1:] if a != "--json"]
    as_json = "--json" in argv
    if len(args) != 1:
        print("usage: align16k_verify.py [--json] APK", file=sys.stderr); return 2
    try:
        r = analyze(Path(args[0]))
    except (OSError, struct.error, zipfile.BadZipFile) as e:
        print(f"error: {e}", file=sys.stderr); return 2
    if as_json:
        print(json.dumps(r, indent=2))
    else:
        print(f"APK {r['apk']} sha256={r['apk_sha256']}")
        for l in r["libs"]:
            elf = l["elf"]
            print(f"  {l['name']} [{l['compress_type']}] zip_off={l['zip_data_offset']} "
                  f"zip16k={l['zip_align_16k']} elf16k={elf.get('elf_16k_ok')} "
                  f"max_pt_align={elf.get('max_pt_load_align')} sha={elf.get('sha256','')[:16]} "
                  f"{'OK' if l['lib_ok'] else 'FAIL'}")
            if not elf.get("elf_16k_ok"):
                for s in elf.get("pt_load", []):
                    if not s["align_ok_16k"] or not s["congruent"]:
                        print(f"    PT_LOAD#{s['index']} flags={s['flags']} p_align={s['p_align']} "
                              f"p_offset=0x{s['p_offset']:x} p_vaddr=0x{s['p_vaddr']:x} congruent={s['congruent']}")
        print(f"VERDICT: {'PASS_16K' if r['all_ok'] else 'FAIL_16K'} failing={r['failing_libs']}")
    return 0 if r["all_ok"] else 1

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
