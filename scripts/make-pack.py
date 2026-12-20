#!/usr/bin/env python3
"""Build a Sitara toolchain pack zip + manifest from a prefix tree.

Pack format (see toolchain-packs/README.md):
  zip root = pack prefix tree (bin/, lib/, etc/, share/, LICENSES/)
  pack.json = {name, version, executables: [...], symlinks: {link: target}}
  manifest  = {name, version, url, sha256, sizeBytes, minAppVersion}
              (schema shared with the REA engine pack)

Rules enforced here (Phase C exec model):
  - Binaries must be Bionic PIE: ELF64, AArch64, ET_DYN, with PT_INTERP.
    Static binaries CANNOT exec via /system/bin/linker64 — rejected.
  - Packs must not ship libc/libdl/libm/libc++ (system Bionic provides
    them; shadowing breaks system binaries via LD_LIBRARY_PATH).
  - Symlinks are declared in pack.json, never stored in the zip
    (java.util.zip on Android cannot read unix modes/symlink entries).
  - Executables are declared in pack.json (installer chmods them).

Usage:
  make-pack.py --name node --version 22.14.0 --tree ./prefix \
      --out ./dist --base-url https://github.com/OWNER/sitara-toolchain-packs/releases/download/toolchain-v1
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import zipfile

FORBIDDEN_LIBS = {"libc.so", "libdl.so", "libm.so", "libc++.so", "libstdc++.so"}


def parse_elf(path):
    """Return dict(is_elf, machine, type, has_interp, needed[]) or None."""
    with open(path, "rb") as f:
        data = f.read(4096)
        if len(data) < 64 or data[:4] != b"\x7fELF":
            return None
        is64 = data[4] == 2
        little = data[5] == 1
        if not is64 or not little:
            return {"is_elf": True, "machine": -1, "type": -1,
                    "has_interp": False, "needed": []}
        e_type, e_machine = struct.unpack_from("<HH", data, 16)
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
        f.seek(0)
        full = f.read()
    has_interp = False
    dynamic = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(full):
            break
        p_type = struct.unpack_from("<I", full, off)[0]
        p_offset, p_vaddr = struct.unpack_from("<QQ", full, off + 8)
        p_filesz = struct.unpack_from("<Q", full, off + 32)[0]
        if p_type == 3:  # PT_INTERP
            has_interp = True
        elif p_type == 2:  # PT_DYNAMIC
            dynamic = (p_offset, p_filesz, p_vaddr)
    needed = []
    if dynamic:
        d_off, d_size, _ = dynamic
        strtab = None
        strsz = 0
        needed_offsets = []
        # First pass: find DT_STRTAB/DT_STRSZ/DT_NEEDED. DT_STRTAB is a
        # virtual address; convert via program headers.
        segments = []
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + 56 > len(full):
                break
            p_type = struct.unpack_from("<I", full, off)[0]
            if p_type != 1:  # PT_LOAD
                continue
            p_offset, p_vaddr = struct.unpack_from("<QQ", full, off + 8)
            p_filesz = struct.unpack_from("<Q", full, off + 32)[0]
            segments.append((p_vaddr, p_offset, p_filesz))

        def v2o(vaddr):
            for va, off, sz in segments:
                if va <= vaddr < va + sz:
                    return off + (vaddr - va)
            return None

        for j in range(0, d_size, 16):
            if d_off + j + 16 > len(full):
                break
            tag, val = struct.unpack_from("<qQ", full, d_off + j)
            if tag == 0:
                break
            if tag == 5:  # DT_STRTAB
                strtab = v2o(val)
            elif tag == 10:  # DT_STRSZ
                strsz = val
            elif tag == 1:  # DT_NEEDED
                needed_offsets.append(val)
        if strtab is not None:
            for noff in needed_offsets:
                start = strtab + noff
                end = full.find(b"\0", start, strtab + strsz if strsz else len(full))
                if end > start:
                    needed.append(full[start:end].decode("utf-8", "replace"))
    return {"is_elf": True, "machine": e_machine, "type": e_type,
            "has_interp": has_interp, "needed": needed}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--tree", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--base-url", required=True,
                    help="Release download URL prefix the zip will live under")
    ap.add_argument("--min-app-version", default="1.0.0")
    args = ap.parse_args()

    tree = os.path.abspath(args.tree)
    if not os.path.isdir(tree):
        sys.exit(f"tree not found: {tree}")
    if not os.path.isdir(os.path.join(tree, "bin")):
        sys.exit("pack tree must contain bin/ (prefix layout)")


    prefix = f"/data/data/com.sitara.app/files/packs/{args.name}"

    def record_symlink(rel, target):
        # Termux recipes create absolute symlinks into the pack prefix;
        # rewrite those to relative so the pack is relocatable.
        if os.path.isabs(target):
            if target == prefix or target.startswith(prefix + "/"):
                inner = target[len(prefix):].lstrip("/") or "."
                target = os.path.relpath(inner, os.path.dirname(rel) or ".")
            else:
                errors.append(f"absolute symlink {rel} -> {target} (outside pack prefix)")
                return
        symlinks[rel] = target

    executables = []
    symlinks = {}
    errors = []
    warnings = []
    files = []  # (abs path, arcname)
    for root, dirs, names in os.walk(tree):
        # Record symlinked dirs, do not descend into them.
        for d in list(dirs):
            full = os.path.join(root, d)
            if os.path.islink(full):
                rel = os.path.relpath(full, tree)
                target = os.readlink(full)
                record_symlink(rel, target)
                dirs.remove(d)
        for name in names:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, tree)
            if rel in ("pack.json", "installed.json"):
                continue
            if os.path.islink(full):
                target = os.readlink(full)
                record_symlink(rel, target)
                continue
            files.append((full, rel))
            base = os.path.basename(rel)
            if base in FORBIDDEN_LIBS:
                errors.append(f"pack must not ship {rel} (system Bionic provides it)")
            in_bin = rel.startswith("bin/") or "/libexec/" in f"/{rel}"
            if in_bin and os.access(full, os.X_OK):
                executables.append(rel)
            elf = parse_elf(full)
            if elf and in_bin:
                if elf["machine"] != 183:  # EM_AARCH64
                    errors.append(f"{rel}: not AArch64 (machine={elf['machine']})")
                if elf["type"] != 3:  # ET_DYN
                    errors.append(f"{rel}: not ET_DYN/PIE (type={elf['type']})")
                if not elf["has_interp"]:
                    errors.append(
                        f"{rel}: no PT_INTERP (static?) — cannot exec via linker64")
                for need in elf["needed"]:
                    if need in FORBIDDEN_LIBS and need != "libc.so":
                        warnings.append(f"{rel}: DT_NEEDED {need} (system-provided, ok)")
    if not any(rel.startswith(("LICENSE", "LICENSES/", "share/doc/"))
               for _, rel in files):
        warnings.append("no LICENSE files in pack tree — add LICENSES/ before publishing")
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    if errors:
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        sys.exit(1)

    pack_json = {
        "name": args.name,
        "version": args.version,
        "executables": sorted(executables),
        "symlinks": symlinks,
    }
    os.makedirs(args.out, exist_ok=True)
    zip_name = f"{args.name}-{args.version}.zip"
    zip_path = os.path.join(args.out, zip_name)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for full, rel in sorted(files, key=lambda x: x[1]):
            info = zipfile.ZipInfo(rel)
            mode = 0o755 if rel in executables else 0o644
            info.external_attr = mode << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(full, "rb") as f:
                z.writestr(info, f.read())
        z.writestr("pack.json", json.dumps(pack_json, indent=2) + "\n")

    sha = hashlib.sha256(open(zip_path, "rb").read()).hexdigest()
    manifest = {
        "name": args.name,
        "version": args.version,
        "url": f"{args.base_url.rstrip('/')}/{zip_name}",
        "sha256": sha,
        "sizeBytes": os.path.getsize(zip_path),
        "minAppVersion": args.min_app_version,
    }
    manifest_path = os.path.join(args.out, f"{args.name}-manifest.json")
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")
    print(f"{zip_path} ({manifest['sizeBytes']} bytes, sha256 {sha})")
    print(f"{manifest_path}")
    print(f"executables={len(executables)} symlinks={len(symlinks)} files={len(files)}")


if __name__ == "__main__":
    main()
