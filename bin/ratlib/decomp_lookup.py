"""Resolve a decomp request against the exported Ghidra index.

The index and export metadata describe Ghidra addresses.  Only ELF ET_DYN
requests may need translation from revq/angr's 0x400000 load base.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys


ANGR_PIE_BASE = 0x400000
ADDRESS = re.compile(r"^(?:(sub_|FUN_))?(?:0[xX])?([0-9a-fA-F]+)$")

# Bounded ceiling on the revq function table we are willing to scan for a name
# mapping; a stripped PIE's recovered table is small, and this keeps the lookup
# read cheap and refuses a pathological cache file.
_REVQ_MAX_FUNCTIONS = 100_000


def _binary_sha256(path: str) -> str | None:
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def revq_name_address(binary: str, name: str) -> int | None:
    """angr/revq address for *name* from the digest-matched <bin>.revq.json map.

    revq recovers symbol names (e.g. ``main`` on a stripped PIE from ``_start``)
    that the Ghidra index only knows as ``FUN_<addr>``.  The mapping is bound to
    the binary's sha256, so a stale cache for a different binary is ignored
    rather than mis-resolving the request.  Addresses are angr's (0x400000 load
    base for ET_DYN) and must still go through the normal rebase path.
    """
    cache_file = binary + ".revq.json"
    try:
        with open(cache_file, encoding="utf-8") as stream:
            data = json.load(stream)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    recorded = data.get("sha256")
    actual = _binary_sha256(binary)
    if not isinstance(recorded, str) or actual is None or recorded != actual:
        return None  # stale or foreign cache: do not trust its mapping
    functions = data.get("functions")
    if not isinstance(functions, list):
        return None
    for func in functions[:_REVQ_MAX_FUNCTIONS]:
        if not isinstance(func, dict):
            continue
        if func.get("name") == name:
            addr = func.get("addr")
            if isinstance(addr, int) and not isinstance(addr, bool):
                return addr
    return None


def binary_kind(path: str) -> str:
    with open(path, "rb") as stream:
        header = stream.read(64)
        if header[:2] == b"MZ" and len(header) >= 64:
            pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
            if 64 <= pe_offset <= os.path.getsize(path) - 4:
                stream.seek(pe_offset)
                if stream.read(4) == b"PE\0\0":
                    return "pe"
    if header[:4] == b"\x7fELF" and len(header) >= 18:
        endian = "<" if header[5] == 1 else ">" if header[5] == 2 else None
        if endian:
            elf_type = struct.unpack_from(endian + "H", header, 16)[0]
            return "elf-pie" if elf_type == 3 else "elf"
    return "unknown"


def image_base(cache: str) -> int | None:
    try:
        with open(os.path.join(cache, ".rat-decomp-status.json"), encoding="utf-8") as stream:
            value = json.load(stream).get("image_base")
        if isinstance(value, str) and re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]+", value):
            return int(value, 16)
    except (OSError, ValueError, TypeError):
        pass
    return None


def _rows(cache: str):
    with open(os.path.join(cache, "_index.txt"), encoding="utf-8", errors="replace") as stream:
        for line in stream:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 2:
                continue
            try:
                address = int(parts[0], 16)
            except ValueError:
                continue
            name = parts[1]
            file_names = []
            if len(parts) >= 4:
                file_names.append(parts[3] + ".c")
            file_names.extend((f"{parts[0]}_{name}.c", name + ".c"))
            for file_name in file_names:
                if os.path.basename(file_name) != file_name:
                    continue
                path = os.path.join(cache, file_name)
                if os.path.isfile(path):
                    yield address, name, path
                    break


def resolve(binary: str, cache: str, request: str) -> tuple[str, str, str, str]:
    """Return status, cached path, Ghidra address, objdump file VMA."""
    rows = list(_rows(cache))
    for _, name, path in rows:
        if request == name or request + ".c" == os.path.basename(path):
            return "hit", path, "-", "-"
    direct = os.path.join(cache, request + ".c")
    if os.path.isfile(direct) and os.path.basename(direct) == request + ".c":
        return "hit", direct, "-", "-"

    match = ADDRESS.fullmatch(request)
    spelling = None
    from_revq = False
    if match:
        spelling, digits = match.groups()
        address = int(digits, 16)
    else:
        # F7: a non-numeric request the Ghidra index does not name (e.g. `main`
        # on a stripped PIE indexed only as FUN_<addr>).  revq may have recovered
        # the name -> angr address.  A revq address is ALWAYS angr's load-based
        # address, never a Ghidra/file address, so it must be rebased before it
        # is matched against the index and must NOT be searched unrebased: an
        # unrelated Ghidra function that happens to share the raw angr value
        # would otherwise be returned (review finding).
        revq_addr = revq_name_address(binary, request)
        if revq_addr is None:
            return "unknown", "-", "-", "-"
        address = revq_addr
        from_revq = True
    kind = binary_kind(binary)
    base = image_base(cache)
    # A revq (angr) address is only meaningful after rebasing to the index's
    # address space; do not seed the unrebased value as a candidate for it.
    candidates = [] if from_revq else [address]
    if from_revq:
        if kind == "elf-pie":
            if base is None:
                return "unknown", "-", "-", "-"  # cannot place an angr addr without the base
            candidates.append(address - ANGR_PIE_BASE + base if address >= ANGR_PIE_BASE
                              else address + base)
        else:
            # Non-PIE: angr load base == file base, so the angr address is the
            # Ghidra address directly.
            candidates.append(address)
    elif kind == "elf-pie" and base is not None and spelling != "FUN_":
        if address >= ANGR_PIE_BASE:
            candidates.append(address - ANGR_PIE_BASE + base)
        elif spelling is None:
            # A small numeric address can be an ELF VMA.  A sub_ name is an
            # angr address and should never be interpreted as a file VMA.
            candidates.append(address + base)

    for candidate in dict.fromkeys(candidates):
        for row_address, _, path in rows:
            if row_address == candidate:
                return "hit", path, "-", "-"

    # FUN_ names already denote Ghidra addresses.  Other PIE addresses need
    # the observed image base before a one-shot import can safely target them.
    if kind == "elf-pie" and spelling != "FUN_" and base is None:
        return "unknown", "-", "-", "-"
    target = candidates[-1]
    file_vma = target - base if kind == "elf-pie" and base is not None else target
    return "miss", "-", format(target, "x"), format(file_vma, "x")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: decomp_lookup.py BIN CACHE FUNC")
    print("\t".join(resolve(*sys.argv[1:])))
