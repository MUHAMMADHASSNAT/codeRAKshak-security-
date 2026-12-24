"""Safe extraction of an untrusted ZIP file.

Defends against:
- zip-slip: absolute paths, drive letters, "..", and a final check that every path stays in the target
- symlink attacks: symlink entries are refused (they are never created on disk)
- zip bombs: file count, total unpacked size, per-file compression ratio, and the real bytes
  written (ZIP headers can lie about sizes)
- Windows tricks: ':' (alternate data streams), reserved names (CON, NUL ...), trailing dots/spaces
- duplicate names, including names that differ only by case
- encrypted entries
Nested archives are written as ordinary files and never opened.
"""
from __future__ import annotations

import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

CHUNK = 64 * 1024
# A small file can compress very well by accident, so the ratio check only applies above this size.
RATIO_MIN_BYTES = 1024 * 1024
WINDOWS_RESERVED = {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {
    f"lpt{i}" for i in range(1, 10)
}


class UnsafeArchive(Exception):
    """The archive was refused. The message is safe to show to the user."""


@dataclass(frozen=True)
class Limits:
    max_files: int = 20_000
    max_unpacked_bytes: int = 200 * 1024 * 1024
    max_ratio: int = 100


@dataclass
class ExtractResult:
    file_count: int
    unpacked_bytes: int


def _safe_parts(name: str) -> list[str]:
    if "\x00" in name:
        raise UnsafeArchive("A file name contains a NUL byte.")
    norm = name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) > 1 and norm[1] == ":"):
        raise UnsafeArchive(f"Absolute path is not allowed: {name!r}")
    parts = [p for p in PurePosixPath(norm).parts if p not in ("", ".")]
    for part in parts:
        if part == "..":
            raise UnsafeArchive(f"Path with '..' is not allowed: {name!r}")
        if ":" in part:
            raise UnsafeArchive(f"':' is not allowed in file names: {name!r}")
        if part != part.rstrip(" ."):
            raise UnsafeArchive(f"File names may not end with a dot or space: {name!r}")
        if part.split(".")[0].lower() in WINDOWS_RESERVED:
            raise UnsafeArchive(f"Reserved device name is not allowed: {name!r}")
    return parts


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode)


def extract_zip(zip_path: Path, dest: Path, limits: Limits = Limits()) -> ExtractResult:
    """Extract zip_path into dest (which must not exist yet). Raises UnsafeArchive on refusal."""
    if not zipfile.is_zipfile(zip_path):
        raise UnsafeArchive("The file is not a valid ZIP archive.")
    dest.mkdir(parents=True, exist_ok=False)
    root = dest.resolve()

    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        if len(infos) > limits.max_files:
            raise UnsafeArchive(f"Too many entries ({len(infos)}); the limit is {limits.max_files}.")

        # Check every entry before writing anything.
        seen: set[str] = set()
        declared_total = 0
        plan: list[tuple[zipfile.ZipInfo, list[str]]] = []
        for info in infos:
            if info.flag_bits & 0x1:
                raise UnsafeArchive("Encrypted ZIP entries are not supported.")
            if _is_symlink(info):
                raise UnsafeArchive(f"Symbolic links are not allowed: {info.filename!r}")
            parts = _safe_parts(info.filename)
            if not parts:
                continue
            key = "/".join(parts).lower()
            if key in seen:
                raise UnsafeArchive(f"Duplicate file name: {info.filename!r}")
            seen.add(key)
            if not info.is_dir():
                declared_total += info.file_size
                if (
                    info.file_size > RATIO_MIN_BYTES
                    and info.file_size / max(info.compress_size, 1) > limits.max_ratio
                ):
                    raise UnsafeArchive(f"Suspicious compression ratio (zip bomb?): {info.filename!r}")
            plan.append((info, parts))
        if declared_total > limits.max_unpacked_bytes:
            raise UnsafeArchive("The archive is too large when unpacked.")

        # Write, counting the real bytes because headers can lie.
        written = 0
        files = 0
        for info, parts in plan:
            target = root.joinpath(*parts)
            resolved = target.resolve()
            if resolved != root and root not in resolved.parents:
                raise UnsafeArchive(f"Path escapes the target folder: {info.filename!r}")
            if info.is_dir():
                resolved.mkdir(parents=True, exist_ok=True)
                continue
            resolved.parent.mkdir(parents=True, exist_ok=True)
            file_written = 0
            with zf.open(info) as src, open(resolved, "xb") as out:
                while chunk := src.read(CHUNK):
                    file_written += len(chunk)
                    written += len(chunk)
                    if file_written > info.file_size:
                        raise UnsafeArchive(f"Entry is larger than its header says: {info.filename!r}")
                    if written > limits.max_unpacked_bytes:
                        raise UnsafeArchive("The archive is too large when unpacked.")
                    out.write(chunk)
            files += 1
    return ExtractResult(file_count=files, unpacked_bytes=written)
