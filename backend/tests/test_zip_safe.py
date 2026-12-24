from __future__ import annotations

import io
import stat
import zipfile

import pytest

from app.ingest.zip_safe import Limits, UnsafeArchive, extract_zip
from tests.conftest import make_zip


def write(tmp_path, data: bytes):
    p = tmp_path / "in.zip"
    p.write_bytes(data)
    return p


def test_normal_archive_extracts(tmp_path):
    z = write(tmp_path, make_zip({"app/index.php": "<?php echo 1;", "app/js/a.js": "x=1", "inner.zip": b"PK"}))
    res = extract_zip(z, tmp_path / "out")
    assert res.file_count == 3
    assert (tmp_path / "out" / "app" / "index.php").read_text() == "<?php echo 1;"
    # a nested archive is kept as an ordinary file, never opened
    assert (tmp_path / "out" / "inner.zip").read_bytes() == b"PK"


@pytest.mark.parametrize(
    "name",
    [
        "../evil.php",
        "a/../../evil.php",
        "..\\evil.php",
        "/etc/passwd",
        "\\windows\\evil.php",
        "C:/evil.php",
        "c:evil.php",
        "safe.php:hidden",
        "CON.php",
        "dir/nul",
        "trailing.php.",
        "trailing ",
    ],
)
def test_dangerous_names_refused(tmp_path, name):
    z = write(tmp_path, make_zip({name: "x"}))
    with pytest.raises(UnsafeArchive):
        extract_zip(z, tmp_path / "out")
    assert not (tmp_path / "evil.php").exists()


def test_symlink_refused(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(UnsafeArchive, match="Symbolic"):
        extract_zip(write(tmp_path, buf.getvalue()), tmp_path / "out")


def test_duplicate_names_differing_by_case_refused(tmp_path):
    z = write(tmp_path, make_zip({"a.php": "1", "A.php": "2"}))
    with pytest.raises(UnsafeArchive, match="Duplicate"):
        extract_zip(z, tmp_path / "out")


def test_too_many_files(tmp_path):
    z = write(tmp_path, make_zip({f"f{i}.js": "x" for i in range(11)}))
    with pytest.raises(UnsafeArchive, match="Too many"):
        extract_zip(z, tmp_path / "out", Limits(max_files=10))


def test_zip_bomb_ratio(tmp_path):
    z = write(tmp_path, make_zip({"bomb.txt": b"\0" * (5 * 1024 * 1024)}))
    with pytest.raises(UnsafeArchive, match="ratio"):
        extract_zip(z, tmp_path / "out")


def test_total_unpacked_size_limit(tmp_path):
    z = write(tmp_path, make_zip({"a.txt": b"a" * 3000, "b.txt": b"b" * 3000}))
    with pytest.raises(UnsafeArchive, match="too large"):
        extract_zip(z, tmp_path / "out", Limits(max_unpacked_bytes=5000))


def test_encrypted_entry_refused(tmp_path):
    data = bytearray(make_zip({"a.php": "x"}))
    # set the "encrypted" bit in the local header and in the central directory entry
    data[6] |= 0x1
    cd = data.rfind(b"PK\x01\x02")
    data[cd + 8] |= 0x1
    with pytest.raises(UnsafeArchive, match="Encrypted"):
        extract_zip(write(tmp_path, bytes(data)), tmp_path / "out")


def test_not_a_zip(tmp_path):
    with pytest.raises(UnsafeArchive, match="not a valid ZIP"):
        extract_zip(write(tmp_path, b"hello"), tmp_path / "out")
