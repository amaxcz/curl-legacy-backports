#!/usr/bin/env python3
"""Package the static curl binary into a legacy-compatible .deb replacing system curl."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import lzma
import os
import re
import shutil
import sys
import tarfile
import tomllib
from pathlib import Path

__version__ = "2026.12.03"

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from deb_utils import write_deb_archive  # noqa: E402


def upstream_version_from_ubuntu(ubuntu_ver: str) -> str:
    """Extract upstream version from a Debian/Ubuntu source version (e.g. '8.12.1-1ubuntu2' -> '8.12.1')."""
    assert ubuntu_ver, "ubuntu_ver must be non-empty"
    no_epoch = ubuntu_ver.split(":", 1)[-1]
    return re.split(r"[-+~]", no_epoch, maxsplit=1)[0] if "-" in no_epoch else no_epoch


def stage_package_root(work_dir: Path, cfg: dict, lock: dict) -> Path:
    """Stage `/usr/bin/curl` and documentation into a clean package root directory."""
    pkg_name = cfg["package"]["name"]
    pkg_root = work_dir / "pkg_root"
    if pkg_root.exists():
        shutil.rmtree(pkg_root)

    bin_dir = pkg_root / "usr" / "bin"
    doc_dir = pkg_root / "usr" / "share" / "doc" / pkg_name
    bin_dir.mkdir(parents=True, exist_ok=True)
    doc_dir.mkdir(parents=True, exist_ok=True)

    curl_bin = work_dir / "dist" / "curl"
    if not curl_bin.is_file():
        raise FileNotFoundError(f"Missing built curl binary: {curl_bin}")
    dst_bin = bin_dir / "curl"
    shutil.copy2(curl_bin, dst_bin)
    dst_bin.chmod(0o755)

    curl_v = work_dir / "dist" / "curl-V.txt"
    if curl_v.is_file():
        shutil.copy2(curl_v, doc_dir / "curl-V.txt")
        (doc_dir / "curl-V.txt").chmod(0o644)

    return pkg_root


def build_data_tar_xz(pkg_root: Path, xz_preset: int) -> tuple[bytes, int, list[tuple[str, str]]]:
    """Create GNU-format `data.tar.xz` from `pkg_root` and compute Installed-Size (KiB) and md5sums."""
    assert pkg_root.is_dir(), f"Missing pkg_root directory: {pkg_root}"
    assert 0 <= xz_preset <= 9, f"xz_preset must be in 0..9, got {xz_preset}"

    tar_buf = io.BytesIO()
    total_bytes = 0
    md5sums: list[tuple[str, str]] = []

    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        root_ti = tarfile.TarInfo("./")
        root_ti.type = tarfile.DIRTYPE
        root_ti.mode = 0o755
        root_ti.uid = 0
        root_ti.gid = 0
        root_ti.uname = "root"
        root_ti.gname = "root"
        tf.addfile(root_ti)

        for cur_root, dirs, files in os.walk(pkg_root):
            dirs.sort()
            files.sort()
            cur_path = Path(cur_root)
            rel_dir = cur_path.relative_to(pkg_root)
            if str(rel_dir) != ".":
                ti = tarfile.TarInfo(f"./{rel_dir.as_posix()}/")
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                tf.addfile(ti)

            for fname in files:
                fpath = cur_path / fname
                rel_file = (rel_dir / fname).as_posix() if str(rel_dir) != "." else fname
                data = fpath.read_bytes()
                total_bytes += len(data)
                md5sums.append((hashlib.md5(data).hexdigest(), rel_file))

                ti = tarfile.TarInfo(f"./{rel_file}")
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                ti.mode = 0o755 if os.access(fpath, os.X_OK) else 0o644
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                tf.addfile(ti, io.BytesIO(data))

    xz_bytes = lzma.compress(tar_buf.getvalue(), format=lzma.FORMAT_XZ, preset=xz_preset)
    installed_kb = max(1, (total_bytes + 1023) // 1024)
    assert md5sums, "Expected at least one regular file for md5sums"
    return xz_bytes, installed_kb, md5sums


def build_control_tar_gz(
    cfg: dict,
    version: str,
    installed_kb: int,
    md5sums: list[tuple[str, str]],
) -> bytes:
    """Build GNU-format control.tar.gz containing control and md5sums."""
    assert version, "Package version must be non-empty"
    assert installed_kb >= 1, f"installed_kb must be >= 1, got {installed_kb}"
    assert md5sums, "md5sums list must be non-empty"
    pkg = cfg["package"]
    apt_cfg = cfg["apt"]

    control_text = (
        f"Package: {pkg['name']}\n"
        f"Version: {version}\n"
        f"Architecture: {pkg['architecture']}\n"
        f"Maintainer: {pkg['maintainer']}\n"
        f"Installed-Size: {installed_kb}\n"
        "Recommends: ca-certificates\n"
        "Provides: curl\n"
        "Conflicts: curl\n"
        "Replaces: curl\n"
        f"Section: {pkg['section']}\n"
        f"Priority: {pkg['priority']}\n"
        f"Homepage: {apt_cfg['homepage']}\n"
        "Description: Static Curl CLI for legacy Debian/Ubuntu\n"
        " Current Ubuntu-patched Curl statically linked against musl, OpenSSL 3.5,\n"
        " zlib, zstd, brotli, nghttp2 (HTTP/2), nghttp3 + ngtcp2 (HTTP/3),\n"
        " c-ares, libpsl, libidn2, and libssh2 (SFTP), with embedded Mozilla CA\n"
        " bundle and fallback to system CA certificates. Replaces system curl\n"
        " without upgrading glibc or OpenSSL.\n"
    )

    entries: list[tuple[str, bytes, int]] = [
        ("control", control_text.encode("utf-8"), 0o644),
        ("md5sums", ("".join(f"{digest}  {rel}\n" for digest, rel in md5sums)).encode("utf-8"), 0o644),
    ]

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        for name, data, mode in entries:
            ti = tarfile.TarInfo(f"./{name}")
            ti.type = tarfile.REGTYPE
            ti.size = len(data)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def main() -> int:
    """CLI entrypoint: stage package root, build data/control archives, and write the .deb file."""
    parser = argparse.ArgumentParser(description="Package static curl into a legacy-compatible .deb.")
    parser.add_argument("--work-dir", type=Path, default=ROOT / "work")
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--timestamp", default=None, help="UTC timestamp YYYYMMDD.HHMM")
    args = parser.parse_args()

    cfg_path = ROOT / "config.toml"
    lock_path = ROOT / "sources.lock"
    if not cfg_path.is_file() or not lock_path.is_file():
        raise FileNotFoundError(f"Missing config.toml or sources.lock in {ROOT}")
    cfg = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))

    work = args.work_dir.resolve()
    pkg_cfg = cfg["package"]
    curl_ver = upstream_version_from_ubuntu(lock["ubuntu_sources"]["curl"]["version"])
    ts = args.timestamp or datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d.%H%M")
    assert len(ts) == 13 and ts[8] == ".", f"Timestamp must match YYYYMMDD.HHMM, got {ts!r}"
    if pkg_cfg.get("append_timestamp", True):
        deb_ver = f"{curl_ver}-1~{pkg_cfg['version_suffix']}.{ts}"
    else:
        deb_ver = f"{curl_ver}-1~{pkg_cfg['version_suffix']}"

    pkg_root = stage_package_root(work, cfg, lock)
    data_xz, installed_kb, md5sums = build_data_tar_xz(pkg_root, pkg_cfg["xz_preset"])
    control_gz = build_control_tar_gz(cfg, deb_ver, installed_kb, md5sums)

    out_dir = (args.output_dir or (work / "dist")).resolve()
    deb_name = f"{pkg_cfg['name']}_{deb_ver}_{pkg_cfg['architecture']}.deb"
    deb_path = out_dir / deb_name
    write_deb_archive(deb_path, control_gz, data_xz, data_member_name="data.tar.xz")
    assert deb_path.is_file() and deb_path.stat().st_size > 0, f"Generated .deb missing or empty: {deb_path}"
    print(f"Built {deb_path} ({deb_path.stat().st_size} bytes)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
