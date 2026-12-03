import tempfile
import tomllib
import unittest
from pathlib import Path

from apt_repo import build_apt_repo
from deb_utils import load_config, read_deb_control, write_deb_archive
from scripts.package_deb import (
    build_control_tar_gz,
    build_data_tar_xz,
    stage_package_root,
    upstream_version_from_ubuntu,
)

ROOT = Path(__file__).resolve().parent.parent


class TestPackaging(unittest.TestCase):
    def test_config_and_sources_lock_valid(self) -> None:
        cfg = tomllib.loads((ROOT / "config.toml").read_text(encoding="utf-8"))
        lock = tomllib.loads((ROOT / "sources.lock").read_text(encoding="utf-8"))
        self.assertEqual(cfg["package"]["name"], "curl-legacy-static")
        self.assertEqual(cfg["package"]["architecture"], "amd64")
        for key in (
            "musl",
            "zlib",
            "zstd",
            "brotli",
            "openssl",
            "cares",
            "unistring",
            "idn2",
            "psl",
            "nghttp2",
            "nghttp3",
            "ngtcp2",
            "libssh2",
            "curl",
        ):
            self.assertIn(key, lock["ubuntu_sources"])
        self.assertIn("cacert", lock)
        self.assertIn("fortify_headers", lock)

    def test_upstream_version_from_ubuntu(self) -> None:
        self.assertEqual(upstream_version_from_ubuntu("8.12.1-1ubuntu2"), "8.12.1")
        self.assertEqual(upstream_version_from_ubuntu("1:8.12.1-1~deb12u1"), "8.12.1")

    def test_package_deb_end_to_end(self) -> None:
        cfg = tomllib.loads((ROOT / "config.toml").read_text(encoding="utf-8"))
        lock = tomllib.loads((ROOT / "sources.lock").read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "dist").mkdir(parents=True)
            (work / "dist" / "curl").write_bytes(b"\x7fELFdummy")
            (work / "dist" / "curl-V.txt").write_text("curl 8.12.1 (x86_64-pc-linux-gnu)\n", encoding="utf-8")

            pkg_root = stage_package_root(work, cfg, lock)
            data_xz, installed_kb, md5sums = build_data_tar_xz(pkg_root, 1)
            self.assertGreater(installed_kb, 0)
            self.assertTrue(any(rel == "usr/bin/curl" for _, rel in md5sums))
            self.assertTrue(any(rel == "usr/share/doc/curl-legacy-static/curl-V.txt" for _, rel in md5sums))

            control_gz = build_control_tar_gz(cfg, "8.12.1-1~amaxcz.20261203.0000", installed_kb, md5sums)
            deb_path = work / "dist" / "test.deb"
            write_deb_archive(deb_path, control_gz, data_xz)

            ctrl = read_deb_control(deb_path)
            self.assertEqual(ctrl["Package"], "curl-legacy-static")
            self.assertEqual(ctrl["Architecture"], "amd64")
            self.assertEqual(ctrl["Provides"], "curl")
            self.assertEqual(ctrl["Conflicts"], "curl")
            self.assertEqual(ctrl["Replaces"], "curl")

            repo_cfg = load_config(ROOT / "config.toml")
            apt_out = work / "apt_out"
            build_apt_repo(repo_cfg, [work / "dist"], apt_out)
            self.assertTrue((apt_out / "dists" / "legacy" / "Release").is_file())
            self.assertTrue((apt_out / "dists" / "legacy" / "main" / "binary-amd64" / "Packages.gz").is_file())
            index_html = (apt_out / "index.html").read_text(encoding="utf-8")
            self.assertIn("curl-legacy-static", index_html)


if __name__ == "__main__":
    unittest.main()
