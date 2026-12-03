#!/usr/bin/env python3
"""Check Ubuntu resolute sources, fortify-headers, and curl.se CA bundle, and optionally update sources.lock."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import subprocess
import tomllib
import urllib.request
from pathlib import Path

__version__ = "2026.12.03"

ROOT = Path(__file__).resolve().parent.parent


def fetch_bytes(url: str, timeout: int = 30) -> bytes:
    """Fetch raw bytes from an HTTP(S) URL and ensure a non-empty response."""
    assert url.startswith(("http://", "https://")), f"Unsupported URL scheme: {url!r}"
    assert timeout > 0, f"timeout must be positive, got {timeout}"
    req = urllib.request.Request(url, headers={"User-Agent": "curl-legacy-backports/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
    assert data, f"Empty response body from {url}"
    return data


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of a byte buffer."""
    assert isinstance(data, (bytes, bytearray)), "data must be bytes-like"
    return hashlib.sha256(data).hexdigest()


def dpkg_gt(a: str, b: str) -> bool:
    """Return True if Debian/upstream version string `a` is strictly greater than `b`."""
    assert a and b, f"Version strings must be non-empty: a={a!r}, b={b!r}"
    res = subprocess.run(["dpkg", "--compare-versions", a, "gt", b], check=False)
    return res.returncode == 0


def resolve_ubuntu_sources_apt(suite: str, packages: list[str]) -> dict[str, dict]:
    """Query highest source versions from GPG-authenticated local apt-cache."""
    assert suite, "suite must be non-empty"
    assert packages, "packages list must be non-empty"
    best: dict[str, dict] = {}
    for pkg in packages:
        assert pkg, "package name must be non-empty"
        out = subprocess.run(
            ["apt-cache", "showsrc", pkg],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        for block in out.split("\n\n"):
            vm = re.search(r"^Version:\s*(\S+)\s*$", block, re.M)
            if not vm:
                continue
            ver = vm.group(1)
            if pkg not in best or dpkg_gt(ver, best[pkg]["version"]):
                best[pkg] = {
                    "package": pkg,
                    "version": ver,
                    "pocket": suite,
                }
    missing = set(packages) - set(best.keys())
    if missing:
        raise RuntimeError(f"Missing Ubuntu source packages in apt-cache: {sorted(missing)}")
    return best


def resolve_ubuntu_sources(suite: str, packages: list[str]) -> dict[str, dict]:
    """Fetch Ubuntu Sources.gz indices over HTTP and pick the highest version per package."""
    assert suite, "suite must be non-empty"
    assert packages, "packages list must be non-empty"
    pockets = [
        ("http://security.ubuntu.com/ubuntu", f"{suite}-security", "main"),
        ("http://security.ubuntu.com/ubuntu", f"{suite}-security", "universe"),
        ("http://archive.ubuntu.com/ubuntu", f"{suite}-updates", "main"),
        ("http://archive.ubuntu.com/ubuntu", f"{suite}-updates", "universe"),
        ("http://archive.ubuntu.com/ubuntu", suite, "main"),
        ("http://archive.ubuntu.com/ubuntu", suite, "universe"),
    ]
    wanted = set(packages)
    best: dict[str, dict] = {}
    for mirror, sname, comp in pockets:
        url = f"{mirror}/dists/{sname}/{comp}/source/Sources.gz"
        try:
            data = gzip.decompress(fetch_bytes(url, timeout=30)).decode("utf-8", "replace")
        except Exception:
            continue
        for block in data.split("\n\n"):
            pm = re.search(r"^Package:\s*(\S+)\s*$", block, re.M)
            if not pm or pm.group(1) not in wanted:
                continue
            pkg = pm.group(1)
            vm = re.search(r"^Version:\s*(\S+)\s*$", block, re.M)
            if not vm:
                continue
            ver = vm.group(1)
            if pkg not in best or dpkg_gt(ver, best[pkg]["version"]):
                best[pkg] = {
                    "package": pkg,
                    "version": ver,
                    "pocket": f"{sname}/{comp}",
                }
    missing = wanted - set(best.keys())
    if missing:
        raise RuntimeError(f"Missing Ubuntu source packages in {suite}: {sorted(missing)}")
    return best


def resolve_github_module(repo: str) -> dict:
    """Resolve the highest semver release tag for a GitHub repo and hash its tarball."""
    assert "/" in repo, f"Expected owner/repo format, got {repo!r}"
    tags = json.loads(fetch_bytes(f"https://api.github.com/repos/{repo}/tags?per_page=30").decode("utf-8"))
    assert isinstance(tags, list), f"Unexpected GitHub tags payload for {repo}"
    semver_tags = []
    for t in tags:
        name = t["name"]
        m = re.match(r"^v?(\d+)\.(\d+)(?:\.(\d+))?$", name)
        if m:
            semver_tags.append(((int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)), name))
    if not semver_tags:
        raise RuntimeError(f"No release semver tags found for {repo}")
    semver_tags.sort(reverse=True)
    tag = semver_tags[0][1]
    url = f"https://github.com/{repo}/archive/refs/tags/{tag}.tar.gz"
    sha = sha256_bytes(fetch_bytes(url, timeout=60))
    assert len(sha) == 64, f"Unexpected SHA-256 length: {sha!r}"
    return {"version": tag, "url": url, "sha256": sha}


def resolve_cacert(url: str) -> dict:
    """Download curl.se Mozilla CA bundle, verify expected SHA-256 from .sha256, and extract release date."""
    pem_bytes = fetch_bytes(url, timeout=60)
    sha_text = fetch_bytes(f"{url}.sha256", timeout=30).decode("utf-8", "replace").strip()
    expected_sha = sha_text.split()[0].lower()
    actual_sha = sha256_bytes(pem_bytes)
    if len(expected_sha) != 64 or actual_sha != expected_sha:
        raise RuntimeError(f"cacert.pem SHA-256 mismatch: got {actual_sha}, expected {expected_sha}")
    pem_text = pem_bytes.decode("utf-8", "replace")
    m = re.search(r"Certificate data from Mozilla as of:\s*(.+)", pem_text)
    version = m.group(1).strip() if m else actual_sha[:12]
    return {"version": version, "url": url, "sha256": actual_sha}


def format_sources_lock(lock: dict) -> str:
    """Serialize resolved source metadata into the deterministic sources.lock TOML format."""
    for required in ("container", "ubuntu_sources"):
        assert required in lock, f"Missing required section {required!r} in lock data"
    lines = [
        "# Pinned source versions and verification metadata.",
        "# Updated via `python3 scripts/resolve_sources.py --write`; regular builds strictly verify against this lockfile.",
        "",
        "[container]",
        f'image = "{lock["container"]["image"]}"',
        f'suite = "{lock["container"]["suite"]}"',
    ]
    for name, info in lock["ubuntu_sources"].items():
        lines += [
            "",
            f"[ubuntu_sources.{name}]",
            f'package = "{info["package"]}"',
            f'version = "{info["version"]}"',
            f'pocket = "{info["pocket"]}"',
        ]
    if "fortify_headers" in lock:
        fh = lock["fortify_headers"]
        lines += [
            "",
            "[fortify_headers]",
            f'version = "{fh["version"]}"',
            f'url = "{fh["url"]}"',
            f'sha256 = "{fh["sha256"]}"',
        ]
    if "cacert" in lock:
        ca = lock["cacert"]
        lines += [
            "",
            "[cacert]",
            f'version = "{ca["version"]}"',
            f'url = "{ca["url"]}"',
            f'sha256 = "{ca["sha256"]}"',
        ]
    return "\n".join(lines) + "\n"


def main() -> int:
    """CLI entrypoint: resolve Ubuntu resolute sources, fortify-headers, and cacert.pem."""
    parser = argparse.ArgumentParser(description="Resolve latest Ubuntu resolute sources, fortify-headers, and cacert.")
    parser.add_argument("--write", action="store_true", help="Write updates back to sources.lock")
    parser.add_argument("--use-apt", action="store_true", help="Read Ubuntu versions from GPG-authenticated apt-cache")
    args = parser.parse_args()

    lock_path = ROOT / "sources.lock"
    if not lock_path.is_file():
        raise FileNotFoundError(f"Missing sources.lock at {lock_path}")
    old_lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    suite = old_lock["container"]["suite"]
    assert suite, "container.suite in sources.lock must be non-empty"

    ubuntu_pkgs = [v["package"] for v in old_lock["ubuntu_sources"].values()]
    resolved_ubuntu = (
        resolve_ubuntu_sources_apt(suite, ubuntu_pkgs)
        if args.use_apt
        else resolve_ubuntu_sources(suite, ubuntu_pkgs)
    )

    new_ubuntu = {}
    for name, old_info in old_lock["ubuntu_sources"].items():
        candidate = resolved_ubuntu[old_info["package"]]
        if old_info["version"] != "0" and dpkg_gt(old_info["version"], candidate["version"]):
            raise RuntimeError(
                f"Refusing downgrade for ubuntu.{name}: {old_info['version']} -> {candidate['version']}"
            )
        if candidate["version"] == old_info["version"] and args.use_apt:
            candidate = dict(candidate, pocket=old_info["pocket"])
        new_ubuntu[name] = candidate

    new_fortify = resolve_github_module("jvoisin/fortify-headers") if "fortify_headers" in old_lock else None
    new_cacert = resolve_cacert(old_lock["cacert"]["url"]) if "cacert" in old_lock else None

    new_lock = {
        "container": old_lock["container"],
        "ubuntu_sources": new_ubuntu,
    }
    if new_fortify:
        new_lock["fortify_headers"] = new_fortify
    if new_cacert:
        new_lock["cacert"] = new_cacert

    rendered = format_sources_lock(new_lock)
    changed = rendered != lock_path.read_text(encoding="utf-8")
    if changed:
        print("Updates detected in sources.lock:")
        for name in new_ubuntu:
            ov = old_lock["ubuntu_sources"][name]["version"]
            nv = new_ubuntu[name]["version"]
            if ov != nv:
                print(f"  ubuntu.{name}: {ov} -> {nv}")
        if new_fortify and old_lock.get("fortify_headers", {}).get("version") != new_fortify["version"]:
            print(f"  fortify_headers: {old_lock['fortify_headers']['version']} -> {new_fortify['version']}")
        if new_cacert and old_lock.get("cacert", {}).get("sha256") != new_cacert["sha256"]:
            print(f"  cacert: {old_lock['cacert']['version']} -> {new_cacert['version']}")
        if args.write:
            lock_path.write_text(rendered, encoding="utf-8")
            print("Updated sources.lock")
    else:
        print("sources.lock is already up to date.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
