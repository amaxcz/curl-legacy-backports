#!/usr/bin/env python3
"""Build a fully static amd64 curl binary against musl, OpenSSL, HTTP/2, HTTP/3, zstd, brotli, c-ares, libpsl, libidn2, and libssh2.

All sources, versions, and hashes are read from sources.lock and config.toml.
Ubuntu source packages are extracted via `dpkg-source -x` (applying all Debian/Ubuntu patches).
Intended to run inside the pinned Ubuntu 26.04 (resolute) container.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import tarfile
import tomllib
import urllib.request
from pathlib import Path

__version__ = "2026.12.03"

ROOT = Path(__file__).resolve().parent.parent


def run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    """Execute a subprocess command, echo it to stdout, and raise on non-zero exit."""
    assert cmd, "Command list must be non-empty"
    if cwd is not None:
        assert cwd.is_dir(), f"Working directory does not exist: {cwd}"
    print(f"+ {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def capture(cmd: list[str], *, cwd: Path | None = None) -> str:
    """Execute a subprocess command and return its captured stdout text."""
    assert cmd, "Command list must be non-empty"
    if cwd is not None:
        assert cwd.is_dir(), f"Working directory does not exist: {cwd}"
    print(f"+ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=cwd, check=True, text=True, capture_output=True)
    return res.stdout


def sha256_file(path: Path) -> str:
    """Compute the lowercase hexadecimal SHA-256 digest of a regular file."""
    assert path.is_file(), f"Cannot hash missing file: {path}"
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download_file(url: str, dest: Path) -> None:
    """Download a file from an HTTP(S) URL to `dest` and verify it is non-empty."""
    assert url.startswith(("http://", "https://")), f"Unsupported URL scheme: {url!r}"
    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"Downloading {url} -> {dest}", flush=True)
    req = urllib.request.Request(url, headers={"User-Agent": "curl-legacy-backports/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out)
    assert dest.is_file() and dest.stat().st_size > 0, f"Downloaded file is empty: {dest}"


def fetch_ubuntu_source(pkg: str, expected_version: str, downloads_dir: Path, src_dir: Path) -> Path:
    """Download an Ubuntu source package via apt-get, verify its .dsc version, and extract it (with Ubuntu patches applied)."""
    assert pkg and expected_version, f"pkg and expected_version must be non-empty: {pkg!r}, {expected_version!r}"
    pkg_dl = downloads_dir / pkg
    pkg_dl.mkdir(parents=True, exist_ok=True)
    run(["apt-get", "source", "--download-only", f"{pkg}={expected_version}"], cwd=pkg_dl)

    dsc_files = list(pkg_dl.glob("*.dsc"))
    if len(dsc_files) != 1:
        raise RuntimeError(f"Expected 1 .dsc file for {pkg} in {pkg_dl}, found {len(dsc_files)}")
    dsc_path = dsc_files[0]
    assert dsc_path.is_file(), f"Missing .dsc file: {dsc_path}"
    dsc_text = dsc_path.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"^Version:\s*(\S+)\s*$", dsc_text, re.M)
    if not m or m.group(1) != expected_version:
        got = m.group(1) if m else "<missing>"
        raise RuntimeError(f"Version mismatch for {pkg}: got {got}, expected {expected_version}")

    target = src_dir / f"ubuntu-{pkg}"
    if target.exists():
        shutil.rmtree(target)
    run(["dpkg-source", "-x", str(dsc_path), str(target)])
    assert target.is_dir(), f"dpkg-source did not create expected directory: {target}"
    return target


def fetch_cacert(lock: dict, downloads_dir: Path) -> Path:
    """Download and SHA-256 verify the pinned curl.se Mozilla CA bundle."""
    ca = lock["cacert"]
    dest = downloads_dir / "cacert.pem"
    if not dest.exists():
        download_file(ca["url"], dest)
    actual_sha = sha256_file(dest)
    expected_sha = ca["sha256"].lower()
    if expected_sha and actual_sha != expected_sha:
        raise RuntimeError(f"SHA-256 mismatch for cacert.pem: got {actual_sha}, expected {expected_sha}")
    print(f"Verified SHA-256 for cacert.pem: {actual_sha}", flush=True)
    return dest


def verify_static_elf(binary: Path) -> None:
    """Assert that `binary` is a statically linked ELF without PT_INTERP, NEEDED libs, or executable stack."""
    assert binary.is_file(), f"Missing ELF binary to verify: {binary}"
    phdrs = capture(["readelf", "-lW", str(binary)])
    if "INTERP" in phdrs:
        raise RuntimeError(f"Binary {binary} has PT_INTERP (not static)")
    stack_lines = [line for line in phdrs.splitlines() if "GNU_STACK" in line]
    if not stack_lines or any("RWE" in line for line in stack_lines):
        raise RuntimeError(f"Binary {binary} has executable or missing GNU_STACK: {stack_lines}")
    dyn = capture(["readelf", "-dW", str(binary)])
    for line in dyn.splitlines():
        if "(NEEDED)" in line:
            raise RuntimeError(f"Binary {binary} has dynamic dependency: {line}")
    print(f"Verified static ELF (no PT_INTERP, no NEEDED, NX GNU_STACK): {binary}", flush=True)


def sysroot_env(cc: Path, cflags: str, sysroot: Path) -> dict[str, str]:
    """Build an isolated environment pointing compilers and pkg-config strictly at `sysroot`."""
    env = os.environ.copy()
    env["CC"] = str(cc)
    env["CFLAGS"] = cflags
    env["CPPFLAGS"] = f"-I{sysroot / 'include'}"
    env["LDFLAGS"] = f"-L{sysroot / 'lib'}"
    env["PKG_CONFIG"] = "pkg-config --static"
    env["PKG_CONFIG_LIBDIR"] = f"{sysroot / 'lib' / 'pkgconfig'}:{sysroot / 'share' / 'pkgconfig'}"
    env["PKG_CONFIG_PATH"] = ""
    return env


def copy_build_tree(src: Path, build_dir: Path, name: str) -> Path:
    """Create a fresh working copy of `src` under `build_dir / name`."""
    assert src.is_dir(), f"Missing source directory: {src}"
    bdir = build_dir / name
    if bdir.exists():
        shutil.rmtree(bdir)
    shutil.copytree(src, bdir, symlinks=True)
    return bdir


def build_musl(musl_src: Path, musl_dir: Path, build_dir: Path, cpu_flags: str, jobs: int) -> Path:
    """Build musl libc, expose Linux UAPI headers, create the musl-cc wrapper, and smoke-test static linking."""
    assert musl_src.is_dir(), f"Missing musl source directory: {musl_src}"
    assert jobs >= 1, f"jobs must be >= 1, got {jobs}"
    stamp = musl_dir / ".built"
    if not stamp.exists():
        bdir = copy_build_tree(musl_src, build_dir, "musl")
        env = os.environ.copy()
        env["CFLAGS"] = cpu_flags
        run(
            ["./configure", f"--prefix={musl_dir}", f"--syslibdir={musl_dir / 'lib'}"],
            cwd=bdir,
            env=env,
        )
        no_regen = ["ACLOCAL=true", "AUTOMAKE=true", "AUTOCONF=true", "AUTOHEADER=true", "MAKEINFO=true"]
        run(["make", f"-j{jobs}", *no_regen], cwd=bdir, env=env)
        run(["make", "install", *no_regen], cwd=bdir, env=env)
        stamp.write_text("ok\n", encoding="utf-8")
    else:
        print(f"Using cached musl in {musl_dir}", flush=True)

    specs = musl_dir / "lib" / "musl-gcc.specs"
    if not specs.exists():
        raise RuntimeError(f"Missing musl-gcc.specs at {specs}")

    musl_inc = musl_dir / "include"
    for name, target in [
        ("linux", Path("/usr/include/linux")),
        ("asm-generic", Path("/usr/include/asm-generic")),
        ("asm", Path("/usr/include/x86_64-linux-gnu/asm")),
    ]:
        link = musl_inc / name
        if target.exists() and not link.exists() and not link.is_symlink():
            link.symlink_to(target)

    wrapper = build_dir / "musl-cc"
    wrapper.write_text(f'#!/bin/sh\nexec gcc -specs "{specs}" "$@"\n', encoding="utf-8")
    wrapper.chmod(0o755)

    hello_c = build_dir / "hello.c"
    hello_bin = build_dir / "hello"
    hello_c.write_text('#include <stdio.h>\nint main(void){puts("musl-ok");return 0;}\n', encoding="utf-8")
    run([str(wrapper), "-static", *cpu_flags.split(), str(hello_c), "-o", str(hello_bin)])
    verify_static_elf(hello_bin)
    out = capture([str(hello_bin)]).strip()
    if out != "musl-ok":
        raise RuntimeError(f"Unexpected musl hello output: {out!r}")
    return wrapper


def install_fortify_headers(
    lock: dict,
    downloads_dir: Path,
    src_dir: Path,
    sysroot: Path,
    build_dir: Path,
    cc: Path,
    cpu_flags: str,
) -> Path:
    """Download, verify, install fortify-headers into sysroot, and verify runtime overflow trapping."""
    assert cc.is_file(), f"Missing musl compiler wrapper: {cc}"
    fh = lock["fortify_headers"]
    tarball = downloads_dir / f"fortify-headers-{fh['version']}.tar.gz"
    if not tarball.exists():
        download_file(fh["url"], tarball)
    actual_sha = sha256_file(tarball)
    expected_sha = fh["sha256"].lower()
    if actual_sha != expected_sha:
        raise RuntimeError(f"SHA-256 mismatch for {tarball.name}: got {actual_sha}, expected {expected_sha}")
    print(f"Verified SHA-256 for fortify-headers: {actual_sha}", flush=True)

    target = src_dir / "fortify-headers"
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tarball, "r:gz") as tf:
        tf.extractall(target, filter="data")
    subdirs = [p for p in target.iterdir() if p.is_dir()]
    if len(subdirs) != 1:
        raise RuntimeError(f"Expected single root directory in {tarball.name}, found {len(subdirs)}")
    inc_src = subdirs[0] / "include"
    assert inc_src.is_dir(), f"Missing include directory in fortify-headers: {inc_src}"

    fortify_inc = sysroot / "include" / "fortify"
    if fortify_inc.exists():
        shutil.rmtree(fortify_inc)
    shutil.copytree(inc_src, fortify_inc)

    test_c = build_dir / "fortify_test.c"
    test_bin = build_dir / "fortify_test"
    test_c.write_text(
        "#include <string.h>\n"
        "int main(int argc, char **argv) {\n"
        "    char dst[4];\n"
        "    volatile int n = argc + 7;\n"
        '    memcpy(dst, "0123456789abcdef", (size_t)n);\n'
        "    return dst[0];\n"
        "}\n",
        encoding="utf-8",
    )
    run(
        [
            str(cc),
            "-static",
            *cpu_flags.split(),
            "-isystem",
            str(fortify_inc),
            "-D_FORTIFY_SOURCE=2",
            str(test_c),
            "-o",
            str(test_bin),
        ]
    )
    proc = subprocess.run([str(test_bin)], capture_output=True, check=False)
    if proc.returncode == 0:
        raise RuntimeError("fortify-headers negative test did not trap on out-of-bounds memcpy")
    print(f"Verified fortify-headers runtime trap (exit code {proc.returncode})", flush=True)
    return fortify_inc


def build_zlib(src: Path, sysroot: Path, build_dir: Path, cc: Path, cflags: str, jobs: int) -> None:
    bdir = copy_build_tree(src, build_dir, "zlib")
    ssh2_pc = sysroot / "lib" / "pkgconfig" / "libssh2.pc"
    if ssh2_pc.is_file():
        pc_txt = ssh2_pc.read_text(encoding="utf-8")
        pc_txt = pc_txt.replace(" -lgpg-error", "").replace(" -lgcrypt", "")
        ssh2_pc.write_text(pc_txt, encoding="utf-8")

    env = sysroot_env(cc, cflags, sysroot)
    run(["./configure", "--static", f"--prefix={sysroot}"], cwd=bdir, env=env)
    run(["make", f"-j{jobs}"], cwd=bdir, env=env)
    run(["make", "install"], cwd=bdir, env=env)
    assert (sysroot / "lib" / "libz.a").is_file(), "zlib install did not produce libz.a"


def build_cmake_static(
    name: str,
    src: Path,
    sysroot: Path,
    build_dir: Path,
    cc: Path,
    cflags: str,
    jobs: int,
    *,
    source_subdir: str | None = None,
    extra_args: list[str] | None = None,
) -> None:
    bdir = copy_build_tree(src, build_dir, name)
    cmake_src = bdir / source_subdir if source_subdir else bdir
    cmake_out = bdir / "_cmake_build"
    ssh2_pc = sysroot / "lib" / "pkgconfig" / "libssh2.pc"
    if ssh2_pc.is_file():
        pc_txt = ssh2_pc.read_text(encoding="utf-8")
        pc_txt = pc_txt.replace(" -lgpg-error", "").replace(" -lgcrypt", "")
        ssh2_pc.write_text(pc_txt, encoding="utf-8")

    env = sysroot_env(cc, cflags, sysroot)
    cmd = [
        "cmake",
        "-S",
        str(cmake_src),
        "-B",
        str(cmake_out),
        "-DCMAKE_BUILD_TYPE=Release",
        f"-DCMAKE_INSTALL_PREFIX={sysroot}",
        "-DCMAKE_INSTALL_LIBDIR=lib",
        f"-DCMAKE_C_COMPILER={cc}",
        f"-DCMAKE_C_FLAGS={cflags}",
        f"-DCMAKE_PREFIX_PATH={sysroot}",
        "-DBUILD_SHARED_LIBS=OFF",
        *(extra_args or []),
    ]
    run(cmd, cwd=bdir, env=env)
    run(["cmake", "--build", str(cmake_out), f"-j{jobs}"], cwd=bdir, env=env)
    run(["cmake", "--install", str(cmake_out)], cwd=bdir, env=env)


def build_autotools_static(
    name: str,
    src: Path,
    sysroot: Path,
    build_dir: Path,
    cc: Path,
    cflags: str,
    jobs: int,
    *,
    extra_args: list[str] | None = None,
) -> None:
    bdir = copy_build_tree(src, build_dir, name)
    ssh2_pc = sysroot / "lib" / "pkgconfig" / "libssh2.pc"
    if ssh2_pc.is_file():
        pc_txt = ssh2_pc.read_text(encoding="utf-8")
        pc_txt = pc_txt.replace(" -lgpg-error", "").replace(" -lgcrypt", "")
        ssh2_pc.write_text(pc_txt, encoding="utf-8")

    env = sysroot_env(cc, cflags, sysroot)
    if not (bdir / "configure").is_file():
        rules = bdir / "debian" / "rules"
        if rules.is_file() and "gnulib-dpkg.mk" in rules.read_text(encoding="utf-8", errors="replace"):
            run(["make", "-f", "debian/rules", "gen"], cwd=bdir, env=env)
        elif (bdir / "autogen.sh").is_file():
            run(["./autogen.sh"], cwd=bdir, env=env)
        else:
            run(["autoreconf", "-fi"], cwd=bdir, env=env)
    run(
        [
            "./configure",
            f"--prefix={sysroot}",
            f"--libdir={sysroot / 'lib'}",
            "--disable-shared",
            "--enable-static",
            *(extra_args or []),
        ],
        cwd=bdir,
        env=env,
    )
    no_regen = ["ACLOCAL=true", "AUTOMAKE=true", "AUTOCONF=true", "AUTOHEADER=true", "MAKEINFO=true"]
    run(["make", f"-j{jobs}", *no_regen], cwd=bdir, env=env)
    run(["make", "install", *no_regen], cwd=bdir, env=env)


def build_openssl(src: Path, sysroot: Path, build_dir: Path, cc: Path, cpu_flags: str, jobs: int) -> None:
    bdir = copy_build_tree(src, build_dir, "openssl")
    env = sysroot_env(cc, cpu_flags, sysroot)
    run(
        [
            "./Configure",
            "linux-x86_64",
            "no-shared",
            "no-module",
            "no-dso",
            "no-tests",
            f"--prefix={sysroot}",
            "--libdir=lib",
            "--openssldir=/etc/ssl",
            *cpu_flags.split(),
        ],
        cwd=bdir,
        env=env,
    )
    run(["make", f"-j{jobs}"], cwd=bdir, env=env)
    run(["make", "install_sw"], cwd=bdir, env=env)
    assert (sysroot / "lib" / "libssl.a").is_file(), "openssl install did not produce libssl.a"
    assert (sysroot / "lib" / "libcrypto.a").is_file(), "openssl install did not produce libcrypto.a"


def build_libpsl(src: Path, sysroot: Path, build_dir: Path, cc: Path, cflags: str, jobs: int) -> None:
    bdir = copy_build_tree(src, build_dir, "libpsl")
    ssh2_pc = sysroot / "lib" / "pkgconfig" / "libssh2.pc"
    if ssh2_pc.is_file():
        pc_txt = ssh2_pc.read_text(encoding="utf-8")
        pc_txt = pc_txt.replace(" -lgpg-error", "").replace(" -lgcrypt", "")
        ssh2_pc.write_text(pc_txt, encoding="utf-8")

    env = sysroot_env(cc, cflags, sysroot)
    if (bdir / "configure").is_file():
        run(
            [
                "./configure",
                f"--prefix={sysroot}",
                f"--libdir={sysroot / 'lib'}",
                "--disable-shared",
                "--enable-static",
                "--enable-runtime=libidn2",
                "--enable-builtin",
            ],
            cwd=bdir,
            env=env,
        )
        no_regen = ["ACLOCAL=true", "AUTOMAKE=true", "AUTOCONF=true", "AUTOHEADER=true", "MAKEINFO=true"]
        run(["make", f"-j{jobs}", *no_regen], cwd=bdir, env=env)
        run(["make", "install", *no_regen], cwd=bdir, env=env)
    else:
        psl_dat = bdir / "list" / "public_suffix_list.dat"
        if not psl_dat.is_file() and Path("/usr/share/publicsuffix/public_suffix_list.dat").is_file():
            psl_dat.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2("/usr/share/publicsuffix/public_suffix_list.dat", psl_dat)
        build_dir_m = bdir / "_meson_build"
        run(
            [
                "meson",
                "setup",
                str(build_dir_m),
                f"--prefix={sysroot}",
                "--libdir=lib",
                "--default-library=static",
                "-Druntime=libidn2",
                "-Dbuiltin=true",
            ],
            cwd=bdir,
            env=env,
        )
        run(["meson", "compile", "-C", str(build_dir_m), f"-j{jobs}"], cwd=bdir, env=env)
        run(["meson", "install", "-C", str(build_dir_m)], cwd=bdir, env=env)


def build_curl(
    curl_src: Path,
    cacert_pem: Path,
    sysroot: Path,
    build_dir: Path,
    cc: Path,
    cfg: dict,
    jobs: int,
) -> Path:
    """Configure and compile static curl against musl and all sysroot libraries."""
    bdir = copy_build_tree(curl_src, build_dir, "curl")
    cpu_flags = cfg["build"]["cpu_flags"]
    fortify_inc = sysroot / "include" / "fortify"
    cflags = f"{cpu_flags} -isystem {fortify_inc} -D_FORTIFY_SOURCE=2"

    ssh2_pc = sysroot / "lib" / "pkgconfig" / "libssh2.pc"
    if ssh2_pc.is_file():
        pc_txt = ssh2_pc.read_text(encoding="utf-8")
        pc_txt = pc_txt.replace(" -lgpg-error", "").replace(" -lgcrypt", "")
        ssh2_pc.write_text(pc_txt, encoding="utf-8")

    env = sysroot_env(cc, cflags, sysroot)
    env["LDFLAGS"] = f"-static -Wl,-z,noexecstack -L{sysroot / 'lib'}"
    env["LIBS"] = "-lidn2 -lunistring"
    if not (bdir / "configure").is_file():
        run(["autoreconf", "-fi"], cwd=bdir, env=env)

    configure_args = [
        "./configure",
        "--prefix=/usr",
        "--disable-shared",
        "--enable-static",
        "--disable-ldap",
        "--disable-ldaps",
        "--enable-websockets",
        "--with-openssl",
        "--with-zlib",
        "--with-zstd",
        "--with-brotli",
        "--with-nghttp2",
        "--with-nghttp3",
        "--with-ngtcp2",
        "--enable-ares",
        "--with-libidn2",
        "--with-libpsl",
        "--with-libssh2",
        f"--with-ca-embed={cacert_pem}",
        "--with-ca-fallback",
    ]
    try:
        run(configure_args, cwd=bdir, env=env)
    except subprocess.CalledProcessError:
        cfg_log = bdir / "config.log"
        if cfg_log.is_file():
            lines = cfg_log.read_text(encoding="utf-8", errors="replace").splitlines()
            for i, line in enumerate(lines):
                if "libssh2_agent_get_identity_path" in line or "nghttp2_session_get_stream_local_window_size" in line:
                    print("\n".join(lines[max(0, i - 2) : min(len(lines), i + 25)]), flush=True)
        raise
    run(
        [
            "make",
            f"-j{jobs}",
            "ACLOCAL=true",
            "AUTOMAKE=true",
            "AUTOCONF=true",
            "AUTOHEADER=true",
            "MAKEINFO=true",
            f"LDFLAGS=-static -all-static -Wl,-z,noexecstack -L{sysroot / 'lib'}",
        ],
        cwd=bdir,
        env=env,
    )

    curl_bin = bdir / "src" / "curl"
    verify_static_elf(curl_bin)
    return curl_bin


def main() -> int:
    """CLI entrypoint: verify sources, build musl/sysroot/curl, strip binary, and save curl -V."""
    parser = argparse.ArgumentParser(description="Build static musl+OpenSSL+HTTP2/3+zstd+brotli+c-ares+psl+idn2+ssh2 curl binary.")
    parser.add_argument("--work-dir", type=Path, default=ROOT / "work")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    parser.add_argument("--skip-apt-update", action="store_true")
    args = parser.parse_args()
    assert args.jobs >= 1, f"--jobs must be >= 1, got {args.jobs}"

    cfg_path = ROOT / "config.toml"
    lock_path = ROOT / "sources.lock"
    if not cfg_path.is_file() or not lock_path.is_file():
        raise FileNotFoundError(f"Missing config.toml or sources.lock in {ROOT}")
    cfg = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))

    work = args.work_dir.resolve()
    downloads = work / "downloads"
    src = work / "src"
    build = work / "build"
    musl_dir = work / "musl"
    sysroot = work / "sysroot"
    dist = work / "dist"
    for d in (downloads, src, build, musl_dir, sysroot, dist):
        d.mkdir(parents=True, exist_ok=True)

    if not args.skip_apt_update:
        run(["apt-get", "update"])

    cacert_pem = fetch_cacert(lock, downloads)
    ubuntu_srcs: dict[str, Path] = {}
    for name, info in lock["ubuntu_sources"].items():
        ubuntu_srcs[name] = fetch_ubuntu_source(info["package"], info["version"], downloads, src)

    cpu_flags = cfg["build"]["cpu_flags"]
    cc = build_musl(ubuntu_srcs["musl"], musl_dir, build, cpu_flags, args.jobs)
    sysroot_stamp = sysroot / ".built"
    if not sysroot_stamp.exists() or not (sysroot / ".stamps" / "idn2_ubuntu.ok").exists():
        stamps = sysroot / ".stamps"
        stamps.mkdir(parents=True, exist_ok=True)
        fortify_inc = install_fortify_headers(lock, downloads, src, sysroot, build, cc, cpu_flags)
        lib_cflags = f"{cpu_flags} -isystem {fortify_inc} -D_FORTIFY_SOURCE=2"

        def build_step(step_name: str, fn) -> None:
            s = stamps / f"{step_name}.ok"
            if s.exists():
                print(f"Using cached {step_name} in {sysroot}", flush=True)
                return
            fn()
            s.write_text("ok\n", encoding="utf-8")

        build_step("zlib", lambda: build_zlib(ubuntu_srcs["zlib"], sysroot, build, cc, lib_cflags, args.jobs))
        build_step(
            "zstd",
            lambda: build_cmake_static(
                "zstd",
                ubuntu_srcs["zstd"],
                sysroot,
                build,
                cc,
                lib_cflags,
                args.jobs,
                source_subdir="build/cmake",
                extra_args=["-DZSTD_BUILD_SHARED=OFF", "-DZSTD_BUILD_STATIC=ON", "-DZSTD_BUILD_PROGRAMS=OFF", "-DZSTD_BUILD_TESTS=OFF"],
            ),
        )
        build_step(
            "brotli",
            lambda: build_cmake_static(
                "brotli",
                ubuntu_srcs["brotli"],
                sysroot,
                build,
                cc,
                lib_cflags,
                args.jobs,
                extra_args=["-DBROTLI_DISABLE_TESTS=ON"],
            ),
        )
        build_step("openssl", lambda: build_openssl(ubuntu_srcs["openssl"], sysroot, build, cc, lib_cflags, args.jobs))
        build_step(
            "cares",
            lambda: build_cmake_static(
                "cares",
                ubuntu_srcs["cares"],
                sysroot,
                build,
                cc,
                lib_cflags,
                args.jobs,
                extra_args=["-DCARES_STATIC=ON", "-DCARES_SHARED=OFF", "-DCARES_BUILD_TOOLS=OFF", "-DCARES_BUILD_TESTS=OFF"],
            ),
        )
        build_step("unistring", lambda: build_autotools_static("unistring", ubuntu_srcs["unistring"], sysroot, build, cc, lib_cflags, args.jobs))
        build_step(
            "idn2_ubuntu",
            lambda: build_autotools_static(
                "idn2",
                ubuntu_srcs["idn2"],
                sysroot,
                build,
                cc,
                lib_cflags,
                args.jobs,
                extra_args=[f"--with-libunistring-prefix={sysroot}", "--disable-doc"],
            ),
        )
        build_step("psl", lambda: build_libpsl(ubuntu_srcs["psl"], sysroot, build, cc, lib_cflags, args.jobs))
        build_step(
            "nghttp2",
            lambda: build_autotools_static(
                "nghttp2",
                ubuntu_srcs["nghttp2"],
                sysroot,
                build,
                cc,
                lib_cflags,
                args.jobs,
                extra_args=["--enable-lib-only", "--disable-examples", "--disable-python-bindings"],
            ),
        )
        build_step(
            "nghttp3",
            lambda: build_autotools_static(
                "nghttp3",
                ubuntu_srcs["nghttp3"],
                sysroot,
                build,
                cc,
                lib_cflags,
                args.jobs,
                extra_args=["--enable-lib-only"],
            ),
        )
        build_step(
            "ngtcp2",
            lambda: build_autotools_static(
                "ngtcp2",
                ubuntu_srcs["ngtcp2"],
                sysroot,
                build,
                cc,
                lib_cflags,
                args.jobs,
                extra_args=["--enable-lib-only", f"--with-openssl={sysroot}"],
            ),
        )
        build_step(
            "libssh2",
            lambda: build_cmake_static(
                "libssh2",
                ubuntu_srcs["libssh2"],
                sysroot,
                build,
                cc,
                lib_cflags,
                args.jobs,
                extra_args=[
                    "-DBUILD_EXAMPLES=OFF",
                    "-DBUILD_TESTING=OFF",
                    "-DCRYPTO_BACKEND=OpenSSL",
                    f"-DOPENSSL_ROOT_DIR={sysroot}",
                    "-DENABLE_ZLIB_COMPRESSION=ON",
                ],
            ),
        )
        sysroot_stamp.write_text("ok\n", encoding="utf-8")
    else:
        print(f"Using cached sysroot in {sysroot}", flush=True)

    curl_bin = build_curl(ubuntu_srcs["curl"], cacert_pem, sysroot, build, cc, cfg, args.jobs)

    out_bin = dist / "curl"
    shutil.copy2(curl_bin, out_bin)
    run(["strip", "--strip-unneeded", str(out_bin)])
    verify_static_elf(out_bin)

    curl_v = subprocess.run([str(out_bin), "-V"], text=True, capture_output=True, check=True)
    (dist / "curl-V.txt").write_text(curl_v.stdout + curl_v.stderr, encoding="utf-8")
    print((dist / "curl-V.txt").read_text(encoding="utf-8"), flush=True)

    changelog_path = ubuntu_srcs["curl"] / "debian" / "changelog"
    if changelog_path.is_file():
        ch_lines = changelog_path.read_text(encoding="utf-8", errors="replace").splitlines()
        entry: list[str] = []
        for idx, line in enumerate(ch_lines):
            if idx > 0 and re.match(r"^[a-z0-9][a-z0-9+.-]*\s+\([^)]+\)\s+\S+;\s+urgency=", line):
                break
            entry.append(line)
        (dist / "debian-changelog.txt").write_text("\n".join(entry).strip() + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
