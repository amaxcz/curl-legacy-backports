# Curl Legacy Backports

**Fresh kitties. Just a curl away.**

Run a modern, statically linked `curl` on legacy Linux with TLS 1.3, HTTP/2, HTTP/3 (QUIC), zstd, brotli, SFTP (`libssh2`), async DNS (`c-ares`), IDN2, and embedded Mozilla CA roots — without upgrading `OpenSSL`, `glibc`, or the underlying distribution.

The package is built from stable source package versions in the official Ubuntu 26.04 LTS (`resolute`) archives, including Ubuntu security and bug-fix patches. Exact source versions and checksums are pinned in `sources.lock`. The Mozilla CA bundle is fetched from curl.se and checked against its pinned SHA-256 checksum.

The signed APT repository is served from the `gh-pages` branch and is available over HTTP and HTTPS:

- **HTTP** — [curl-legacy-backports.dont-stop-me-now.com](http://curl-legacy-backports.dont-stop-me-now.com/) for old systems whose CA store or TLS stack cannot validate current HTTPS sites.
- **HTTPS** — [curl-legacy-backports.dont-stop-me-now.com](https://curl-legacy-backports.dont-stop-me-now.com/) for Debian 9+, Ubuntu 16.04+, and Linux Mint.

## Supported systems

Packages target `amd64` and the x86-64-v1 CPU baseline. Debian 7–11, Ubuntu 12.04–20.04, and corresponding Linux Mint releases are targets; the build and functional checks run on Ubuntu 26.04 in CI. Older distributions are compatibility targets and are not all individually tested yet.

## What you get

- **Static, portable executable:** `curl` is linked to `musl` and has no runtime dependency on the host's `glibc`, OpenSSL, or other shared libraries.
- **Old-CPU baseline:** compiled with `-march=x86-64 -mtune=generic`. The compiler does not emit AVX, AVX2, or other post-x86-64-v1 instructions as unconditional requirements, so the binary runs on older x86-64 CPUs. OpenSSL may use optimized assembly after runtime CPU feature detection on newer processors.
- **Current protocols and libraries:** OpenSSL 3.5 with TLS 1.3, HTTP/2, HTTP/3 (QUIC), WebSockets, SFTP/SCP, zlib, zstd, Brotli, c-ares, libpsl, IDN support, and embedded Mozilla CA certificates with system-store fallback.
- **Drop-in package:** installs `/usr/bin/curl` and declares `Provides`, `Conflicts`, and `Replaces` for the distribution's `curl` package.
- **Hardened build:** stack protection, stack-clash protection, initialized automatic stack variables, and `fortify-headers`.

## Install from APT

The repository is signed with the shared RSA-4096 archive key. These commands download the key, check its pinned SHA-256, install it, then let APT verify the repository metadata and package hashes.

### Debian 7–8, Ubuntu 12.04–14.04, and outdated CA stores (HTTP)

```bash
TEMP_KEYRING=$(mktemp) && \
wget -qO "$TEMP_KEYRING" \
  http://curl-legacy-backports.dont-stop-me-now.com/key.gpg \
  && echo "f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02  $TEMP_KEYRING" \
    | sha256sum -c - \
  && install -m 0644 "$TEMP_KEYRING" \
    /etc/apt/trusted.gpg.d/dont-stop-me-now-archive-keyring.gpg \
  && echo "deb http://curl-legacy-backports.dont-stop-me-now.com legacy main" \
    > /etc/apt/sources.list.d/curl-legacy-backports.list \
  && apt-get update \
  && apt-get install curl-legacy-static
rm -f "$TEMP_KEYRING"
```

On older APT versions without `signed-by=`, placing the key in `trusted.gpg.d` grants it global package-signing trust. The repository's `Release` file does not expire automatically (`Valid-Until` is unset).

### Debian 9+, Ubuntu 16.04+, and Linux Mint (HTTPS)

```bash
TEMP_KEYRING=$(mktemp) && \
curl -fsSL -o "$TEMP_KEYRING" \
  https://curl-legacy-backports.dont-stop-me-now.com/key.gpg \
  && echo "f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02  $TEMP_KEYRING" \
    | sha256sum -c - \
  && install -d -m 0755 /etc/apt/keyrings \
  && install -m 0644 "$TEMP_KEYRING" \
    /etc/apt/keyrings/dont-stop-me-now-archive-keyring.gpg \
  && echo "deb [signed-by=/etc/apt/keyrings/dont-stop-me-now-archive-keyring.gpg] https://curl-legacy-backports.dont-stop-me-now.com legacy main" \
    > /etc/apt/sources.list.d/curl-legacy-backports.list \
  && apt-get update \
  && apt-get install curl-legacy-static
rm -f "$TEMP_KEYRING"
```

### Verify the archive key

- **OpenPGP fingerprint:** `8DDA A69F DE6C 2B8A 76D1 EEBC 6C97 03C9 87E8 BE47`
- **SHA-256 (`key.gpg`):** `f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02`

## Install a downloaded package

Download the latest `curl-legacy-static_*.deb` from the repository's [APT pool](http://curl-legacy-backports.dont-stop-me-now.com/pool/main/c/curl-legacy-static/) or from the GitHub Actions build artifact, then install it with:

```bash
dpkg -i curl-legacy-static_*.deb
curl --version
```

Example output after installing the package on Debian Jessie:

```text
curl 8.18.0 (x86_64-pc-linux-musl) libcurl/8.18.0 OpenSSL/3.5.5 zlib/1.3.1 brotli/1.2.0 zstd/1.5.7 c-ares/1.34.6 libidn2/2.3.8 libpsl/0.21.2 libssh2/1.11.1 nghttp2/1.68.0 ngtcp2/1.16.0 nghttp3/1.12.0
Release-Date: 2026-01-07
Protocols: dict file ftp ftps gopher gophers http https imap imaps ipfs ipns mqtt pop3 pop3s rtsp scp sftp smb smbs smtp smtps telnet tftp ws wss
Features: alt-svc AsynchDNS brotli CAcert HSTS HTTP2 HTTP3 HTTPS-proxy IDN IPv6 Largefile libz NTLM PSL SSL threadsafe TLS-SRP UnixSockets zstd
```

The package replaces the distribution's `curl` executable. Review existing package state and local modifications before installing; remove the package with `dpkg -r curl-legacy-static` to return to the distribution package.

## Build from source

Build in Ubuntu 26.04 with the dependencies listed in `.github/workflows/build-curl.yml`:

```bash
python3 scripts/resolve_sources.py --write
python3 scripts/build_static.py
python3 scripts/package_deb.py
```

The build pins and verifies upstream source versions and checksums in [sources.lock](sources.lock). GitHub Actions runs unit and package checks, installs the resulting `.deb`, checks static linkage and enabled protocols, and tests an HTTP/2 transfer.

## License

The packaging and repository tooling is licensed under the [MIT License](LICENSE). `curl` and its bundled dependencies remain under their respective licenses.

More projects: https://dont-stop-me-now.com/
