# Mysocks

[![GitHub version](https://badge.fury.io/gh/zhou0%2Fmysocks.svg)](https://badge.fury.io/gh/zhou0%2Fmysocks)
[![Build Status](https://travis-ci.org/zhou0/mysocks.svg?branch=master)](https://travis-ci.org/zhou0/mysocks)
[![Build status](https://ci.appveyor.com/api/projects/status/okfccad7f94s0ex7?svg=true)](https://ci.appveyor.com/project/zhou0/tinysocks)
[![Coverage Status](https://coveralls.io/repos/github/zhou0/mysocks/badge.svg?branch=master)](https://coveralls.io/github/zhou0/mysocks?branch=master)
[![Coverity Scan Build Status](https://img.shields.io/coverity/scan/12236.svg)](https://scan.coverity.com/projects/zhou0-mysocks)
[![](https://images.microbadger.com/badges/image/fgfw/mysocks.svg)](https://microbadger.com/images/fgfw/mysocks "Get your own image badge on microbadger.com")
[![](https://images.microbadger.com/badges/version/fgfw/mysocks.svg)](https://microbadger.com/images/fgfw/mysocks "Get your own version badge on microbadger.com")

A light-weight Shadowsocks client that tolerates unstable networks.

## Executables

The project builds three executables:

| Executable          | Crypto backend |
| ------------------- | -------------- |
| `ssclient`          | built-in RC4 (vendored gnulib / libmd5-rfc sources) |
| `ssclient-openssl`  | OpenSSL |
| `ssclient-wolfssl`  | wolfSSL |

## Supported platforms

Unix, Linux, Windows and macOS. Win32 binaries are provided; on other
platforms, compile from source (see [Building](#building)).

## Encryption methods

**`ssclient`** supports `rc4-md5` only.

**`ssclient-openssl`** supports the following 17 encryption methods:

| AES | Camellia | Other |
| --- | -------- | ----- |
| aes-128-cfb | camellia-128-cfb | rc4-md5 |
| aes-128-ctr | camellia-128-ofb | |
| aes-128-ofb | camellia-192-cfb | |
| aes-192-cfb | camellia-192-ofb | |
| aes-192-ctr | camellia-256-cfb | |
| aes-192-ofb | camellia-256-ofb | |
| aes-256-cfb | | |
| aes-256-ctr | | |
| aes-256-ofb | | |

**`ssclient-wolfssl`** supports the following 19 encryption methods
(including AEAD):

| AES | Camellia | AEAD | Stream ciphers |
| --- | -------- | ---- | -------------- |
| aes-128-cbc | camellia-128-cbc | chacha20-ietf-poly1305 | chacha20-ietf |
| aes-128-ccm | camellia-256-cbc | | hc-128 |
| aes-128-ctr | | | rabbit |
| aes-128-gcm | | | rc4-md5 |
| aes-192-cbc | | | |
| aes-192-ccm | | | |
| aes-192-ctr | | | |
| aes-192-gcm | | | |
| aes-256-cbc | | | |
| aes-256-ccm | | | |
| aes-256-ctr | | | |
| aes-256-gcm | | | |

AEAD method aliases (per the Shadowsocks specification):

| Alias | AEAD cipher suite |
| ----- | ----------------- |
| `aes-128-ccm` | AEAD_AES_128_CCM |
| `aes-128-gcm` | AEAD_AES_128_GCM |
| `aes-192-ccm` | AEAD_AES_192_CCM |
| `aes-192-gcm` | AEAD_AES_192_GCM |
| `aes-256-ccm` | AEAD_AES_256_CCM |
| `aes-256-gcm` | AEAD_AES_256_GCM |
| `chacha20-ietf-poly1305` | AEAD_CHACHA20_POLY1305 |

> Note: the availability of a method depends on the options the linked
> crypto library was built with. Methods the library does not provide are
> rejected at connection time instead of silently downgraded.

## Building

The project uses CMake (>= 3.11). There is no need to fetch any third-party
sources: the development packages for **libuv**, **OpenSSL** and **wolfSSL**
are located automatically and, when missing, installed through the system
package manager (`apt`, `dnf`/`yum`, `zypper`, `apk`, `pacman`, MSYS2
`pacman` or `vcpkg` - see `cmake/AutoInstallDeps.cmake`).

```sh
mkdir -p build/release
cd build/release
cmake -DCMAKE_BUILD_TYPE=Release ../..
make
make install
```

On Windows/MSVC, pass the vcpkg toolchain file so the dependencies are
installed from the `vcpkg.json` manifest during configure:

```bat
cmake -B build -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake
cmake --build build
```

Dependency auto-installation can be disabled with
`-DAUTO_INSTALL_DEPS=OFF` if the packages are provided another way.
