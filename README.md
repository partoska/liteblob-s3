# LiteBlob S3 plugin

[![Version](https://img.shields.io/badge/version-1.0.1-blue.svg)](https://github.com/partoska/liteblob-s3/releases/tag/v1.0.1)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE.txt)
[![Build](https://github.com/partoska/liteblob-s3/actions/workflows/build.yml/badge.svg)](https://github.com/partoska/liteblob-s3/actions/workflows/build.yml)

Store [LiteBlob](https://github.com/partoska/liteblob) objects in your S3
bucket. Keep the same CLI and HTTP API, including tags, range reads, ETags
and `liteblob sync`. The plugin streams data through libcurl in bounded
memory without the AWS SDK.

## Quick start

[Install the plugin](#installation) and set `S3_ACCESS_KEY` and
`S3_SECRET_KEY` in the server's environment. Choose an existing bucket and
two unused prefixes for LiteBlob to manage. For a bucket named `photos` in
`eu-central-1`, start the server with a 64 MiB limit per object (the
LiteBlob default is 1 MiB).

```bash
liteblob serve --plugin s3 -o region=eu-central-1 --limit 64M \
               --store photos/store --meta photos/meta
```

In a second terminal, check that `liteblob info` reports the `s3` plugin,
then store a tagged build log and read it back.

```bash
liteblob info
id=$(printf 'Build passed\n' | liteblob put - -t kind=log)
liteblob get "$id"    # prints Build passed
```

For another [S3-compatible server](#servers), also give its
[`endpoint`](#usage). LiteBlob manages its own [object layout](#layout)
under the two prefixes. Other files in the bucket stay outside LiteBlob.

## Features

- **Streaming uploads and downloads.** A body smaller than `part_size`
  (8 MiB by default) goes up in one request. At that size and above, the
  plugin uploads one part at a time.
- **Atomic writes.** LiteBlob publishes each version with a single metadata
  write after the body is stored. Several servers can safely write to the
  same store when the service honours `If-None-Match` and `If-Match` on PUT
  and `If-Match` on DELETE. [Check the startup warnings](#servers).
- **Checked transfers.** Requests are signed with AWS Signature Version 4,
  payloads included, so the server rejects a body that did not arrive
  intact.
- **Reused connections and retries.** Requests share connections and TLS
  sessions. The plugin retries transient failures with backoff when safe.
  If a metadata write may have succeeded, LiteBlob checks the stored
  version before deciding what to keep.

## Installation

Download the archive for your LiteBlob executable from
[GitHub Releases](https://github.com/partoska/liteblob-s3/releases).
The release notes give the LiteBlob version used for the build.
Choose `amd64` for x64 or `arm64` for ARM64, including on Windows, and
`armhf` for 32-bit Raspberry Pi OS (ARMv6 and newer).
The universal macOS archive supports both Intel and Apple Silicon.

Check the archive against `SHA256SUMS`, then unpack it into the LiteBlob
installation prefix (the directory containing `bin`). The plugin will
then be available as `--plugin s3`.

On Ubuntu 24.04, Debian 13 and newer you can install the `.deb` package
instead. It needs the `liteblob` package and puts the plugin where that
package looks for it:

```bash
sudo apt install ./liteblob-s3_<version>_linux_amd64.deb
```

| Platform | Archive suffix | Installed library |
|---|---|---|
| Linux | `linux_amd64.tar.gz`, `linux_arm64.tar.gz`, `linux_armhf.tar.gz` | `lib/libs3-liteblob.so` |
| macOS | `darwin_universal.tar.gz` | `lib/libs3-liteblob.dylib` |
| Windows | `windows_amd64.zip`, `windows_arm64.zip` | `bin/s3-liteblob.dll` |

The Linux builds target Ubuntu 24.04 (`armhf`: Raspberry Pi OS 13) and use
the system libcurl. The macOS build requires macOS 13.3 or newer. The
Windows DLL includes libcurl and uses Windows TLS (Schannel). For a
standalone `liteblob.exe`, put `s3-liteblob.dll` next to it.

For a different location, pass `--plugin-path` with the library directory,
set `LITEBLOB_PLUGIN_PATH`, or use the full path, e.g.
`--plugin /opt/lib/libs3-liteblob.so`.

### Build from source

Build against an installed [LiteBlob](https://github.com/partoska/liteblob#installation)
that includes its headers and CMake package. You need CMake 3.20 or newer,
a C++20 compiler and libcurl 7.68 or newer. The LiteBlob CMake package
also looks for Boost headers 1.81 or newer.

```bash
# Ubuntu 24.04: sudo apt install cmake g++ libboost-dev libcurl4-openssl-dev
# macOS with Xcode command line tools: brew install cmake boost
git clone https://github.com/partoska/liteblob-s3.git
cd liteblob-s3
prefix=/usr/local    # Set this to the prefix containing bin/liteblob.
./build.sh -j 8 -- -DCMAKE_PREFIX_PATH="$prefix"
cmake --install build --prefix "$prefix"    # Use sudo if required.
```

## Usage

`--store` and `--meta` name a bucket, optionally with a key prefix:
`photos` (the whole bucket), `photos/store`, `photos/2026/store`. Bodies and
metadata may share a bucket under non-overlapping prefixes, or use two buckets.
The buckets must exist.

```bash
# Amazon S3: the endpoint follows from the region.
liteblob serve --plugin s3 -o region=eu-central-1 --limit 64M \
               --store photos/store --meta photos/meta
# For an S3-compatible service, give its endpoint.
liteblob serve --plugin s3 -o endpoint=https://s3.example.com -o region=eu-1 \
               --limit 64M --store photo-bodies --meta photo-meta
liteblob serve --config liteblob.ini
```

```ini
# liteblob.ini
[liteblob]
plugin = s3
store = photos/store
meta = photos/meta
limit = 5G

[plugin.s3]
endpoint = https://s3.example.com
region = eu-1
; keys: better in S3_ACCESS_KEY and S3_SECRET_KEY than in a file
```

| Option | Default | Meaning |
|---|---|---|
| `endpoint` | `S3_ENDPOINT`, `AWS_ENDPOINT_URL_S3`, `AWS_ENDPOINT_URL`, else `https://s3.<region>.amazonaws.com` | Server address: `https://` (or `http://` on a trusted network). |
| `region` | `S3_REGION`, `AWS_REGION`, `AWS_DEFAULT_REGION`, else `us-east-1` | Signing region. |
| `access_key`, `secret_key` | `S3_ACCESS_KEY`, `S3_SECRET_KEY` (or `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`) | Credentials. Options appear in `ps`; prefer the variables. |
| `session_token` | `S3_SESSION_TOKEN`, `AWS_SESSION_TOKEN` | For temporary credentials. |
| `addressing` | `virtual` on amazonaws.com, else `path` | `virtual` puts the bucket in the host name (`photos.s3.example.com`), `path` in the path (`s3.example.com/photos`). |
| `part_size` | `8M` | Multipart uploads start at this size (`5M` to `5G`; at most `1G` on 32-bit systems). Each upload in progress holds one part in memory. |
| `ca_file` | system | Extra CA certificates (PEM), e.g. for a self-signed server. |
| `timeout` | `10` | Connect timeout in seconds. |
| `legacy_tags` | `no` | `yes` reads tags that earlier versions of the plugin stored under the bare id (see [Layout](#layout)). |
| `retries` | `3` | How often a failed request that is safe to repeat is tried again, after 0.25, 1, 4, 16, 64 and 256 seconds. |

Each upload can have up to 10,000 parts. At the default 8 MiB per part,
that amounts to 78.125 GiB. For larger objects raise both `part_size` and
the server's `--limit` to suit. The service's own limits also apply.

The credentials need permission to list both buckets and to get, put and
delete objects under the chosen prefixes. On the body bucket they also
need permission to list and abort multipart uploads.

## Layout

```
<store bucket>/<prefix><uuid>.<version>   body
<meta bucket>/<prefix><uuid>.ini          metadata, which names the version
                                          in use
<both buckets>/<prefix>.store-id          <id>-store and <id>-meta: two halves
                                          of one store
```

A body never changes: replacing an object stores a new one, puts the metadata
(the one step that makes it current), and deletes the old one. A server that
is killed in between can leave a body that nothing uses; `liteblob gc` removes
those. Bodies stored as `<prefix><uuid>` by earlier versions keep working and
move to the new names when they are replaced.

LiteBlob refuses a store and metadata location that are not marked as the two halves of
one store, or whose contents show that they do not belong together;
`liteblob adopt` accepts them, unless they are swapped. Every store needs two
locations of its own.

Keys that are not ids are ignored, so a bucket can hold other things too.
Metadata among the bodies stops `gc` and `sync --delete`, which would take
its object for a missing one.

Earlier versions of the plugin stored the tags under the bare id
(`<prefix><uuid>`, a `[tags]` section). With `-o legacy_tags=yes` such
buckets work as they are: the plugin reads the old tags where there is no
`<uuid>.ini`, and the next tag update or replacement of an object moves them
to `<uuid>.ini` and deletes the old key. Nothing has to be converted first.
Without the option the old tags are neither read nor touched, and opening a
store warns when its first keys include some.

## Servers

The plugin targets Amazon S3 and compatible services with SigV4,
ListObjectsV2 in key order and multipart uploads. The test suite has run
against an S3 emulator in Docker (moto) and a public cloud's S3-compatible
service. Signing tests also use Amazon's published examples.

- **Conditional writes.** Several servers on one bucket rely on it honouring
  `If-None-Match: *` and `If-Match` on uploads, and `If-Match` on deletes.
  Opening a store checks them and warns when one is ignored. Without those on
  uploads, let only one `liteblob` server write to the store; without the one
  on deletes, do not delete an object while another server may replace it.
- **Cache.** Where several servers may write, a cached object costs one small
  request, which asks whether it is still the current version.
- **Incomplete multipart uploads.** When opening a store for writing, the
  plugin tries to abort its uploads older than a day on the first page of
  the upload listing. A bucket lifecycle rule can clean up any remaining
  uploads after a few days.
- **Clock.** Signatures carry the time; a clock more than 15 minutes off
  makes the server refuse every request (`RequestTimeTooSkewed`).

## Development

```bash
./build.sh -d -t -- -DCMAKE_PREFIX_PATH="$prefix"
./test.sh                  # offline tests
./test.sh -l               # everything against moto in Docker
# Also test the installed plugin.
S3_TEST_CLI="$prefix/bin/liteblob" ./test.sh -l
# With credentials and region in the environment, use dedicated test buckets.
S3_ENDPOINT=https://s3.example.com S3_TEST_STORE=test-bodies \
S3_TEST_META=test-meta ./build/liteblob_s3
```

The test script leaves a sanitizer build in `build/`. Run `./build.sh`
again before installing the plugin for a regular LiteBlob server.

Branch builds test against LiteBlob's `main` branch. For a release, set
`LITEBLOB_TAG` in the [release workflow](.github/workflows/release.yml) to
an existing LiteBlob tag and push the plugin tag `v<version>` matching
`CMakeLists.txt`. The workflow publishes the archives and `SHA256SUMS`
after all five builds pass.

The tests run the LiteBlob plugin conformance kit and plugin-specific tests
(multipart uploads, exclusive creation and replacement of multipart objects,
abandoned uploads, reopening), each under its own prefix
`lbtest-<run>-<n>/` that is deleted at the end. The offline tests cover
S3 responses, retries and published test vectors for SHA-256, HMAC and SigV4.

```
src/sigv4.*    SHA-256, HMAC-SHA256, SigV4 signing
src/xml.*      just enough XML for S3 answers
src/http.*     libcurl client: pooled connections, caller-driven streaming
               transfers, retries
src/s3_util.cpp, s3.hpp
               locations, endpoints, URLs, S3 answers
src/s3.cpp     the backend on the LiteBlob plugin SDK
test/          tests
```

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). To report a
security issue, follow [SECURITY.md](SECURITY.md).

## License

MIT; see [LICENSE.txt](LICENSE.txt). The plugin uses only the LiteBlob plugin
interface, which the
[LiteBlob Plugin Exception](https://github.com/partoska/liteblob/blob/main/LICENSE-EXCEPTION.txt)
allows under any license.

LiteBlob website: <https://lab.partoska.com/liteblob>.

Copyright (C) 2026 Fabrika Charvat s.r.o. Developed by the
[Partoska Laboratory](https://lab.partoska.com) team. Contact: ask &lt;at&gt;
partoska.com.
