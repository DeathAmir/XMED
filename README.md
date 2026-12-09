# XMED

XMED is a Windows-first XEDP package editor and C++ asset-package SDK built with Qt 6.

## Features

- XEDP package format with per-entry Zstandard compression and AES-256-GCM authenticated encryption.
- Unique 256-bit key per package. A package can only be opened with its matching key.
- Qt 6 desktop editor: create, open, inspect, add assets, extract, create patches and apply patches.
- Patch files contain only new or changed assets. Applying a patch merges those entries into a newly written package and atomically stages the result; unchanged asset payloads are preserved logically and are not downloaded again.
- C++ SDK for loading assets directly from a named package.

## Build on Windows

Install Visual Studio 2022 Build Tools, Qt 6 (MSVC 2022 64-bit), OpenSSL 3 and Zstandard development files. Configure CMake with the dependency prefixes:

```powershell
cmake -S . -B build -A x64 -DCMAKE_PREFIX_PATH="C:/Qt/6.8.*/msvc2022_64;C:/deps"
cmake --build build --config Release
```

The build requires Qt6 Core/Widgets, OpenSSL Crypto and Zstandard.

## Engine integration

Add `include/` to your include paths and link the `xmed` library plus Qt6 Core, OpenSSL Crypto and Zstandard.

Define a unique 64-hex-character key for each package in `xmed.h`:

```cpp
#define XEDP_KEY_ae "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#include <xmed.h>

QByteArray texture = LoadXEDP("MyModel.dds", ae);
```

The second argument is a package identifier token. It resolves to the package filename `ae` and the matching `XEDP_KEY_ae` macro. For a different package, define another key macro, for example `XEDP_KEY_world`.

For runtime-selected paths or keys, use `XEDP::load(packPath, assetPath, XEDP::keyFromHex(keyHex), &error)`.

**Security note:** a key compiled into a client executable can be extracted by a determined attacker. Use per-build/per-user key delivery or platform key protection when the content must remain confidential.

## Patch workflow

1. Keep the original `.xedp` package as the base.
2. Put the updated/new assets in a directory, retaining their relative paths.
3. Create a patch using the base package and that directory.
4. Distribute only the patch package.
5. Apply it against the exact base package using the same package key.

The patch stores changed/new assets only and carries a SHA-256 fingerprint of the exact base package. The applier rejects a mismatched base, verifies AES-GCM authentication and SHA-256 integrity, then atomically writes a merged package. Unchanged encrypted payload blocks are copied byte-for-byte; they are not recompressed or re-encrypted. The current format does not yet support deletions or byte-level binary deltas inside a compressed asset; it patches at asset granularity.

## Format

Binary signature: `XEDP`, versioned metadata, then independently compressed and authenticated asset records. Each record stores its relative path, uncompressed size, SHA-256, nonce, GCM tag and encrypted Zstandard payload.
