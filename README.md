# xcoin-crypto

`xcoin-crypto` is a standalone C cryptography library providing Xcoin
post-quantum cryptographic primitives. It includes PQClean ML-DSA-65 and
SLH-DSA-SHA2-128S implementations, plus seed derivation and Xcoin v3 address
and script generation.

## API

The complete public interface is [`include/xcoin_crypto.h`](include/xcoin_crypto.h).
Key groups:

- Seed generation, validation, and hex conversion
- Child Seed and SLH-Seed derivation
- ML-DSA-65 keypair generation and secret-to-public conversion
- SLH-DSA-SHA2-128S public-key derivation
- Xcoin v3 address and script generation
- ML-DSA signing and verification
- Explicit fixed lengths, status codes, and caller-owned output buffers

Fixed outputs use caller-provided arrays. `xcoin_crypto_secure_zero()` clears
sensitive memory. `xcoin_crypto_free()` is for interoperability allocations
returned by future/extension APIs; the current fixed-buffer API does not require
callers to free returned crypto objects.

## Build

From the `xcoin-crypto` repository root:

```sh
./scripts/build.sh
./scripts/test.sh
```

PowerShell equivalents:

```powershell
./scripts/build.ps1
./scripts/test.ps1
```

The scripts accept `--shared`/`-Shared` and `--debug`/`-BuildType Debug`.
Run `--help` or `-Help` for script options.

Direct CMake usage:

```sh
cmake -S . -B build/xcoin-crypto -DBUILD_TESTING=ON
cmake --build build/xcoin-crypto
ctest --test-dir build/xcoin-crypto --output-on-failure
cmake --install build/xcoin-crypto --prefix /desired/prefix
```

The CMake target is `xcoin_crypto`; link it and include
`<xcoin_crypto.h>`.

Platforms:

- macOS: system C runtime and `arc4random_buf`
- Linux: `getrandom` syscall
- Windows: system `bcrypt` library
- iOS and Android: use the corresponding CMake toolchain; Android follows the
  Linux random-bytes path and iOS follows the system random path

## Example

```c
#include <xcoin_crypto.h>

xcoin_crypto_mldsa_keypair keys;
uint8_t seed[32] = {0};
uint8_t index[4] = {0, 0, 0, 0};

xcoin_crypto_status status =
    xcoin_crypto_mldsa_keypair_from_index(seed, sizeof(seed),
                                          index, sizeof(index),
                                          &keys);
```

Rust, C, or Flutter FFI bindings should declare only the public C ABI in
`xcoin_crypto.h` and pass fixed-length buffers described by its constants.

The Rust wallet integration is in [`xcoin-wallet-rust`](../xcoin-wallet-rust).
It compiles this C library and exposes wallet APIs to
[`xcoin-wallet-cli`](../xcoin-wallet-cli). The CLI does not link to the C library
directly; the dependency chain is:

```text
xcoin-wallet-cli -> xcoin-wallet-rust -> xcoin-crypto
```
