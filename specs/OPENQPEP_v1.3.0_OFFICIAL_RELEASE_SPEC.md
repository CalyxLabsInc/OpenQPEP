# OpenQPEP Official Release 1.3.0 (`v1.3.0`) — Frozen Global Specification (Phase 3 Beyond-LWE & Stateless Hash-Based Crypto — `QHS-512 v2` FORS + XMSS Hypertree)

**Release Channel:** `RELEASE` (Official Public Release — Phase 3 Production Beyond-LWE & Stateless Hash-Based Cryptography)  
**Version:** `1.3.0` (`OpenQPEP/1.3.0`, PEP 440 `1.3.0`)  
**C99 ABI Version:** `OPENQPEP_ABI_VERSION = 0x00010300U` (`libopenqpep.so.1` / `libopenqpep.a` / `openqpep.pc`, `108` exported `OPENQPEP_API` symbols)  
**Publisher:** Calyx Labs Inc. (`support@calyxlabsinc.org`)  
**License:** Calyx Public Open Source Specifications v1.0 License (`CPOSLS-1.0`)

## Official Release 1.3.0 Permanent Public Baseline

- **100% Official `v1.0.x`–`v1.3.x` Interoperability & Zero Pre-Release Backwards Compatibility:** Official Release `1.3.0` maintains full Wire Format v5/v5.1, Stream v5, signature verification, `v1.0.0` `QHS-512` (`h=4`) Golden KATs, and `kdf_version: 4` key-ring interoperability with all Official Stable Public Releases (`v1.0.0`–`v1.2.9`). All pre-release Release Candidate (`-rc`: `\x89QPE\x04\x00`, `\x89QPE\x04\x01`, `kdf_version: 3`), Production Candidate (`-pc`: `\x89QPE\x03\x00`, `\x89QPE\x03\x01`, `kdf_version: 2`), Beta (`-beta`: `\x89QPE\x01\x01`, `\x01\x09`, `\x02\x00`, `kdf_version: 1`), and legacy stream (`\x89QPS\x02\x07`) artifacts are **strictly rejected** with `QPEPLegacyProtocolError`.
- **Stateless Multi-Layer FORS + `d`-Layer XMSS Hypertree (`QHS-512 v2`, `v1.3.0`):**
  - Implements FIPS 205 / SLH-DSA-class stateless hash-based signing (`calyx_qpep/hashsig/fors_hypertree.py`, unified dispatch in `QHS512HypertreeEngine`) eliminating few-time leaf-collision limits across three profiles:
    - `QHS2-H32`: `h=32` (`d=8 × h'=4`, `k=16, a=8`, $2^{32}$ FORS instances, 128-bit FORS digest, `22,820 B` sig)
    - `QHS2-H48`: `h=48` (`d=12 × h'=4`, `k=24, a=8`, $2^{48}$ FORS instances, 192-bit FORS digest, `34,212 B` sig)
    - `QHS2-H64`: `h=64` (`d=16 × h'=4`, `k=32, a=8`, $2^{64}$ FORS instances, 256-bit FORS digest, `45,604 B` sig)
  - Disjoint 4-byte `b"QH2" + profile_id` wire headers (`68 B` PK / `100 B` SK), tweakable FORS hashing (`CALYX-QHS2-FORS-*-v1.3.0|`), domain-separated per-subtree seeds (`CALYX-QHS2-SUBTREE-*-v1.3.0|`), multi-core parallel C99 4-way AVX2/portable SIMD layer TreeHash, hedged stuck-RNG resistance, `SecretBuffer` scrubbing, mandatory Verify-Before-Emit Fault-Guard (`QPEPFaultGuardError`), and 100% bit-exact Pure-Python fallback under `OPENQPEP_DISABLE_NATIVE=1`.
- **Complete Phase 2 Native C99 / SIMD Cryptographic SDK (`v1.2.0`–`v1.2.9`):**
  - Verified 10-suite comparative benchmarks (`benchmarks/benchmark_results.json`, `37.24–40.72 MiB` Peak RSS, up to `118.27x` total speedup on `CRT-RSD512` and `61.43x` on default `QLX-4096`), locked Native↔Pure-Python parity gate (`tests/test_v129_c99_parity.py`), standalone 108/108-API C99 self-test harness (`test_openqpep_c.c`, `8,033` runtime assertions) verified cleanly under `-std=c99 -Wall -Wextra -Werror -Wpedantic -fvisibility=hidden` and strict `ASan`+`LSan`+`UBSan` across Makefile, CMake+CTest, and GitHub Actions CI.
- **Complete Phase 1 Hardening Baseline (`v1.1.1`–`v1.1.9`):**
  - 9-threat active adversarial attack simulator (`openqpep audit`, `84/84` defended across FO malleability, universal multi-suite fault injection including `QHS-512 v2`, stream truncation/reorder/flags, suite/legacy downgrade, Ed448 `E[4]` small-order & X448 low-order, RFC 4648 §3.5 canonical Base64 / armor / TLV DoS, duplicate JSON keys / 2,000-level JSON depth bombs / Unicode homograph & Bidi UIDs, and Ratchet/MLS/Sphinx replay + CMT-4 + KDF OOM-bomb + 1,000:1 zip-bomb defenses) verified under BOTH Native C99 and Pure-Python paths.
  - Strict parser resource ceilings, bit-exact RFC 9106 `QPKD-Argon2id` parity + cgroup-aware ceilings, KyberSlash-immune division-free branchless lattice arithmetic (AST-guarded across Python/C99/Rust), FIPS 204-style hedged signatures & Verify-Before-Emit Fault-Guard across all 10 suites, CMT-4 `CC-512` + `CC-512-SIV`, OS `mlock`/`MADV_DONTDUMP` guard-page arenas, and permanent AST zero-broad-`except` enforcement.
- **10 Cryptographically Genuine Post-Quantum Suites:**
  - **5 Structured Module-LWE + HGC-448 Suites:** `QLX-768`, `QLX-1024`, `QLX-2048`, `QLX-4096` (default), `QLX-16384` paired with `QVS-65`..`QVS-1024`.
  - **5 Genuine Beyond-LWE Suites:** `CIF-SQI-512` (CSIDH-512 + SeaSign + `QHS-512`), `CRT-RSD512` (LRPC Rank-Metric + UOV `QMQ-512`), `CGM-8192` (Binary Goppa Patterson + `QHS-512`), `CULC-2048` (Zero-Ring Plain-LWE + Binary Goppa Patterson), and `CSP-Omega` (5-Family Beyond-LWE Citadel).
- **Hardened Stateful & Privacy Protocols:** `QPEP-Ratchet`, `QPEP-MLS`, `QPEP-AKE`, `QPEP-KT`, `QVS-Ring`, `DeniableVault`, `ThresholdKEM`, `Sphinx-PQ`, `LatticeZKProof`, `BlindSearchVault`, `LT-QR`, `TimeLockCapsule`, and `EncryptedLWWMapCRDT`.
- **5-Language Runtime Conformance:** Python Reference (`1.3.0`), C99/AVX2/NEON SDK (`libopenqpep` `1.3.0`, `include/openqpep.h`, `-Wall -Wextra -Werror -Wpedantic`, ASan+UBSan verified), Rust (`openqpep-core` `1.3.0`, `#![forbid(unsafe_code)]`), WASM SIMD128 (`@calyxlabs/openqpep-wasm` `1.3.0` + `qpep_worker.js`), and Go (`go/openqpep` `1.3.0`).
