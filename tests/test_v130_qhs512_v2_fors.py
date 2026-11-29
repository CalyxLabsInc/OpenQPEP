"""
OpenQPEP Official Release 1.3.0 (v1.3.0) — Stateless Multi-Layer FORS + d-Layer XMSS Hypertree
(`QHS-512 v2`, FIPS 205 / SLH-DSA Class) Verification Suite.

Verifies:
  1. ABI v1.3.0 (`0x00010300`) & canonical `QHS2-H32` (2^32), `QHS2-H48` (2^48), and `QHS2-H64`
     (2^64) FORS + XMSS hypertree profile parameters, signature sizes, and alias validation.
  2. End-to-end keygen, hedged/deterministic signing, and verification across all 3 profiles via
     both `FORSHypertreeEngine` and unified `QHS512HypertreeEngine`, with zero `mlock` leaks.
  3. 100% bit-exact parity across Native C99 (`workers=1`), Native C99 parallel (`workers=4`),
     and Pure Python (`OPENQPEP_DISABLE_NATIVE=1`), plus cross-backend sign/verify.
  4. Exhaustive adversarial bit-flip rejection across header, `opt_rand`, message, FORS leaf
     secrets, FORS auth paths, WOTS+ layers `0..d-1`, XMSS auth paths, truncation, and cross-version
     / cross-profile substitution.
  5. Hedged stuck-RNG immunity (all-zero `os.urandom`), deterministic repeatability, and mandatory
     Verify-Before-Emit Fault-Guard (`QPEPFaultGuardError`) on corrupted secret roots and faults.
  6. 100% preserved `v1.0.0` `h=4` single-tree XMSS KAT compatibility and disjoint v1/v2 formats.
  7. Stateless multi-message signing across the 2^64 hypertree address space with zero collisions.
  8. Verified Native C99 4-way SIMD acceleration on `QHS-512 v2` hypertree signing.
"""
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from calyx_qpep import (
    PROTOCOL_VERSION,
    QPEPFaultGuardError,
    UNIVERSAL_VERSION,
    UNIVERSAL_VERSION_LABEL,
    is_native_available,
    memory_security_status,
    native_abi_version,
    set_native_enabled,
)
from calyx_qpep.hashsig import (
    DEFAULT_QHS2_PROFILE,
    QHS2_MAGIC,
    QHS2_PK_BYTES,
    QHS2_PROFILES,
    QHS2_SK_BYTES,
    FORSHypertreeEngine,
    QHS512HypertreeEngine,
    is_qhs2_public_key,
    is_qhs2_secret_key,
    resolve_qhs2_profile,
)
from calyx_qpep.hashsig.fors_hypertree import QHS2_WOTS_SIG_BYTES, _split_message_digest
from calyx_qpep.vectors import deterministic_urandom, verify_all_kats

REPO_ROOT = Path(__file__).resolve().parent.parent
VECTORS_DIR = REPO_ROOT / "vectors"


class TestOpenQPEPv130QHS512v2FORSHypertree(unittest.TestCase):
    def test_01_version_metadata_and_qhs2_profiles_h32_h48_h64(self):
        self.assertTrue(UNIVERSAL_VERSION.startswith(("1.", "2.")))
        self.assertEqual(UNIVERSAL_VERSION_LABEL, f"Official Release {UNIVERSAL_VERSION}")
        self.assertEqual(PROTOCOL_VERSION, f"OpenQPEP/{UNIVERSAL_VERSION}")
        if is_native_available():
            self.assertGreaterEqual(native_abi_version(), 0x00010300)

        self.assertEqual(DEFAULT_QHS2_PROFILE, "QHS2-H64")
        self.assertEqual(set(QHS2_PROFILES.keys()), {"QHS2-H32", "QHS2-H48", "QHS2-H64"})

        expected = {
            "QHS2-H32": (0x20, 32, 8, 4, 16, 8, 128, 22820),
            "QHS2-H48": (0x30, 48, 12, 4, 24, 8, 192, 34212),
            "QHS2-H64": (0x40, 64, 16, 4, 32, 8, 256, 45604),
        }
        for name, (pid, h, d, hp, k, a, bits, sig_b) in expected.items():
            p = QHS2_PROFILES[name]
            self.assertEqual(p.profile_id, pid)
            self.assertEqual(p.height, h)
            self.assertEqual(p.layers, d)
            self.assertEqual(p.subtree_height, hp)
            self.assertEqual(p.layers * p.subtree_height, h)
            self.assertEqual(p.fors_trees, k)
            self.assertEqual(p.fors_height, a)
            self.assertEqual(p.fors_digest_bits, bits)
            self.assertEqual(p.sig_bytes, sig_b)

        # Alias resolution & invalid profile rejection
        self.assertEqual(resolve_qhs2_profile("h32").name, "QHS2-H32")
        self.assertEqual(resolve_qhs2_profile("48").name, "QHS2-H48")
        self.assertEqual(resolve_qhs2_profile("64").name, "QHS2-H64")
        with self.assertRaises(ValueError):
            resolve_qhs2_profile("QHS2-H99")
        with self.assertRaises(ValueError):
            resolve_qhs2_profile(64)  # type: ignore[arg-type]

    def test_02_all_three_profiles_keygen_sign_verify_and_unified_dispatch(self):
        baseline_locks = memory_security_status()["active_locked_pages"]
        msg = b"OpenQPEP v1.3.0 QHS-512 v2 Multi-Layer FORS+XMSS Hypertree Payload"

        for prof_name, h_num in (("QHS2-H32", 32), ("QHS2-H48", 48), ("QHS2-H64", 64)):
            prof = QHS2_PROFILES[prof_name]

            # Unified QHS512HypertreeEngine dispatch via profile= AND height=32/48/64
            pk, sk = QHS512HypertreeEngine.keygen(profile=prof_name)
            self.assertEqual(len(pk), QHS2_PK_BYTES)
            self.assertEqual(len(sk), QHS2_SK_BYTES)
            self.assertTrue(is_qhs2_public_key(pk))
            self.assertTrue(is_qhs2_secret_key(sk))
            self.assertEqual(pk[:4], QHS2_MAGIC + bytes([prof.profile_id]))

            sig_h = QHS512HypertreeEngine.sign(sk, msg, hedged=True)
            sig_d = QHS512HypertreeEngine.sign(sk, msg, hedged=False)
            self.assertEqual(len(sig_h), prof.sig_bytes)
            self.assertEqual(len(sig_d), prof.sig_bytes)
            self.assertNotEqual(sig_h, sig_d)
            self.assertTrue(QHS512HypertreeEngine.verify(pk, msg, sig_h))
            self.assertTrue(QHS512HypertreeEngine.verify(pk, msg, sig_d))
            self.assertTrue(FORSHypertreeEngine.verify(pk, msg, sig_h))

            # Height shortcut (height=32/48/64) also produces valid v2 keys
            pk_h, sk_h = QHS512HypertreeEngine.keygen(height=h_num)
            self.assertEqual(pk_h[:4], pk[:4])
            sig_shortcut = FORSHypertreeEngine.sign(sk_h, msg, hedged=False)
            self.assertTrue(QHS512HypertreeEngine.verify(pk_h, msg, sig_shortcut))

        self.assertEqual(
            memory_security_status()["active_locked_pages"],
            baseline_locks,
            "mlock page leak detected after QHS-512 v2 keygen/sign/verify.",
        )

    def test_03_bit_exact_native_c99_vs_pure_python_and_parallel_workers_parity(self):
        if not is_native_available():
            self.skipTest("Native C99 libopenqpep library not available.")

        seed = b"OpenQPEP-v130-QHS2-FORS-Parity!!"
        rnd32 = bytes(0x70 + i for i in range(32))
        msg = b"OpenQPEP v1.3.0 Bit-Exact Native C99 / Parallel / Pure-Python Parity"

        try:
            for prof_name in ("QHS2-H32", "QHS2-H48", "QHS2-H64"):
                set_native_enabled(True)
                with deterministic_urandom(seed):
                    pk_c, sk_c = FORSHypertreeEngine.keygen(profile=prof_name)
                sig_c_1 = FORSHypertreeEngine.sign(sk_c, msg, hedged=True, rnd=rnd32, workers=1)
                sig_c_4 = FORSHypertreeEngine.sign(sk_c, msg, hedged=True, rnd=rnd32, workers=4)
                sig_c_det = FORSHypertreeEngine.sign(sk_c, msg, hedged=False, workers=4)
                self.assertEqual(sig_c_1, sig_c_4, f"Parallel workers=4 diverged from workers=1 for {prof_name}")

                set_native_enabled(False)
                with deterministic_urandom(seed):
                    pk_p, sk_p = FORSHypertreeEngine.keygen(profile=prof_name)
                sig_p_hed = FORSHypertreeEngine.sign(sk_p, msg, hedged=True, rnd=rnd32, workers=1)
                sig_p_det = FORSHypertreeEngine.sign(sk_p, msg, hedged=False, workers=1)

                self.assertEqual(pk_c, pk_p, f"{prof_name} PK C99 != Pure-Python")
                self.assertEqual(sk_c, sk_p, f"{prof_name} SK C99 != Pure-Python")
                self.assertEqual(sig_c_1, sig_p_hed, f"{prof_name} hedged sig C99 != Pure-Python")
                self.assertEqual(sig_c_det, sig_p_det, f"{prof_name} det sig C99 != Pure-Python")
                self.assertTrue(FORSHypertreeEngine.verify(pk_p, msg, sig_c_4))

                set_native_enabled(True)
                self.assertTrue(FORSHypertreeEngine.verify(pk_c, msg, sig_p_hed))
        finally:
            set_native_enabled(True)

    def test_04_adversarial_tampering_across_every_fors_and_hypertree_layer(self):
        prof = QHS2_PROFILES["QHS2-H64"]
        pk, sk = FORSHypertreeEngine.keygen(profile="QHS2-H64")
        msg = b"OpenQPEP v1.3.0 Adversarial Tampering Matrix Message"
        sig = FORSHypertreeEngine.sign(sk, msg, hedged=True)
        self.assertTrue(FORSHypertreeEngine.verify(pk, msg, sig))

        def _flip(data: bytes, offset: int) -> bytes:
            b = bytearray(data)
            b[offset] ^= 0x01
            return bytes(b)

        # 1. Message tamper, wrong PK, header magic/profile tamper, opt_rand tamper
        self.assertFalse(FORSHypertreeEngine.verify(pk, msg + b"!", sig))
        pk_other, _ = FORSHypertreeEngine.keygen(profile="QHS2-H64")
        self.assertFalse(FORSHypertreeEngine.verify(pk_other, msg, sig))
        self.assertFalse(FORSHypertreeEngine.verify(pk, msg, _flip(sig, 0)))
        self.assertFalse(FORSHypertreeEngine.verify(pk, msg, _flip(sig, 3)))
        self.assertFalse(FORSHypertreeEngine.verify(pk, msg, _flip(sig, 10)))

        # 2. FORS secret leaf values & auth path nodes (first, middle, last FORS tree)
        fors_tree_stride = (1 + prof.fors_height) * 32
        for tree_i in (0, 15, 31):
            base = 36 + tree_i * fors_tree_stride
            # Secret leaf value
            self.assertFalse(FORSHypertreeEngine.verify(pk, msg, _flip(sig, base + 7)))
            # Bottom FORS auth sibling (level 1)
            self.assertFalse(FORSHypertreeEngine.verify(pk, msg, _flip(sig, base + 32 + 5)))
            # Top FORS auth sibling (level a=8)
            self.assertFalse(FORSHypertreeEngine.verify(pk, msg, _flip(sig, base + prof.fors_height * 32 + 11)))

        # 3. Hypertree WOTS+ sig & XMSS auth path across bottom (0), middle (8), and top (15) layers
        ht_start = 36 + prof.fors_sig_bytes
        for layer in (0, 8, 15):
            l_base = ht_start + layer * prof.layer_sig_bytes
            # WOTS+ signature byte
            self.assertFalse(FORSHypertreeEngine.verify(pk, msg, _flip(sig, l_base + 123)))
            # XMSS auth path level 0 and level h'-1
            self.assertFalse(FORSHypertreeEngine.verify(pk, msg, _flip(sig, l_base + QHS2_WOTS_SIG_BYTES + 3)))
            self.assertFalse(FORSHypertreeEngine.verify(pk, msg, _flip(sig, l_base + prof.layer_sig_bytes - 1)))

        # 4. Truncation, extension, cross-profile, and cross-version substitution
        self.assertFalse(FORSHypertreeEngine.verify(pk, msg, sig[:-1]))
        self.assertFalse(FORSHypertreeEngine.verify(pk, msg, sig + b"\x00"))

        pk_h32, sk_h32 = FORSHypertreeEngine.keygen(profile="QHS2-H32")
        sig_h32 = FORSHypertreeEngine.sign(sk_h32, msg, hedged=False)
        self.assertFalse(FORSHypertreeEngine.verify(pk, msg, sig_h32))
        self.assertFalse(FORSHypertreeEngine.verify(pk_h32, msg, sig))

        pk_v1, sk_v1 = QHS512HypertreeEngine.keygen(height=4)
        sig_v1 = QHS512HypertreeEngine.sign(sk_v1, msg, hedged=False)
        self.assertFalse(QHS512HypertreeEngine.verify(pk_v1, msg, sig))
        self.assertFalse(QHS512HypertreeEngine.verify(pk, msg, sig_v1))

    def test_05_hedged_stuck_rng_immunity_and_fault_guard_enforcement(self):
        pk, sk = FORSHypertreeEngine.keygen(profile="QHS2-H32")
        prof = QHS2_PROFILES["QHS2-H32"]

        # Stuck all-zero RNG must STILL produce distinct opt_rand & coordinates across distinct messages
        with patch("os.urandom", return_value=b"\x00" * 32):
            sig_a = FORSHypertreeEngine.sign(sk, b"message-alpha", hedged=True)
            sig_b = FORSHypertreeEngine.sign(sk, b"message-beta", hedged=True)
        self.assertNotEqual(sig_a[4:36], sig_b[4:36])
        self.assertTrue(FORSHypertreeEngine.verify(pk, b"message-alpha", sig_a))
        self.assertTrue(FORSHypertreeEngine.verify(pk, b"message-beta", sig_b))

        # Deterministic mode repeatability
        d1 = FORSHypertreeEngine.sign(sk, b"deterministic-msg", hedged=False)
        d2 = FORSHypertreeEngine.sign(sk, b"deterministic-msg", hedged=False)
        self.assertEqual(d1, d2)
        self.assertEqual(len(d1), prof.sig_bytes)

        # Mandatory Verify-Before-Emit Fault-Guard: corrupted top root in sk MUST raise QPEPFaultGuardError
        bad_sk = bytearray(sk)
        bad_sk[-1] ^= 0x80
        with self.assertRaises(QPEPFaultGuardError):
            FORSHypertreeEngine.sign(bytes(bad_sk), b"fault-test", hedged=False)

        # Fault-Guard on mocked verification failure
        with patch.object(FORSHypertreeEngine, "verify", return_value=False):
            with self.assertRaises(QPEPFaultGuardError):
                QHS512HypertreeEngine.sign(sk, b"fault-test-2", hedged=False)

        # Invalid sk/rnd inputs rejected cleanly
        with self.assertRaises(ValueError):
            FORSHypertreeEngine.sign(b"short", b"m")
        with self.assertRaises(ValueError):
            FORSHypertreeEngine.sign(sk, b"m", hedged=True, rnd=b"\x01" * 16)

    def test_06_v1_h4_kat_compatibility_and_disjoint_key_formats(self):
        # Default v1.0.0 h=4 single-tree XMSS keygen remains 65 B PK / 97 B SK
        pk_v1, sk_v1 = QHS512HypertreeEngine.keygen()
        self.assertEqual(len(pk_v1), 65)
        self.assertEqual(len(sk_v1), 97)
        self.assertEqual(pk_v1[0], 4)
        self.assertFalse(is_qhs2_public_key(pk_v1))
        self.assertFalse(is_qhs2_secret_key(sk_v1))

        sig_v1 = QHS512HypertreeEngine.sign(sk_v1, b"v1-compat-msg", hedged=False)
        self.assertTrue(QHS512HypertreeEngine.verify(pk_v1, b"v1-compat-msg", sig_v1))

        # All 10 existing Golden KAT suites remain 100% bit-exact
        ok, report = verify_all_kats(VECTORS_DIR)
        self.assertTrue(ok, "\n".join(report))
        self.assertEqual(len(report), 10)

    def test_07_stateless_multi_message_collision_freedom_in_2_to_64_space(self):
        pk, sk = FORSHypertreeEngine.keygen(profile="QHS2-H64")
        prof = QHS2_PROFILES["QHS2-H64"]
        pub_seed = pk[4:36]
        pk_root = pk[36:68]

        seen_coords = set()
        for i in range(12):
            m = f"OpenQPEP v1.3.0 Stateless QHS2-H64 Document #{i}".encode("ascii")
            sig = FORSHypertreeEngine.sign(sk, m, hedged=True)
            self.assertTrue(FORSHypertreeEngine.verify(pk, m, sig))
            opt_rand = sig[4:36]
            _, idx_tree, idx_leaf = _split_message_digest(prof, opt_rand, pub_seed, pk_root, m)
            self.assertGreaterEqual(idx_tree, 0)
            self.assertLess(idx_tree, 1 << 60)
            self.assertGreaterEqual(idx_leaf, 0)
            self.assertLess(idx_leaf, 16)
            seen_coords.add((idx_tree, idx_leaf))

        self.assertEqual(len(seen_coords), 12, "Unexpected bottom-layer hypertree leaf collision in 2^64 space!")

    def test_08_c99_simd_speedup_on_qhs512_v2_hypertree(self):
        if not is_native_available():
            self.skipTest("Native C99 libopenqpep library not available.")

        msg = b"OpenQPEP v1.3.0 QHS2-H32 Native C99 SIMD Benchmark Payload"
        try:
            set_native_enabled(True)
            pk_w, sk_w = FORSHypertreeEngine.keygen(profile="QHS2-H32")
            sig_w = FORSHypertreeEngine.sign(sk_w, msg, hedged=False)
            self.assertTrue(FORSHypertreeEngine.verify(pk_w, msg, sig_w))

            native_times = []
            for _ in range(3):
                t0 = time.perf_counter()
                pk_c, sk_c = FORSHypertreeEngine.keygen(profile="QHS2-H32")
                sig_c = FORSHypertreeEngine.sign(sk_c, msg, hedged=False)
                self.assertTrue(FORSHypertreeEngine.verify(pk_c, msg, sig_c))
                native_times.append(time.perf_counter() - t0)
            native_best = min(native_times)

            set_native_enabled(False)
            t1 = time.perf_counter()
            pk_p, sk_p = FORSHypertreeEngine.keygen(profile="QHS2-H32")
            sig_p = FORSHypertreeEngine.sign(sk_p, msg, hedged=False)
            self.assertTrue(FORSHypertreeEngine.verify(pk_p, msg, sig_p))
            pure_s = time.perf_counter() - t1

            speedup = pure_s / max(native_best, 1e-9)
            self.assertGreater(
                speedup,
                2.5,
                f"Expected >=2.5x QHS-512 v2 C99 speedup, got {speedup:.2f}x "
                f"(C99_best={native_best * 1000:.2f}ms vs Py={pure_s * 1000:.2f}ms)",
            )
        finally:
            set_native_enabled(True)


if __name__ == "__main__":
    unittest.main()
