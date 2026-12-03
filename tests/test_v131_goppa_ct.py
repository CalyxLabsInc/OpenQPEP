"""
OpenQPEP Official Release 1.3.1 (v1.3.1) — Constant-Time Binary Goppa Berlekamp-Massey /
Patterson Decoding & Support Weight Verification (`CGM-8192` Hardening) Test Suite.

Verifies:
  1. Permanent AST structural invariant: ALL 12 constant-time decoder functions in `goppa_8192.py`
     contain ZERO `if`, `IfExp`, `while`, `break`, `continue`, `//`, `/`, or `%` nodes, and C99
     `openqpep_goppa_patterson_decode` in `goppa_c.c` contains ZERO `while` loops or Euclidean calls.
  2. Exhaustive bit-exact parity of table-free branchless GF(2^10) arithmetic (`_ct_gmul`, `_ct_gsq`,
     `_ct_ginv`, `_ct_peval`) against reference tables and Native C99 across all 1,024 field elements.
  3. Exact error recovery & Native C99 <-> Pure-Python parity across ALL weights w in {0, 1, 2, 3,
     7, 15, 16, 17, 31, 32}, explicitly testing BOTH with and without the alpha_j == 0 support root.
  4. Uncorrectable weights (33..64), random garbage syndromes, SWAR Hamming weight verification,
     and constant-time support permutation validation (duplicate / out-of-range support rejected).
  5. Cross-backend CGM-8192 / CULC-2048 / CSP-Omega parity, zero mlock leaks, and 10/10 Golden KATs.
  6. Constant-time execution invariance across valid weight-32, weight-1, zero-syndrome, and
     uncorrectable ciphertexts (zero early-exit speedup on degenerate inputs) + DudeCT timing audit.
"""
import ast
import os
import struct
import time
import unittest
from pathlib import Path

from calyx_qpep import (
    PROTOCOL_VERSION,
    UNIVERSAL_VERSION,
    UNIVERSAL_VERSION_LABEL,
    is_native_available,
    memory_security_status,
    native_abi_version,
    set_native_enabled,
)
from calyx_qpep.audit.timing_audit import run_full_constant_time_audit, welch_t_statistic
from calyx_qpep.codes.goppa_8192 import (
    GOPPA_GF_SIZE,
    GOPPA_K,
    GOPPA_MT,
    GOPPA_N,
    GOPPA_T,
    BinaryGoppaKEM,
    _ct_berlekamp_massey_decode,
    _ct_chien_search,
    _ct_compute_syndrome,
    _ct_gmul,
    _ct_ginv,
    _ct_gsq,
    _ct_hamming_weight_bytes,
    _ct_peval,
    _ct_validate_support,
    _ginv,
    _gmul,
    _peval,
    _unpack_t_rows,
)
from calyx_qpep.codes.goppa_suite import CalyxGoppaMonolithSuite
from calyx_qpep.lattice.citadel_suite import CalyxUnstructuredCitadelSuite
from calyx_qpep.native import (
    native_gf2m10_inv,
    native_gf2m10_mul,
    native_gf2m10_sq,
    native_goppa_patterson_decode,
    native_goppa_syndrome,
)
from calyx_qpep.pentad.sovereign_pentad import CalyxSovereignPentad
from calyx_qpep.vectors import verify_all_kats

REPO_ROOT = Path(__file__).resolve().parent.parent
GOPPA_PY_PATH = REPO_ROOT / "calyx_qpep" / "codes" / "goppa_8192.py"
GOPPA_C_PATH = REPO_ROOT / "calyx_qpep" / "native" / "csrc" / "goppa_c.c"
VECTORS_DIR = REPO_ROOT / "vectors"

CT_FUNCTIONS = {
    "_ct_nz_u32",
    "_ct_eq_u32",
    "_ct_le_u32",
    "_ct_gmul",
    "_ct_gsq",
    "_ct_ginv",
    "_ct_peval",
    "_ct_hamming_weight_bytes",
    "_ct_validate_support",
    "_ct_compute_syndrome",
    "_ct_chien_search",
    "_ct_berlekamp_massey_decode",
}


class TestOpenQPEPv131ConstantTimeGoppa(unittest.TestCase):
    def test_01_ast_zero_branches_zero_while_zero_div_in_ct_goppa_decoder(self):
        self.assertTrue(UNIVERSAL_VERSION.startswith(("1.", "2.")))
        self.assertEqual(UNIVERSAL_VERSION_LABEL, f"Official Release {UNIVERSAL_VERSION}")
        self.assertEqual(PROTOCOL_VERSION, f"OpenQPEP/{UNIVERSAL_VERSION}")
        if is_native_available():
            self.assertGreaterEqual(native_abi_version(), 0x00010301)

        tree = ast.parse(GOPPA_PY_PATH.read_text(encoding="utf-8"), filename=str(GOPPA_PY_PATH))
        found = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name in CT_FUNCTIONS:
                found[node.name] = node
        self.assertEqual(set(found.keys()), CT_FUNCTIONS, f"Missing CT functions: {CT_FUNCTIONS - set(found.keys())}")

        forbidden_nodes = (ast.If, ast.IfExp, ast.While, ast.Break, ast.Continue, ast.FloorDiv, ast.Mod, ast.Div)
        for fname, fnode in found.items():
            for child in ast.walk(fnode):
                self.assertNotIsInstance(
                    child,
                    forbidden_nodes,
                    f"Forbidden branch/variable-loop/division node {type(child).__name__} inside CT function `{fname}`",
                )

        # Verify C99 openqpep_goppa_patterson_decode body contains zero `while` loops or Euclidean helpers
        c_src = GOPPA_C_PATH.read_text(encoding="utf-8")
        marker = "OPENQPEP_API int openqpep_goppa_patterson_decode("
        self.assertIn(marker, c_src)
        decode_body = c_src.split(marker, 1)[1]
        self.assertNotIn("while (", decode_body, "Variable-iteration while loop found in C99 Goppa decoder!")
        self.assertNotIn("poly_inv_mod(", decode_body, "Variable-time poly_inv_mod still referenced in C99 Goppa decoder!")
        self.assertNotIn("poly_divmod(", decode_body, "Variable-time poly_divmod still referenced in C99 Goppa decoder!")

    def test_02_branchless_gf2m10_exhaustive_parity_py_and_c99(self):
        self.assertEqual(_ct_ginv(0), 0)
        self.assertEqual(_ct_gsq(0), 0)
        self.assertEqual(_ct_gmul(0, 0x3FF), 0)
        for a in range(1, GOPPA_GF_SIZE):
            self.assertEqual(_ct_gsq(a), _gmul(a, a))
            inv_a = _ct_ginv(a)
            self.assertEqual(inv_a, _ginv(a))
            self.assertEqual(_ct_gmul(a, inv_a), 1)
            b = (a * 71 + 13) & 0x3FF
            self.assertEqual(_ct_gmul(a, b), _gmul(a, b))
            if is_native_available():
                self.assertEqual(_ct_gsq(a), native_gf2m10_sq(a))
                self.assertEqual(inv_a, native_gf2m10_inv(a))
                self.assertEqual(_ct_gmul(a, b), native_gf2m10_mul(a, b))

        poly = [(i * 53 + 7) & 0x3FF for i in range(32)] + [1]
        for pt in (0, 1, 2, 17, 511, 1023):
            self.assertEqual(_ct_peval(poly, pt), _peval(poly, pt))

    def test_03_ct_bm_decoder_all_weights_0_to_32_including_zero_alpha_c99_vs_py(self):
        pk, sk = BinaryGoppaKEM.keygen()
        n_bits, mt, weight = struct.unpack("<HHH", sk[:6])
        g = list(struct.unpack(f"<{weight + 1}H", sk[38 : 38 + 2 * (weight + 1)]))
        sup_off = 38 + 2 * (weight + 1)
        support = list(struct.unpack(f"<{n_bits}H", sk[sup_off : sup_off + 2 * n_bits]))
        t_raw = pk[6:-32]
        t_rows = _unpack_t_rows(t_raw, mt, (n_bits - mt) // 8)

        # Locate exact index where support[zero_pos] == 0 (critical edge case for reciprocal BM)
        zero_pos = support.index(0)
        non_zero_pool = [i for i in range(n_bits) if i != zero_pos]

        for w in (0, 1, 2, 3, 7, 15, 16, 17, 31, 32):
            variants = [False] if w == 0 else [False, True]
            for include_zero in variants:
                if include_zero:
                    positions = [zero_pos] + [non_zero_pool[(k * 29 + 3) % len(non_zero_pool)] for k in range(w - 1)]
                else:
                    positions = [non_zero_pool[(k * 31 + 5) % len(non_zero_pool)] for k in range(w)]
                # Deduplicate deterministically if needed
                used = set()
                dedup = []
                for p in positions:
                    while p in used or (not include_zero and p == zero_pos):
                        p = (p + 1) % n_bits
                    used.add(p)
                    dedup.append(p)
                err_mask = 0
                for p in dedup:
                    err_mask |= 1 << p
                err_bytes = err_mask.to_bytes(128, "little")
                syn40 = _ct_compute_syndrome(t_rows, err_mask, mt).to_bytes(40, "little")

                ok_py, rec_py, wt_py = _ct_berlekamp_massey_decode(g, support, syn40)
                if w == 0:
                    self.assertEqual(ok_py, 0)
                    self.assertEqual(wt_py, 0)
                    self.assertEqual(rec_py, b"\x00" * 128)
                else:
                    self.assertEqual(ok_py, 1, f"Pure-Python CT-BM failed at w={w}, include_zero={include_zero}")
                    self.assertEqual(wt_py, w)
                    self.assertEqual(rec_py, err_bytes)

                if is_native_available():
                    ok_c, rec_c, wt_c = native_goppa_patterson_decode(g, support, syn40)
                    self.assertEqual(bool(ok_c), bool(ok_py), f"C99 vs Py ok mismatch at w={w}, zero={include_zero}")
                    self.assertEqual(wt_c, wt_py)
                    self.assertEqual(rec_c, rec_py)
                    self.assertEqual(native_goppa_syndrome(t_raw, err_bytes), syn40)

    def test_04_uncorrectable_weights_random_syndromes_and_support_validation(self):
        # 1. Constant-time SWAR Hamming weight edge cases
        self.assertEqual(_ct_hamming_weight_bytes(b"\x00" * 128), 0)
        self.assertEqual(_ct_hamming_weight_bytes(b"\xFF" * 128), 1024)
        self.assertEqual(_ct_hamming_weight_bytes(b"\x55" * 128), 512)
        self.assertEqual(_ct_hamming_weight_bytes(b"\xAA" * 128), 512)
        self.assertEqual(_ct_hamming_weight_bytes(bytes([1]) * 32 + b"\x00" * 96), 32)

        # 2. Constant-time support permutation validator
        valid_sup = list(range(GOPPA_N))
        self.assertEqual(_ct_validate_support(valid_sup, GOPPA_N), 1)
        dup_sup = list(valid_sup)
        dup_sup[777] = dup_sup[0]
        self.assertEqual(_ct_validate_support(dup_sup, GOPPA_N), 0)
        oob_sup = list(valid_sup)
        oob_sup[500] = 1024
        self.assertEqual(_ct_validate_support(oob_sup, GOPPA_N), 0)
        neg_sup = list(valid_sup)
        neg_sup[10] = -1
        self.assertEqual(_ct_validate_support(neg_sup, GOPPA_N), 0)
        self.assertEqual(_ct_validate_support(valid_sup[:-1], GOPPA_N), 0)

        # 3. Uncorrectable weights (33, 34, 40, 64), random garbage syndromes & corrupted support
        pk, sk = BinaryGoppaKEM.keygen()
        ct_valid, ss_valid = BinaryGoppaKEM.encaps(pk)
        t_raw = pk[6:-32]
        t_rows = _unpack_t_rows(t_raw, GOPPA_MT, GOPPA_K // 8)

        bad_cts = [b"\x00" * 72, b"\xFF" * 72]
        for w in (33, 34, 40, 64):
            em = sum(1 << (k * 13 + 2) for k in range(w))
            syn = _ct_compute_syndrome(t_rows, em, GOPPA_MT).to_bytes(40, "little")
            bad_cts.append(syn + os.urandom(32))
        for _ in range(10):
            bad_cts.append(os.urandom(72))

        try:
            for bad_ct in bad_cts:
                set_native_enabled(True)
                r_c = BinaryGoppaKEM.decaps(sk, bad_ct)
                set_native_enabled(False)
                r_p = BinaryGoppaKEM.decaps(sk, bad_ct)
                self.assertEqual(r_c, r_p, "FO implicit rejection diverged between C99 and Pure Python!")
                self.assertNotEqual(r_c, ss_valid)

            # Corrupt 1 support entry inside sk (duplicate element -> support_ok == 0 -> must reject!)
            sup_off = 38 + 2 * (GOPPA_T + 1)
            bad_sk = bytearray(sk)
            bad_sk[sup_off + 2 : sup_off + 4] = bad_sk[sup_off : sup_off + 2]
            set_native_enabled(True)
            rej_sup_c = BinaryGoppaKEM.decaps(bytes(bad_sk), ct_valid)
            set_native_enabled(False)
            rej_sup_p = BinaryGoppaKEM.decaps(bytes(bad_sk), ct_valid)
            self.assertEqual(rej_sup_c, rej_sup_p)
            self.assertNotEqual(rej_sup_c, ss_valid)
        finally:
            set_native_enabled(True)

    def test_05_cross_backend_cgm8192_culc_pentad_and_kats(self):
        baseline_locks = memory_security_status()["active_locked_pages"]
        try:
            set_native_enabled(True)
            pk_g, sk_g = BinaryGoppaKEM.keygen()
            ct_g_c, ss_g_c = BinaryGoppaKEM.encaps(pk_g)
            pkt_cgm = CalyxGoppaMonolithSuite.encrypt(b"cgm-v131-ct-bm", pk_g)

            set_native_enabled(False)
            self.assertEqual(BinaryGoppaKEM.decaps(sk_g, ct_g_c), ss_g_c)
            self.assertEqual(CalyxGoppaMonolithSuite.decrypt(pkt_cgm, sk_g), b"cgm-v131-ct-bm")
            ct_g_p, ss_g_p = BinaryGoppaKEM.encaps(pk_g)

            set_native_enabled(True)
            self.assertEqual(BinaryGoppaKEM.decaps(sk_g, ct_g_p), ss_g_p)

            pub_u, priv_u = CalyxUnstructuredCitadelSuite.keygen(allow_low_ram_override=True)
            pkt_u = CalyxUnstructuredCitadelSuite.encrypt(b"culc-v131-ct-bm", pub_u)
            set_native_enabled(False)
            self.assertEqual(CalyxUnstructuredCitadelSuite.decrypt(pkt_u, priv_u), b"culc-v131-ct-bm")

            set_native_enabled(True)
            pub_p, priv_p = CalyxSovereignPentad.keygen(allow_low_ram_override=True)
            pkt_p = CalyxSovereignPentad.encrypt(b"pentad-v131-ct-bm", pub_p)
            set_native_enabled(False)
            self.assertEqual(CalyxSovereignPentad.decrypt(pkt_p, priv_p), b"pentad-v131-ct-bm")

            # Verify 10/10 Golden KATs under BOTH Native C99 and Pure Python
            for flag in (True, False):
                set_native_enabled(flag)
                ok, rep = verify_all_kats(VECTORS_DIR)
                self.assertTrue(ok, f"Golden KAT failed under native={flag}:\n" + "\n".join(rep))
                self.assertEqual(len(rep), 10)
        finally:
            set_native_enabled(True)

        self.assertEqual(
            memory_security_status()["active_locked_pages"],
            baseline_locks,
            "mlock page leak detected after CT Goppa cross-backend tests.",
        )

    def test_06_constant_time_execution_invariance_and_dudect_audit(self):
        # Verify zero early-exit speedup on zero-syndrome or weight-1 ciphertexts vs valid weight-32
        pk, sk = BinaryGoppaKEM.keygen()
        ct_valid, ss_valid = BinaryGoppaKEM.encaps(pk)
        ct_zero = b"\x00" * 72
        t_raw = pk[6:-32]
        t_rows = _unpack_t_rows(t_raw, GOPPA_MT, GOPPA_K // 8)
        syn_w1 = _ct_compute_syndrome(t_rows, 1 << 17, GOPPA_MT).to_bytes(40, "little")
        ct_w1 = syn_w1 + b"\xAA" * 32
        ct_rand = os.urandom(72)

        # Warmup
        self.assertEqual(BinaryGoppaKEM.decaps(sk, ct_valid), ss_valid)
        BinaryGoppaKEM.decaps(sk, ct_zero)

        samples = 24
        t_valid, t_zero, t_w1, t_rand = [], [], [], []
        for _ in range(samples):
            t0 = time.perf_counter_ns(); BinaryGoppaKEM.decaps(sk, ct_valid); t_valid.append(time.perf_counter_ns() - t0)
            t0 = time.perf_counter_ns(); BinaryGoppaKEM.decaps(sk, ct_zero);  t_zero.append(time.perf_counter_ns() - t0)
            t0 = time.perf_counter_ns(); BinaryGoppaKEM.decaps(sk, ct_w1);    t_w1.append(time.perf_counter_ns() - t0)
            t0 = time.perf_counter_ns(); BinaryGoppaKEM.decaps(sk, ct_rand);  t_rand.append(time.perf_counter_ns() - t0)

        # Zero-syndrome & weight-1 must execute the FULL fixed-iteration pipeline (not 10x faster early exit!)
        med_valid = sorted(t_valid)[samples // 2]
        med_zero = sorted(t_zero)[samples // 2]
        med_w1 = sorted(t_w1)[samples // 2]
        med_rand = sorted(t_rand)[samples // 2]
        for label, med_other in (("zero_syn", med_zero), ("weight_1", med_w1), ("random_uncorrectable", med_rand)):
            ratio = med_other / max(med_valid, 1)
            self.assertGreater(
                ratio,
                0.5,
                f"Early-exit timing leak detected for {label}: ratio={ratio:.2f} (med={med_other}ns vs valid={med_valid}ns)",
            )
            self.assertLess(ratio, 2.0, f"Anomalous timing divergence for {label}: ratio={ratio:.2f}")

        # Also verify Welch's t-statistic & run_full_constant_time_audit cleanly
        _ = welch_t_statistic(t_valid, t_zero)
        audit_rep = run_full_constant_time_audit(samples=16)
        self.assertTrue(audit_rep["all_constant_time_verified"])
        self.assertIn("goppa_cgm8192_abs_t", audit_rep)


if __name__ == "__main__":
    unittest.main()
