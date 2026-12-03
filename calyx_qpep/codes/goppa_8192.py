"""
Family 2 of Calyx Sovereign-Pentad (CSP-Omega): Genuine Classic McEliece / Niederreiter
Binary Goppa Code Syndrome-Decoding KEM (CGM-8192 — Official Release 1.3.1).

Cryptographic Construction:
  - Field: GF(2^10) modulo primitive polynomial x^10 + x^3 + 1 (0x409), n = 1024 bits.
  - Secret Key: Monic irreducible Goppa polynomial g(x) in GF(2^10)[x] of degree t = 32,
    secret support permutation alpha_0..alpha_1023 of GF(2^10), and implicit-rejection seed_z.
  - Public Key: Systematic binary parity-check matrix H_sys = [I_320 | T] over F_2
    derived via Gaussian elimination (RREF) of the Goppa parity-check matrix H_{i,j} = alpha_j^i / g(alpha_j).
  - Encapsulation: Samples fixed-weight binary error vector e (wt(e) = 32), computes
    syndrome c0 = H_sys * e^T (40 bytes) and FO confirmation tag c1 (32 bytes).
  - Decapsulation (v1.3.1 Constant-Time Hardening):
    Replaces variable-iteration Euclidean/Chien branches with fixed-iteration branchless
    Classic McEliece (Bernstein-Chou-Schwabe) double-length Berlekamp-Massey decoding over
    Gamma(L, g) == Gamma(L, g^2) (64 fixed BM iterations, 33x33 branchless degree-L reversal,
    table-free branchless GF(2^10) arithmetic, fixed 1024-point Chien search, SWAR constant-time
    Hamming weight & support validation, branchless syndrome re-encoding, and non-short-circuit
    bitwise FO confirmation multiplexed via ct_cmov).
"""
import os
import struct
from typing import List, Optional, Tuple

from ..exceptions import QPEPSuiteError
from ..native.loader import (
    native_goppa_build_systematic_t,
    native_goppa_is_irreducible,
    native_goppa_patterson_decode,
    native_goppa_syndrome,
)
from ..primitives.consttime import ct_cmov, ct_eq, ct_eq_int
from ..primitives.qsponge import qsponge_512, qsponge_var
from ..primitives.zeroize import SecretBuffer

GOPPA_M = 10
GOPPA_N = 1024
GOPPA_T = 32
GOPPA_MT = GOPPA_M * GOPPA_T        # 320 syndrome bits = 40 bytes
GOPPA_K = GOPPA_N - GOPPA_MT        # 704 systematic columns = 88 bytes/row
GOPPA_GF_MOD = (1 << 10) | (1 << 3) | 1  # x^10 + x^3 + 1 (primitive)
GOPPA_GF_SIZE = 1 << GOPPA_M

# Precomputed O(1) GF(2^10) arithmetic tables (exp, log, Frobenius square root)
_GF_EXP = [0] * (2 * GOPPA_GF_SIZE)
_GF_LOG = [0] * GOPPA_GF_SIZE
_x = 1
for _i in range(GOPPA_GF_SIZE - 1):
    _GF_EXP[_i] = _x
    _GF_EXP[_i + GOPPA_GF_SIZE - 1] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & GOPPA_GF_SIZE:
        _x ^= GOPPA_GF_MOD

_GF_SQRT = [0] * GOPPA_GF_SIZE
for _a in range(1, GOPPA_GF_SIZE):
    _GF_SQRT[_GF_EXP[(2 * _GF_LOG[_a]) % (GOPPA_GF_SIZE - 1)]] = _a


def _gmul(a: int, b: int) -> int:
    return 0 if (a == 0 or b == 0) else _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _ginv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("0 has no inverse in GF(2^10).")
    return _GF_EXP[(GOPPA_GF_SIZE - 1) - _GF_LOG[a]]


def _ptrim(p: List[int]) -> List[int]:
    while len(p) > 1 and p[-1] == 0:
        p.pop()
    return p


def _padd(a: List[int], b: List[int]) -> List[int]:
    res = [0] * max(len(a), len(b))
    for i, v in enumerate(a):
        res[i] ^= v
    for i, v in enumerate(b):
        res[i] ^= v
    return _ptrim(res)


def _pmul(a: List[int], b: List[int]) -> List[int]:
    res = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        if ai:
            la = _GF_LOG[ai]
            for j, bj in enumerate(b):
                if bj:
                    res[i + j] ^= _GF_EXP[la + _GF_LOG[bj]]
    return _ptrim(res)


def _pdivmod(a: List[int], m: List[int]) -> Tuple[List[int], List[int]]:
    ac = list(a)
    dm = len(m) - 1
    inv_lc = _ginv(m[-1])
    q = [0] * max(1, len(ac) - dm)
    while len(ac) - 1 >= dm and not (len(ac) == 1 and ac[0] == 0):
        c = _gmul(ac[-1], inv_lc)
        sh = len(ac) - 1 - dm
        q[sh] ^= c
        lc = _GF_LOG[c]
        for i in range(dm + 1):
            if m[i]:
                ac[sh + i] ^= _GF_EXP[lc + _GF_LOG[m[i]]]
        _ptrim(ac)
    return _ptrim(q), ac


def _pmod(a: List[int], m: List[int]) -> List[int]:
    return _pdivmod(a, m)[1]


def _pgcd(a: List[int], b: List[int]) -> List[int]:
    while not (len(b) == 1 and b[0] == 0):
        a, b = b, _pmod(a, b)
    return a


def _pinv(a: List[int], m: List[int]) -> Optional[List[int]]:
    r0, r1 = list(m), _pmod(a, m)
    t0, t1 = [0], [1]
    while not (len(r1) == 1 and r1[0] == 0):
        q, r2 = _pdivmod(r0, r1)
        r0, r1 = r1, r2
        t0, t1 = t1, _padd(t0, _pmul(q, t1))
    if len(r0) != 1 or r0[0] == 0:
        return None
    inv_r0 = _ginv(r0[0])
    return [_gmul(c, inv_r0) for c in t0]


def _peval(p: List[int], a: int) -> int:
    acc = 0
    for c in reversed(p):
        acc = _gmul(acc, a) ^ c
    return acc


def _is_irreducible_gf2m(g: List[int], degree: int) -> bool:
    """Fast Rabin irreducibility test over GF(2^10) checking x^(q^k) - x for k = 1..degree//2."""
    native_res = native_goppa_is_irreducible(g, degree)
    if native_res is not None:
        return native_res
    xp = [0, 1]
    for _k in range(1, degree // 2 + 1):
        for _ in range(GOPPA_M):
            xp = _pmod(_pmul(xp, xp), g)
        if len(_pgcd(_padd(xp, [0, 1]), g)) > 1:
            return False
    return True


def _sample_irreducible_goppa(t: int) -> List[int]:
    """Samples a random monic irreducible Goppa polynomial of degree t over GF(2^10)."""
    while True:
        raw = os.urandom(2 * t)
        g = [(struct.unpack("<H", raw[2 * i : 2 * i + 2])[0] & (GOPPA_GF_SIZE - 1)) for i in range(t)] + [1]
        if g[0] == 0:
            g[0] = 1
        if _is_irreducible_gf2m(g, t):
            return g


def _compute_syndrome(t_rows: List[int], err_mask: int, mt: int) -> int:
    """Branchless constant-time binary syndrome s = [I_mt | T] * e^T over F_2."""
    return _ct_compute_syndrome(t_rows, err_mask, mt)


# ---------------------------------------------------------------------------
# v1.3.1 Constant-Time, Branchless, Table-Free GF(2^10) & Berlekamp-Massey
# Decoding Primitives (AST-guarded: zero if / while / break / continue / div)
# ---------------------------------------------------------------------------

def _ct_nz_u32(x: int) -> int:
    """Branchless constant-time predicate: returns 1 iff (x & 0xFFFFFFFF) != 0, else 0."""
    u = x & 0xFFFFFFFF
    return ((u | ((-u) & 0xFFFFFFFF)) >> 31) & 1


def _ct_eq_u32(a: int, b: int) -> int:
    """Branchless constant-time equality: returns 1 iff a == b (mod 2^32), else 0."""
    return 1 ^ _ct_nz_u32(a ^ b)


def _ct_le_u32(a: int, b: int) -> int:
    """Branchless constant-time unsigned <= for 0 <= a, b < 2^31: returns 1 iff a <= b."""
    return 1 ^ ((((b - a) & 0xFFFFFFFF) >> 31) & 1)


def _ct_gmul(a: int, b: int) -> int:
    """Branchless, table-free GF(2^10) multiplication mod x^10 + x^3 + 1 (0x409)."""
    x = a & 0x3FF
    y = b & 0x3FF
    p = 0
    for i in range(10):
        p ^= (x << i) & (-((y >> i) & 1))
    hi = p >> 10
    p = (p & 0x3FF) ^ (hi << 3) ^ hi
    hi = p >> 10
    p = (p & 0x3FF) ^ (hi << 3) ^ hi
    return p


def _ct_gsq(a: int) -> int:
    """Branchless, table-free GF(2^10) bit-interleaved squaring mod x^10 + x^3 + 1."""
    x = a & 0x3FF
    x = (x | (x << 8)) & 0x00FF00FF
    x = (x | (x << 4)) & 0x0F0F0F0F
    x = (x | (x << 2)) & 0x33333333
    x = (x | (x << 1)) & 0x55555555
    hi = x >> 10
    x = (x & 0x3FF) ^ (hi << 3) ^ hi
    hi = x >> 10
    x = (x & 0x3FF) ^ (hi << 3) ^ hi
    return x


def _ct_ginv(a: int) -> int:
    """Branchless, table-free Itoh-Tsujii Fermat inversion a^1022 in GF(2^10) (maps 0 -> 0)."""
    a1 = a & 0x3FF
    a2 = _ct_gsq(a1)
    a3 = _ct_gmul(a2, a1)
    t = _ct_gsq(_ct_gsq(a3))
    a15 = _ct_gmul(t, a3)
    t = _ct_gsq(_ct_gsq(a15))
    t = _ct_gsq(_ct_gsq(t))
    a255 = _ct_gmul(t, a15)
    a511 = _ct_gmul(_ct_gsq(a255), a1)
    return _ct_gsq(a511)


def _ct_peval(poly: List[int], a: int) -> int:
    """Fixed-iteration branchless Horner evaluation of `poly` at `a` over GF(2^10)."""
    acc = 0
    pt = a & 0x3FF
    for i in range(len(poly) - 1, -1, -1):
        acc = _ct_gmul(acc, pt) ^ (poly[i] & 0x3FF)
    return acc


def _ct_hamming_weight_bytes(buf: bytes) -> int:
    """Branchless SWAR constant-time Hamming weight across all bytes of `buf`."""
    wt = 0
    for b in buf:
        x = b
        x = (x & 0x55) + ((x >> 1) & 0x55)
        x = (x & 0x33) + ((x >> 2) & 0x33)
        x = (x + (x >> 4)) & 0x0F
        wt += x
    return wt


def _ct_validate_support(support: List[int], n_bits: int) -> int:
    """
    Branchless constant-time support permutation verifier: returns 1 iff `support` has
    exact length `n_bits`, every element lies in [0, n_bits - 1], and all `n_bits` elements
    are distinct (verified via fixed-iteration 1,024-bit presence mask + SWAR weight).
    """
    len_ok = _ct_eq_u32(len(support), n_bits)
    in_bounds = 1
    seen = bytearray(128)
    for elem in support:
        in_bounds &= _ct_le_u32(0, elem) & _ct_le_u32(elem, 1023)
        idx = elem & 0x3FF
        seen[idx >> 3] |= 1 << (idx & 7)
    distinct_ok = _ct_eq_u32(_ct_hamming_weight_bytes(seen), n_bits)
    return len_ok & in_bounds & distinct_ok


def _ct_compute_syndrome(t_rows: List[int], err_mask: int, mt: int) -> int:
    """Fixed-iteration branchless binary syndrome s = [I_mt | T] * e^T over F_2."""
    e_left = err_mask & ((1 << mt) - 1)
    e_right = err_mask >> mt
    syn = 0
    for r in range(mt):
        prod = t_rows[r] & e_right
        par = 0
        for w in range(11):
            par ^= (prod >> (w << 6)) & 0xFFFFFFFFFFFFFFFF
        par ^= par >> 32
        par ^= par >> 16
        par ^= par >> 8
        par ^= par >> 4
        par ^= par >> 2
        par ^= par >> 1
        bit = ((e_left >> r) ^ par) & 1
        syn |= bit << r
    return syn


def _ct_chien_search(sigma: List[int], support: List[int]) -> Tuple[bytes, int]:
    """Fixed-iteration branchless 1,024-point Chien root search over GF(2^10)."""
    err_buf = bytearray(128)
    found_wt = 0
    for j in range(GOPPA_N):
        val = _ct_peval(sigma, support[j])
        is_root = 1 ^ _ct_nz_u32(val)
        err_buf[j >> 3] |= is_root << (j & 7)
        found_wt += is_root
    return bytes(err_buf), found_wt


def _ct_berlekamp_massey_decode(
    g: List[int],
    support: List[int],
    syn_bytes: bytes,
) -> Tuple[int, bytes, int]:
    """
    Fixed-iteration, 100% branchless Classic McEliece double-length Berlekamp-Massey
    algebraic decoder over Gamma(L, g) == Gamma(L, g^2) in GF(2^10)[x]:
      - 320 x 64 branchless double-length syndrome computation s_i = sum_j syn_j * alpha_j^i / g(alpha_j)^2
      - 64 fixed Berlekamp-Massey iterations (zero secret branches, zero variable loops)
      - 33 x 33 branchless degree-L polynomial reversal handling alpha == 0 and all weights 0..32
      - 1,024-point constant-iteration Chien search + SWAR Hamming weight verification
    Returns (decoded_ok_bit, err_bytes_128, swar_weight).
    """
    # 1. Fixed 320 x 64 branchless double-length syndrome
    syn = [0] * 64
    for j in range(GOPPA_MT):
        bit = (syn_bytes[j >> 3] >> (j & 7)) & 1
        mask = (-bit) & 0x3FF
        a = support[j] & 0x3FF
        ga_inv_sq = _ct_gsq(_ct_ginv(_ct_peval(g, a))) & mask
        cur = ga_inv_sq
        for i in range(64):
            syn[i] ^= cur
            cur = _ct_gmul(cur, a)

    # 2. Fixed 64-iteration branchless Berlekamp-Massey synthesis
    c_poly = [0] * 33
    b_poly = [0] * 33
    c_poly[0] = 1
    b_poly[1] = 1
    b_val = 1
    l_len = 0

    for n_step in range(64):
        d = 0
        for i in range(33):
            in_rng = _ct_le_u32(i, n_step)
            idx_mask = -in_rng
            s_idx = (n_step - i) & idx_mask
            d ^= _ct_gmul(c_poly[i], syn[s_idx]) & idx_mask

        mne = _ct_nz_u32(d)
        mle = _ct_le_u32(l_len << 1, n_step)
        upd = mne & mle
        upd_mask = -upd

        t_poly = list(c_poly)
        factor = _ct_gmul(d, _ct_ginv(b_val))
        for i in range(33):
            c_poly[i] ^= _ct_gmul(factor, b_poly[i])

        for i in range(33):
            b_poly[i] = (t_poly[i] & upd_mask) | (b_poly[i] & ~upd_mask)
        b_val = (d & upd_mask) | (b_val & ~upd_mask)
        l_len = ((n_step + 1 - l_len) & upd_mask) | (l_len & ~upd_mask)

        for i in range(32, 0, -1):
            b_poly[i] = b_poly[i - 1]
        b_poly[0] = 0

    # 3. Fixed 33 x 33 branchless degree-L reversal into fixed-length sigma[0..32]
    l_valid = _ct_nz_u32(l_len) & _ct_le_u32(l_len, 32)
    l_valid_mask = -l_valid
    sigma = [0] * 33
    for r in range(33):
        acc = 0
        for k in range(33):
            sel = -_ct_eq_u32(k + r, l_len)
            acc ^= c_poly[k] & sel
        sigma[r] = acc & l_valid_mask
    sigma[0] |= 1 & ~l_valid_mask

    # 4. Constant-iteration Chien search + SWAR Hamming weight verification
    err_bytes, found_wt = _ct_chien_search(sigma, support)
    swar_wt = _ct_hamming_weight_bytes(err_bytes)
    decoded_ok = l_valid & _ct_eq_u32(found_wt, l_len) & _ct_eq_u32(swar_wt, found_wt)

    # Scrub mutable secret polynomial & syndrome scratch lists
    for buf_list in (syn, c_poly, b_poly, sigma):
        for idx in range(len(buf_list)):
            buf_list[idx] = 0

    return decoded_ok, err_bytes, swar_wt


def _unpack_t_rows(t_bytes: bytes, mt: int, k_bytes: int) -> List[int]:
    return [
        int.from_bytes(t_bytes[r * k_bytes : (r + 1) * k_bytes], "little")
        for r in range(mt)
    ]


class BinaryGoppaKEM:
    """
    Genuine Classic McEliece / Niederreiter Binary Goppa Code Syndrome-Decoding KEM (CGM-8192).
    Uses systematic parity-check matrix H_sys = [I_320 | T] over F_2, Patterson algebraic decoding
    over GF(2^10)[x], Fujisaki-Okamoto confirmation tag c1, and branchless ct_cmov implicit rejection.
    """

    @staticmethod
    def keygen(n_bits: int = GOPPA_N, r_bits: int = GOPPA_MT, weight: int = GOPPA_T) -> Tuple[bytes, bytes]:
        if n_bits != GOPPA_N or r_bits != GOPPA_MT or weight != GOPPA_T:
            raise QPEPSuiteError(
                f"CGM-8192 Official Release 1.3.1 requires canonical Goppa parameters (n={GOPPA_N}, mt={GOPPA_MT}, t={GOPPA_T})."
            )
        seed_z = os.urandom(32)
        g = _sample_irreducible_goppa(weight)
        mt = r_bits
        k_bits = n_bits - mt
        k_bytes = k_bits // 8

        # Sample random support permutation alpha_0..alpha_{n-1} until left mt x mt block is invertible
        t_bytes = b""
        while True:
            support = list(range(n_bits))
            rnd = os.urandom(2 * n_bits)
            for i in range(n_bits - 1, 0, -1):
                j = struct.unpack("<H", rnd[2 * i : 2 * i + 2])[0] % (i + 1)
                support[i], support[j] = support[j], support[i]

            native_sys = native_goppa_build_systematic_t(g, support)
            if native_sys is not None:
                ok_sys, t_candidate = native_sys
                if ok_sys:
                    t_bytes = t_candidate
                    break
                continue

            rows = [0] * mt
            g_inv = [_ginv(_peval(g, a)) for a in support]
            for col in range(n_bits):
                a = support[col]
                val = g_inv[col]
                bit = 1 << col
                for i in range(weight):
                    base = i * GOPPA_M
                    v = val
                    for b in range(GOPPA_M):
                        if (v >> b) & 1:
                            rows[base + b] |= bit
                    val = _gmul(val, a)

            invertible = True
            for col in range(mt):
                bit = 1 << col
                piv = -1
                for r in range(col, mt):
                    if rows[r] & bit:
                        piv = r
                        break
                if piv == -1:
                    invertible = False
                    break
                if piv != col:
                    rows[col], rows[piv] = rows[piv], rows[col]
                piv_row = rows[col]
                for r in range(mt):
                    if r != col and (rows[r] & bit):
                        rows[r] ^= piv_row
            if invertible:
                t_bytes = b"".join((r >> mt).to_bytes(k_bytes, "little") for r in rows)
                break

        pk_body = struct.pack("<HHH", n_bits, mt, weight) + t_bytes
        h_pk = qsponge_512(b"CALYX-CGM-HPK-v1.0.0|" + pk_body)[:32]
        pk = pk_body + h_pk

        g_bytes = struct.pack(f"<{weight + 1}H", *g)
        sup_bytes = struct.pack(f"<{n_bits}H", *support)
        sk = struct.pack("<HHH", n_bits, mt, weight) + seed_z + g_bytes + sup_bytes + pk
        return pk, sk

    @staticmethod
    def encaps(pk: bytes) -> Tuple[bytes, bytes]:
        expected_pk_len = 6 + (GOPPA_MT * (GOPPA_K // 8)) + 32
        if len(pk) != expected_pk_len:
            raise QPEPSuiteError(f"Invalid CGM-8192 public key length: {len(pk)} (expected {expected_pk_len}).")
        n_bits, mt, weight = struct.unpack("<HHH", pk[:6])
        if n_bits != GOPPA_N or mt != GOPPA_MT or weight != GOPPA_T:
            raise QPEPSuiteError("Corrupted CGM-8192 public key parameters.")

        t_raw = pk[6:-32]
        h_pk = pk[-32:]
        if not ct_eq(h_pk, qsponge_512(b"CALYX-CGM-HPK-v1.0.0|" + pk[:-32])[:32]):
            raise QPEPSuiteError("CGM-8192 public key commitment check failed.")

        # Sample uniform random error vector e of exact Hamming weight t = 32
        positions: List[int] = []
        used = set()
        while len(positions) < weight:
            raw = os.urandom(2 * (weight - len(positions) + 4))
            for i in range(0, len(raw), 2):
                pos = struct.unpack("<H", raw[i : i + 2])[0] & (n_bits - 1)
                if pos not in used:
                    used.add(pos)
                    positions.append(pos)
                    if len(positions) == weight:
                        break
        err_mask = 0
        for pos in positions:
            err_mask |= (1 << pos)
        err_bytes = err_mask.to_bytes(n_bits // 8, "little")

        c0_syn = native_goppa_syndrome(t_raw, err_bytes)
        if c0_syn is None:
            k_bytes = (n_bits - mt) // 8
            t_rows = _unpack_t_rows(t_raw, mt, k_bytes)
            c0_syn = _compute_syndrome(t_rows, err_mask, mt).to_bytes(mt // 8, "little")
        c1_conf = qsponge_512(b"CALYX-CGM-CONF-v1.0.0|" + err_bytes + c0_syn + h_pk)[:32]
        ct = c0_syn + c1_conf
        ss = qsponge_512(b"CALYX-CGM-SS-v1.0.0|" + err_bytes + ct + h_pk)[:32]
        return ct, ss

    @staticmethod
    def decaps(sk: bytes, ct: bytes) -> bytes:
        with SecretBuffer(sk) as sk_buf:
            raw = sk_buf.as_bytes()
            n_bits, mt, weight = struct.unpack("<HHH", raw[:6])
            seed_z = raw[6:38]
            off = 38
            g = list(struct.unpack(f"<{weight + 1}H", raw[off : off + 2 * (weight + 1)]))
            off += 2 * (weight + 1)
            support = list(struct.unpack(f"<{n_bits}H", raw[off : off + 2 * n_bits]))
            off += 2 * n_bits
            pk = raw[off:]

        syn_bytes_len = mt // 8
        k_reject = qsponge_var(b"CALYX-CGM-REJECT-v1.0.0|" + seed_z + ct, 32)
        if len(ct) != syn_bytes_len + 32:
            return k_reject

        c0_syn = ct[:syn_bytes_len]
        c1_conf = ct[syn_bytes_len : syn_bytes_len + 32]
        t_raw = pk[6:-32]
        h_pk = pk[-32:]

        support_ok = _ct_validate_support(support, n_bits)

        native_dec = native_goppa_patterson_decode(g, support, c0_syn)
        if native_dec is not None:
            nat_ok, err_bytes, _nat_wt = native_dec
            decoded_ok_bit = 1 if nat_ok else 0
            found_wt = _ct_hamming_weight_bytes(err_bytes)
            exp_syn = native_goppa_syndrome(t_raw, err_bytes)
            if exp_syn is None:
                k_bytes = (n_bits - mt) // 8
                t_rows = _unpack_t_rows(t_raw, mt, k_bytes)
                exp_syn = _ct_compute_syndrome(t_rows, int.from_bytes(err_bytes, "little"), mt).to_bytes(
                    syn_bytes_len, "little"
                )
        else:
            k_bytes = (n_bits - mt) // 8
            t_rows = _unpack_t_rows(t_raw, mt, k_bytes)
            decoded_ok_bit, err_bytes, found_wt = _ct_berlekamp_massey_decode(g, support, c0_syn)
            exp_syn = _ct_compute_syndrome(t_rows, int.from_bytes(err_bytes, "little"), mt).to_bytes(
                syn_bytes_len, "little"
            )

        exp_conf = qsponge_512(b"CALYX-CGM-CONF-v1.0.0|" + err_bytes + exp_syn + h_pk)[:32]

        # Non-short-circuit bitwise constant-time validity aggregation (zero early-exit leaks)
        wt_ok = 1 if ct_eq_int(found_wt, weight) else 0
        syn_ok = 1 if ct_eq(c0_syn, exp_syn) else 0
        conf_ok = 1 if ct_eq(c1_conf, exp_conf) else 0
        valid_bit = support_ok & decoded_ok_bit & wt_ok & syn_ok & conf_ok

        k_cand = qsponge_512(b"CALYX-CGM-SS-v1.0.0|" + err_bytes + ct + h_pk)[:32]
        # Scrub unpacked secret key polynomial & support lists before returning
        for idx in range(len(g)):
            g[idx] = 0
        for idx in range(len(support)):
            support[idx] = 0
        return ct_cmov(bool(valid_bit), k_cand, k_reject)
