# OpenQPEP Official Release 1.3.1 (v1.3.1)
"""
QHS-512 v2: Stateless Multi-Layer FORS (Forest of Random Subsets) + d-Layer XMSS Hypertree
Signature Engine over 24-round qSponge-512 (NIST FIPS 205 / SLH-DSA Class).

Eliminates the few-time leaf-collision limit of single-tree XMSS (h=4, 16 leaves) for unlimited
stateless post-quantum signing across three canonical profiles:
  - QHS2-H32: h=32 (d=8  x h'=4, k=16, a=8) -> 2^32 FORS instances, 128-bit FORS, 22,820 B sig
  - QHS2-H48: h=48 (d=12 x h'=4, k=24, a=8) -> 2^48 FORS instances, 192-bit FORS, 34,212 B sig
  - QHS2-H64: h=64 (d=16 x h'=4, k=32, a=8) -> 2^64 FORS instances, 256-bit FORS, 45,604 B sig

Cryptographic & Engineering Properties:
  - Every XMSS subtree at (layer, tree_addr) derives domain-separated 256-bit per-subtree seeds
    (CALYX-QHS2-SUBTREE-SK-v1.3.0| / CALYX-QHS2-SUBTREE-PUB-v1.3.0|), preventing cross-layer and
    multi-target collisions while directly leveraging libopenqpep's 4-way AVX2/portable SIMD
    C99 WOTS+ and zero-heap O(h') TreeHash kernels (`qhs_c.c`) with 100% bit-exact Pure-Python
    fallback under `OPENQPEP_DISABLE_NATIVE=1`.
  - Every FORS leaf, internal Merkle node, and compressed FORS public key binds
    (pub_seed, idx_tree, idx_leaf, tree_i, level, node_idx) via tweakable qSponge-512 hashes.
  - All d independent XMSS hypertree layers execute in parallel across CPU cores via GIL-released
    C99 TreeHash, yielding bit-for-bit identical signatures across workers=1, workers=N, Native C99,
    and Pure Python.
  - Enforces FIPS 204/205-style hedged signing by default (immune to stuck/weak RNGs),
    SecretBuffer scrubbing of every secret seed and FORS key, and mandatory Verify-Before-Emit
    Fault-Guard (`QPEPFaultGuardError`).
  - Uses strictly disjoint 4-byte wire header (`b"QH2" + profile_id`, 68 B PK / 100 B SK) so
    v1.0.0–v1.2.x single-tree XMSS keys (65 B PK / 97 B SK) and Golden KATs remain 100% untouched.
"""
import concurrent.futures
import dataclasses
import os
import struct
from typing import Dict, List, Optional, Tuple

from ..exceptions import QPEPFaultGuardError
from ..native.loader import (
    is_native_available,
    native_qhs_treehash_subtree,
    native_qhs_wots_pk_from_sig,
    native_qhs_wots_sign,
)
from ..primitives.consttime import ct_eq
from ..primitives.qsponge import qsponge_512, qsponge_var
from ..primitives.zeroize import SecretBuffer

QHS2_MAGIC = b"QH2"
QHS2_N = 32
QHS2_WOTS_W = 16
QHS2_WOTS_LEN = 67
QHS2_WOTS_SIG_BYTES = QHS2_WOTS_LEN * QHS2_N  # 2,144 bytes
QHS2_PK_BYTES = 4 + 32 + 32                   # 68 bytes
QHS2_SK_BYTES = 4 + 32 + 32 + 32              # 100 bytes

# Immutable v1.3.1 cryptographic domain separation tags (NEVER modify across v1.x/v2.x)
_DOM_SUBTREE_SK  = b"CALYX-QHS2-SUBTREE-SK-v1.3.0|"
_DOM_SUBTREE_PUB = b"CALYX-QHS2-SUBTREE-PUB-v1.3.0|"
_DOM_FORS_SK     = b"CALYX-QHS2-FORS-SK-v1.3.0|"
_DOM_FORS_LEAF   = b"CALYX-QHS2-FORS-LEAF-v1.3.0|"
_DOM_FORS_NODE   = b"CALYX-QHS2-FORS-NODE-v1.3.0|"
_DOM_FORS_PK     = b"CALYX-QHS2-FORS-PK-v1.3.0|"
_DOM_HEDGE       = b"CALYX-QHS2-HEDGE-v1.3.0|"
_DOM_DET         = b"CALYX-QHS2-DET-v1.3.0|"
_DOM_MSG         = b"CALYX-QHS2-MSG-v1.3.0|"


@dataclasses.dataclass(frozen=True)
class QHS2Profile:
    """Immutable parameter set for QHS-512 v2 (FORS + d-layer XMSS Hypertree)."""
    name: str
    profile_id: int
    height: int          # Total hypertree height h = d * h_prime (32, 48, 64)
    layers: int          # Number of XMSS hypertree layers d
    subtree_height: int  # Height h_prime of each XMSS subtree (4 -> 16 leaves/layer)
    fors_trees: int      # Number of FORS trees k
    fors_height: int     # Height a of each FORS tree (8 -> 256 leaves/tree)
    n: int = QHS2_N

    @property
    def fors_leaves(self) -> int:
        return 1 << self.fors_height

    @property
    def fors_digest_bits(self) -> int:
        return self.fors_trees * self.fors_height

    @property
    def fors_sig_bytes(self) -> int:
        return self.fors_trees * (1 + self.fors_height) * self.n

    @property
    def layer_sig_bytes(self) -> int:
        return QHS2_WOTS_SIG_BYTES + self.subtree_height * self.n

    @property
    def ht_sig_bytes(self) -> int:
        return self.layers * self.layer_sig_bytes

    @property
    def sig_bytes(self) -> int:
        return 4 + 32 + self.fors_sig_bytes + self.ht_sig_bytes


QHS2_PROFILES: Dict[str, QHS2Profile] = {
    "QHS2-H32": QHS2Profile(
        name="QHS2-H32", profile_id=0x20, height=32, layers=8, subtree_height=4, fors_trees=16, fors_height=8
    ),
    "QHS2-H48": QHS2Profile(
        name="QHS2-H48", profile_id=0x30, height=48, layers=12, subtree_height=4, fors_trees=24, fors_height=8
    ),
    "QHS2-H64": QHS2Profile(
        name="QHS2-H64", profile_id=0x40, height=64, layers=16, subtree_height=4, fors_trees=32, fors_height=8
    ),
}

QHS2_PROFILE_BY_ID: Dict[int, QHS2Profile] = {p.profile_id: p for p in QHS2_PROFILES.values()}
QHS2_PROFILE_BY_HEIGHT: Dict[int, QHS2Profile] = {p.height: p for p in QHS2_PROFILES.values()}
DEFAULT_QHS2_PROFILE = "QHS2-H64"


def resolve_qhs2_profile(profile: str) -> QHS2Profile:
    """Resolves a profile name ('QHS2-H32', 'QHS2-H48', 'QHS2-H64', or alias 'h32'/'32')."""
    if isinstance(profile, QHS2Profile):
        return profile
    if not isinstance(profile, str):
        raise ValueError(f"QHS-512 v2 profile must be a string, got {type(profile).__name__}.")
    key = profile.strip().upper()
    if key in QHS2_PROFILES:
        return QHS2_PROFILES[key]
    alias_map = {"H32": "QHS2-H32", "32": "QHS2-H32", "H48": "QHS2-H48", "48": "QHS2-H48", "H64": "QHS2-H64", "64": "QHS2-H64"}
    if key in alias_map:
        return QHS2_PROFILES[alias_map[key]]
    raise ValueError(f"Unknown QHS-512 v2 profile {profile!r}; expected one of {sorted(QHS2_PROFILES)}.")


def is_qhs2_public_key(pk: bytes) -> bool:
    return (
        isinstance(pk, (bytes, bytearray, memoryview))
        and len(pk) == QHS2_PK_BYTES
        and bytes(pk[:3]) == QHS2_MAGIC
        and int(pk[3]) in QHS2_PROFILE_BY_ID
    )


def is_qhs2_secret_key(sk: bytes) -> bool:
    return (
        isinstance(sk, (bytes, bytearray, memoryview))
        and len(sk) == QHS2_SK_BYTES
        and bytes(sk[:3]) == QHS2_MAGIC
        and int(sk[3]) in QHS2_PROFILE_BY_ID
    )


def _derive_subtree_pub_seed(pub_seed: bytes, layer: int, tree_addr: int) -> bytes:
    return qsponge_512(_DOM_SUBTREE_PUB + pub_seed + struct.pack(">BQ", layer, tree_addr))[:QHS2_N]


def _derive_subtree_sk_seed(sk_seed: bytes, pub_seed: bytes, layer: int, tree_addr: int) -> bytes:
    return qsponge_512(_DOM_SUBTREE_SK + sk_seed + pub_seed + struct.pack(">BQ", layer, tree_addr))[:QHS2_N]


def _msg_to_base_w(msg_digest32: bytes) -> List[int]:
    digits: List[int] = []
    for b in msg_digest32:
        digits.append((b >> 4) & 0x0F)
        digits.append(b & 0x0F)
    csum = sum((QHS2_WOTS_W - 1) - d for d in digits)
    digits.append((csum >> 8) & 0x0F)
    digits.append((csum >> 4) & 0x0F)
    digits.append(csum & 0x0F)
    return digits


def _wots_chain_py(x: bytes, start: int, steps: int, pub_seed: bytes, leaf_idx: int, chain_idx: int) -> bytes:
    cur = x
    for s in range(start, start + steps):
        cur = qsponge_512(
            b"CALYX-QHS-CHAIN|" + pub_seed + struct.pack(">IHB", leaf_idx, chain_idx, s) + cur
        )[:QHS2_N]
    return cur


def _wots_pk_from_sk_seed_py(sk_seed: bytes, pub_seed: bytes, leaf_idx: int) -> bytes:
    nodes = []
    for i in range(QHS2_WOTS_LEN):
        sk_i = qsponge_var(b"CALYX-QHS-WOTS-SK|" + sk_seed + struct.pack(">IH", leaf_idx, i), QHS2_N)
        nodes.append(_wots_chain_py(sk_i, 0, QHS2_WOTS_W - 1, pub_seed, leaf_idx, i))
    return qsponge_512(b"CALYX-QHS-WOTS-PK|" + pub_seed + struct.pack(">I", leaf_idx) + b"".join(nodes))[:QHS2_N]


def _xmss_subtree_root_and_auth(
    sk_seed: bytes,
    pub_seed: bytes,
    layer: int,
    tree_addr: int,
    h_prime: int,
    *,
    target_leaf: int = 0,
    capture_auth: bool = False,
) -> Tuple[bytes, bytes]:
    """
    Computes (root32, auth_bytes) for one height-h' XMSS subtree at (layer, tree_addr).
    Automatically accelerates via C99 4-way SIMD `native_qhs_treehash_subtree` with
    bit-exact Pure-Python fallback under `OPENQPEP_DISABLE_NATIVE=1`.
    """
    sub_pub = _derive_subtree_pub_seed(pub_seed, layer, tree_addr)
    with SecretBuffer(_derive_subtree_sk_seed(sk_seed, pub_seed, layer, tree_addr)) as sub_sk_buf:
        sub_sk = sub_sk_buf.as_bytes()
        nat = native_qhs_treehash_subtree(
            sub_sk,
            sub_pub,
            0,
            h_prime,
            target_leaf=target_leaf if capture_auth else 0,
            capture_auth=capture_auth,
        )
        if nat is not None:
            return nat

        num_leaves = 1 << h_prime
        cur = [_wots_pk_from_sk_seed_py(sub_sk, sub_pub, idx) for idx in range(num_leaves)]
        auth_parts: List[bytes] = []
        idx = target_leaf
        while len(cur) > 1:
            if capture_auth:
                auth_parts.append(cur[idx ^ 1])
            nxt = []
            for i in range(0, len(cur), 2):
                nxt.append(qsponge_512(b"CALYX-QHS-NODE|" + sub_pub + cur[i] + cur[i + 1])[:QHS2_N])
            cur = nxt
            idx //= 2
        return cur[0], (b"".join(auth_parts) if capture_auth else b"")


def _xmss_wots_sign_layer(
    sk_seed: bytes,
    pub_seed: bytes,
    layer: int,
    tree_addr: int,
    leaf_idx: int,
    msg32: bytes,
) -> bytes:
    """Produces a 2,144-byte WOTS+ signature on `msg32` at hypertree node (layer, tree_addr, leaf_idx)."""
    sub_pub = _derive_subtree_pub_seed(pub_seed, layer, tree_addr)
    with SecretBuffer(_derive_subtree_sk_seed(sk_seed, pub_seed, layer, tree_addr)) as sub_sk_buf:
        sub_sk = sub_sk_buf.as_bytes()
        nat_sig = native_qhs_wots_sign(sub_sk, sub_pub, leaf_idx, msg32)
        if nat_sig is not None:
            return nat_sig

        digits = _msg_to_base_w(msg32)
        parts: List[bytes] = []
        for i, d in enumerate(digits):
            sk_i = qsponge_var(b"CALYX-QHS-WOTS-SK|" + sub_sk + struct.pack(">IH", leaf_idx, i), QHS2_N)
            parts.append(_wots_chain_py(sk_i, 0, d, sub_pub, leaf_idx, i))
        return b"".join(parts)


def _xmss_verify_layer_root(
    wots_sig: bytes,
    auth_bytes: bytes,
    msg32: bytes,
    pub_seed: bytes,
    layer: int,
    tree_addr: int,
    leaf_idx: int,
    h_prime: int,
) -> bytes:
    """Recovers the 32-byte XMSS subtree root from (wots_sig, auth_bytes, msg32) at (layer, tree_addr, leaf_idx)."""
    sub_pub = _derive_subtree_pub_seed(pub_seed, layer, tree_addr)
    cur = native_qhs_wots_pk_from_sig(wots_sig, msg32, sub_pub, leaf_idx)
    if cur is None:
        digits = _msg_to_base_w(msg32)
        nodes: List[bytes] = []
        for i, d in enumerate(digits):
            sig_i = wots_sig[i * QHS2_N : (i + 1) * QHS2_N]
            nodes.append(_wots_chain_py(sig_i, d, (QHS2_WOTS_W - 1) - d, sub_pub, leaf_idx, i))
        cur = qsponge_512(b"CALYX-QHS-WOTS-PK|" + sub_pub + struct.pack(">I", leaf_idx) + b"".join(nodes))[:QHS2_N]

    idx = leaf_idx
    for lvl in range(h_prime):
        sib = auth_bytes[lvl * QHS2_N : (lvl + 1) * QHS2_N]
        if idx & 1 == 0:
            cur = qsponge_512(b"CALYX-QHS-NODE|" + sub_pub + cur + sib)[:QHS2_N]
        else:
            cur = qsponge_512(b"CALYX-QHS-NODE|" + sub_pub + sib + cur)[:QHS2_N]
        idx >>= 1
    return cur


def _split_message_digest(
    profile: QHS2Profile,
    opt_rand: bytes,
    pub_seed: bytes,
    pk_root: bytes,
    message: bytes,
) -> Tuple[List[int], int, int]:
    """
    Expands (profile_id, opt_rand, pub_seed, pk_root, message) via qSponge-XOF into:
      - fors_indices: k integers in 0..(2^a - 1)
      - idx_tree:     (h - h')-bit bottom-layer XMSS tree address
      - idx_leaf:     h'-bit bottom-layer XMSS leaf index
    """
    fors_bytes = (profile.fors_digest_bits + 7) // 8
    raw = qsponge_var(
        _DOM_MSG + bytes([profile.profile_id]) + opt_rand + pub_seed + pk_root + message,
        fors_bytes + 8 + 1,
    )
    if profile.fors_height == 8:
        fors_indices = list(raw[: profile.fors_trees])
    else:
        fors_indices = []
        bit_buf = int.from_bytes(raw[:fors_bytes], "big")
        total_bits = fors_bytes * 8
        mask = (1 << profile.fors_height) - 1
        for i in range(profile.fors_trees):
            shift = total_bits - (i + 1) * profile.fors_height
            fors_indices.append((bit_buf >> shift) & mask)

    tree_bits = profile.height - profile.subtree_height
    raw_tree = int.from_bytes(raw[fors_bytes : fors_bytes + 8], "big")
    idx_tree = raw_tree & ((1 << tree_bits) - 1) if tree_bits > 0 else 0
    idx_leaf = raw[fors_bytes + 8] & ((1 << profile.subtree_height) - 1)
    return fors_indices, idx_tree, idx_leaf


def _fors_sk_val(sk_seed: bytes, pub_seed: bytes, idx_tree: int, idx_leaf: int, tree_i: int, leaf_j: int) -> bytes:
    return qsponge_512(
        _DOM_FORS_SK + sk_seed + pub_seed + struct.pack(">QIHH", idx_tree, idx_leaf, tree_i, leaf_j)
    )[:QHS2_N]


def _fors_leaf_hash(pub_seed: bytes, idx_tree: int, idx_leaf: int, tree_i: int, leaf_j: int, sk_val: bytes) -> bytes:
    return qsponge_512(
        _DOM_FORS_LEAF + pub_seed + struct.pack(">QIHH", idx_tree, idx_leaf, tree_i, leaf_j) + sk_val
    )[:QHS2_N]


def _fors_node_hash(
    pub_seed: bytes,
    idx_tree: int,
    idx_leaf: int,
    tree_i: int,
    level: int,
    node_idx: int,
    left: bytes,
    right: bytes,
) -> bytes:
    return qsponge_512(
        _DOM_FORS_NODE + pub_seed + struct.pack(">QIHBH", idx_tree, idx_leaf, tree_i, level, node_idx) + left + right
    )[:QHS2_N]


def _fors_sign_and_pk(
    profile: QHS2Profile,
    sk_seed: bytes,
    pub_seed: bytes,
    idx_tree: int,
    idx_leaf: int,
    fors_indices: List[int],
) -> Tuple[bytes, bytes]:
    """
    Computes the FORS signature and compressed 32-byte FORS public key for (idx_tree, idx_leaf).
    Returns (fors_sig_bytes, fors_pk32).
    """
    sig_parts: List[bytes] = []
    roots: List[bytes] = []
    t_leaves = profile.fors_leaves
    a = profile.fors_height
    addr_prefix = struct.pack(">QI", idx_tree, idx_leaf)
    dom_leaf_base = _DOM_FORS_LEAF + pub_seed + addr_prefix
    dom_node_base = _DOM_FORS_NODE + pub_seed + addr_prefix
    pack_hh = struct.Struct(">HH").pack
    pack_hbh = struct.Struct(">HBH").pack

    with SecretBuffer(_DOM_FORS_SK + sk_seed + pub_seed + addr_prefix) as dom_sk_buf:
        dom_sk_base = dom_sk_buf.as_bytes()
        for tree_i, target_j in enumerate(fors_indices):
            cur: List[bytes] = []
            target_sk = b""
            for j in range(t_leaves):
                hh = pack_hh(tree_i, j)
                sk_j = qsponge_512(dom_sk_base + hh)[:QHS2_N]
                if j == target_j:
                    target_sk = sk_j
                cur.append(qsponge_512(dom_leaf_base + hh + sk_j)[:QHS2_N])

            sig_parts.append(target_sk)
            idx = target_j
            for lvl in range(1, a + 1):
                sig_parts.append(cur[idx ^ 1])
                nxt: List[bytes] = []
                for p_idx in range(0, len(cur), 2):
                    nxt.append(
                        qsponge_512(dom_node_base + pack_hbh(tree_i, lvl, p_idx >> 1) + cur[p_idx] + cur[p_idx + 1])[:QHS2_N]
                    )
                cur = nxt
                idx >>= 1
            roots.append(cur[0])

    fors_pk = qsponge_512(_DOM_FORS_PK + pub_seed + addr_prefix + b"".join(roots))[:QHS2_N]
    return b"".join(sig_parts), fors_pk


def _fors_pk_from_sig(
    profile: QHS2Profile,
    fors_sig: bytes,
    pub_seed: bytes,
    idx_tree: int,
    idx_leaf: int,
    fors_indices: List[int],
) -> bytes:
    """Recovers the 32-byte FORS public key from a FORS signature and message indices."""
    a = profile.fors_height
    per_tree = (1 + a) * QHS2_N
    roots: List[bytes] = []

    for tree_i, target_j in enumerate(fors_indices):
        off = tree_i * per_tree
        sk_val = fors_sig[off : off + QHS2_N]
        cur = _fors_leaf_hash(pub_seed, idx_tree, idx_leaf, tree_i, target_j, sk_val)
        idx = target_j
        for lvl in range(1, a + 1):
            sib = fors_sig[off + lvl * QHS2_N : off + (lvl + 1) * QHS2_N]
            parent_idx = idx >> 1
            if idx & 1 == 0:
                cur = _fors_node_hash(pub_seed, idx_tree, idx_leaf, tree_i, lvl, parent_idx, cur, sib)
            else:
                cur = _fors_node_hash(pub_seed, idx_tree, idx_leaf, tree_i, lvl, parent_idx, sib, cur)
            idx = parent_idx
        roots.append(cur)

    return qsponge_512(_DOM_FORS_PK + pub_seed + struct.pack(">QI", idx_tree, idx_leaf) + b"".join(roots))[:QHS2_N]


class FORSHypertreeEngine:
    """
    QHS-512 v2: Stateless Multi-Layer FORS + d-Layer XMSS Hypertree Signature Engine
    (FIPS 205 / SLH-DSA class over 24-round qSponge-512).
    Supports QHS2-H32 (2^32), QHS2-H48 (2^48), and QHS2-H64 (2^64) profiles.
    """

    PROFILES = QHS2_PROFILES

    @staticmethod
    def keygen(profile: str = DEFAULT_QHS2_PROFILE) -> Tuple[bytes, bytes]:
        """
        Generates a QHS-512 v2 keypair (68-byte PK, 100-byte SK) by computing the single
        top-layer XMSS subtree root (layer = d - 1, tree_addr = 0).
        """
        prof = resolve_qhs2_profile(profile)
        sk_seed = os.urandom(QHS2_N)
        pub_seed = os.urandom(QHS2_N)

        with SecretBuffer(sk_seed) as sk_buf:
            sk_raw = sk_buf.as_bytes()
            top_root, _ = _xmss_subtree_root_and_auth(
                sk_raw,
                pub_seed,
                prof.layers - 1,
                0,
                prof.subtree_height,
                capture_auth=False,
            )
            hdr = QHS2_MAGIC + bytes([prof.profile_id])
            pk = hdr + pub_seed + top_root
            sk = hdr + sk_raw + pub_seed + top_root
            return pk, sk

    @staticmethod
    def sign(
        sk: bytes,
        message: bytes,
        *,
        hedged: bool = True,
        rnd: Optional[bytes] = None,
        workers: int = 0,
    ) -> bytes:
        """
        Signs `message` under QHS-512 v2 (FORS + d-layer XMSS Hypertree):
          - Default `hedged=True` mixes fresh 32-byte CSPRNG entropy with (sk_seed, pub_seed,
            pk_root, profile_id, message) to resist both weak/stuck RNGs and fault attacks.
          - Parallelizes all d independent XMSS hypertree layers across CPU cores when native
            C99 acceleration is active (`workers=0` auto, `workers=1` single-threaded).
          - Enforces mandatory Verify-Before-Emit Fault-Guard (`QPEPFaultGuardError`).
        """
        if not is_qhs2_secret_key(sk):
            raise ValueError("Invalid QHS-512 v2 secret key format or length (expected 100 bytes with 'QH2' header).")
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise ValueError("QHS-512 v2 message must be bytes-like.")
        if rnd is not None:
            if not isinstance(rnd, (bytes, bytearray, memoryview)) or len(rnd) != QHS2_N:
                raise ValueError("QHS-512 v2 hedged signing rnd must be exactly 32 bytes.")

        msg_b = bytes(message)
        with SecretBuffer(sk) as sk_buf:
            with sk_buf.view() as mv:
                profile_id = int(mv[3])
                prof = QHS2_PROFILE_BY_ID[profile_id]
                sk_seed = bytes(mv[4:36])
                pub_seed = bytes(mv[36:68])
                pk_root = bytes(mv[68:100])

            if hedged:
                with SecretBuffer(os.urandom(QHS2_N) if rnd is None else bytes(rnd)) as rnd_buf:
                    opt_rand = qsponge_512(
                        _DOM_HEDGE + sk_seed + rnd_buf.as_bytes() + pub_seed + pk_root + bytes([profile_id]) + msg_b
                    )[:QHS2_N]
            else:
                opt_rand = qsponge_512(
                    _DOM_DET + sk_seed + pub_seed + pk_root + bytes([profile_id]) + msg_b
                )[:QHS2_N]

            fors_indices, idx_tree, idx_leaf = _split_message_digest(prof, opt_rand, pub_seed, pk_root, msg_b)

            # 1. Sign message digest with FORS at bottom hypertree leaf (idx_tree, idx_leaf)
            fors_sig, fors_pk = _fors_sign_and_pk(prof, sk_seed, pub_seed, idx_tree, idx_leaf, fors_indices)

            # 2. Precompute independent (layer, tree_addr, leaf_idx) coordinates for all d XMSS layers
            layer_coords: List[Tuple[int, int, int]] = []
            cur_tree = idx_tree
            cur_leaf = idx_leaf
            leaf_mask = (1 << prof.subtree_height) - 1
            for layer in range(prof.layers):
                layer_coords.append((layer, cur_tree, cur_leaf))
                cur_leaf = cur_tree & leaf_mask
                cur_tree >>= prof.subtree_height

            # 3. Build all d XMSS subtree (root_L, auth_L) — parallelized across CPU cores under native C99
            cpu_cnt = workers if workers > 0 else (os.cpu_count() or 1)
            use_parallel = (
                is_native_available()
                and cpu_cnt > 1
                and workers != 1
                and os.environ.get("OPENQPEP_DETERMINISTIC_KAT") != "1"
            )

            layer_trees: List[Tuple[bytes, bytes]] = [(b"", b"")] * prof.layers
            if use_parallel:
                def _build_layer(item: Tuple[int, int, int]) -> Tuple[int, bytes, bytes]:
                    l_idx, t_addr, l_leaf = item
                    rt, auth = _xmss_subtree_root_and_auth(
                        sk_seed,
                        pub_seed,
                        l_idx,
                        t_addr,
                        prof.subtree_height,
                        target_leaf=l_leaf,
                        capture_auth=True,
                    )
                    return l_idx, rt, auth

                with concurrent.futures.ThreadPoolExecutor(max_workers=min(cpu_cnt, prof.layers)) as pool:
                    for l_idx, rt, auth in pool.map(_build_layer, layer_coords):
                        layer_trees[l_idx] = (rt, auth)
            else:
                for l_idx, t_addr, l_leaf in layer_coords:
                    layer_trees[l_idx] = _xmss_subtree_root_and_auth(
                        sk_seed,
                        pub_seed,
                        l_idx,
                        t_addr,
                        prof.subtree_height,
                        target_leaf=l_leaf,
                        capture_auth=True,
                    )

            # 4. Chain WOTS+ signatures up the d-layer hypertree: layer 0 signs fors_pk, layer L signs root_{L-1}
            ht_parts: List[bytes] = []
            cur_msg = fors_pk
            for l_idx, t_addr, l_leaf in layer_coords:
                wots_sig = _xmss_wots_sign_layer(sk_seed, pub_seed, l_idx, t_addr, l_leaf, cur_msg)
                rt, auth = layer_trees[l_idx]
                ht_parts.append(wots_sig)
                ht_parts.append(auth)
                cur_msg = rt

            hdr = QHS2_MAGIC + bytes([profile_id])
            sig_out = hdr + opt_rand + fors_sig + b"".join(ht_parts)
            pk_rebuilt = hdr + pub_seed + pk_root

        # Mandatory Verify-Before-Emit Fault-Guard (catches corrupted sk_root, CPU faults, or bit-flips)
        if not FORSHypertreeEngine.verify(pk_rebuilt, msg_b, sig_out):
            raise QPEPFaultGuardError(
                "QHS-512 v2 FORS+Hypertree Fault-Injection Guard triggered: signature failed internal verification."
            )
        return sig_out

    @staticmethod
    def verify(pk: bytes, message: bytes, signature: bytes) -> bool:
        """Constant-time verification of a QHS-512 v2 (FORS + d-layer XMSS Hypertree) signature."""
        if not is_qhs2_public_key(pk):
            return False
        if not isinstance(message, (bytes, bytearray, memoryview)):
            return False
        if not isinstance(signature, (bytes, bytearray, memoryview)):
            return False

        pk_b = bytes(pk)
        sig_b = bytes(signature)
        msg_b = bytes(message)
        profile_id = pk_b[3]
        prof = QHS2_PROFILE_BY_ID[profile_id]

        if len(sig_b) != prof.sig_bytes:
            return False
        if not ct_eq(sig_b[:4], pk_b[:4]):
            return False

        pub_seed = pk_b[4:36]
        expected_root = pk_b[36:68]
        opt_rand = sig_b[4:36]

        fors_end = 36 + prof.fors_sig_bytes
        fors_sig = sig_b[36:fors_end]
        ht_sig = sig_b[fors_end:]

        fors_indices, idx_tree, idx_leaf = _split_message_digest(prof, opt_rand, pub_seed, expected_root, msg_b)

        # 1. Reconstruct 32-byte FORS public key from FORS signature
        cur_node = _fors_pk_from_sig(prof, fors_sig, pub_seed, idx_tree, idx_leaf, fors_indices)

        # 2. Walk all d XMSS hypertree layers from layer 0 up to top root (layer d - 1, tree_addr = 0)
        cur_tree = idx_tree
        cur_leaf = idx_leaf
        leaf_mask = (1 << prof.subtree_height) - 1
        layer_stride = prof.layer_sig_bytes

        for layer in range(prof.layers):
            off = layer * layer_stride
            wots_sig = ht_sig[off : off + QHS2_WOTS_SIG_BYTES]
            auth_bytes = ht_sig[off + QHS2_WOTS_SIG_BYTES : off + layer_stride]
            cur_node = _xmss_verify_layer_root(
                wots_sig,
                auth_bytes,
                cur_node,
                pub_seed,
                layer,
                cur_tree,
                cur_leaf,
                prof.subtree_height,
            )
            cur_leaf = cur_tree & leaf_mask
            cur_tree >>= prof.subtree_height

        return ct_eq(cur_node, expected_root)
