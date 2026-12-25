"""Minimal RFC 8032 Ed25519 in pure Python (stdlib only).

Why this file exists: the `.cpk` tooling must run on a bare `python -3.13`
install with **zero third-party packages**.  `cryptography` is not part of the
CPython distribution, so `tools/verify_rpkg.py` would otherwise need a pip install
before a community user could sign a plugin pack.

The implementation follows RFC 8032 §5.1 (key generation), §5.1.6 (signing) and
§5.1.7 (verification) using extended twisted-Edwards coordinates
(``(X, Y, Z, T)``) so scalar multiplication needs no modular inversion per
point addition.  It is **not** constant time; it is a signing/verification
helper for a build tool, never a server-side secret store.

Public API
----------
``generate_keypair(seed=None) -> (public_key_bytes, seed_bytes)``
``public_key(seed) -> bytes``
``sign(seed, message) -> bytes``
``verify(public_key, message, signature) -> bool``
``openssh_public_key(seed, comment="") -> bytes``
``openssh_private_key(seed, comment="") -> bytes``

``seed`` is the 32-byte RFC 8032 private seed (what Go calls
``ed25519.PrivateKey[:32]``); the 64-byte Go form is ``seed + public_key``.
"""
from __future__ import annotations

import base64
import hashlib
import os
import struct

__all__ = [
    "generate_keypair",
    "public_key",
    "sign",
    "verify",
    "is_low_order_point",
    "openssh_public_key",
    "openssh_private_key",
    "KEY_SIZE",
    "SIGNATURE_SIZE",
]

KEY_SIZE = 32
SIGNATURE_SIZE = 64

# Curve constants (RFC 8032 §5.1).
_P = 2**255 - 19
_Q = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)

_ZERO = (0, 1, 1, 0)  # neutral element in extended coordinates


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _x_recover(y: int) -> int:
    """Recover the x coordinate from y (RFC 8032 §5.1.3)."""
    y2 = y * y % _P
    x2 = (y2 - 1) * _inv(_D * y2 + 1) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        raise ValueError("ed25519: point is not on the curve")
    return x


def _base_point() -> tuple[int, int, int, int]:
    by = 4 * _inv(5) % _P
    bx = _x_recover(by)
    if bx & 1:
        bx = _P - bx
    return (bx, by, 1, bx * by % _P)


_BASE = _base_point()


def _add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """Extended-coordinate addition for a = -1 twisted Edwards curves."""
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    result = _ZERO
    while scalar > 0:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _t = point
    zi = _inv(z)
    x, y = x * zi % _P, y * zi % _P
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(KEY_SIZE, "little")


def _decode(data: bytes) -> tuple[int, int, int, int]:
    if len(data) != KEY_SIZE:
        raise ValueError("ed25519: point must be 32 bytes")
    raw = int.from_bytes(data, "little")
    sign = raw >> 255
    y = raw & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("ed25519: non-canonical y coordinate")
    x = _x_recover(y)
    if x == 0 and sign:
        raise ValueError("ed25519: non-canonical x coordinate")
    if x & 1 != sign:
        x = _P - x
    return (x, y, 1, x * y % _P)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _expand(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != KEY_SIZE:
        raise ValueError("ed25519: seed must be 32 bytes")
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8  # clear the low 3 bits
    a |= 1 << 254  # set the second highest bit
    return a, h[32:]


def public_key(seed: bytes) -> bytes:
    """Derive the 32-byte public key from a 32-byte RFC 8032 seed."""
    a, _prefix = _expand(seed)
    return _encode(_mul(_BASE, a))


def generate_keypair(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Return ``(public_key, seed)``.  A fresh random seed is used by default."""
    if seed is None:
        seed = os.urandom(KEY_SIZE)
    if len(seed) != KEY_SIZE:
        raise ValueError("ed25519: seed must be 32 bytes")
    return public_key(seed), seed


def sign(seed: bytes, message: bytes) -> bytes:
    """Return the 64-byte RFC 8032 signature of ``message``."""
    a, prefix = _expand(seed)
    pub = _encode(_mul(_BASE, a))
    r = int.from_bytes(_sha512(prefix + message), "little") % _Q
    r_enc = _encode(_mul(_BASE, r))
    k = int.from_bytes(_sha512(r_enc + pub + message), "little") % _Q
    s = (r + k * a) % _Q
    return r_enc + s.to_bytes(KEY_SIZE, "little")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature.  Returns False for any malformed input."""
    try:
        if len(public) != KEY_SIZE or len(signature) != SIGNATURE_SIZE:
            return False
        r_enc = signature[:KEY_SIZE]
        s = int.from_bytes(signature[KEY_SIZE:], "little")
        if s >= _Q:
            return False
        a_point = _decode(public)
        r_point = _decode(r_enc)
        k = int.from_bytes(_sha512(r_enc + public + message), "little") % _Q
        # S*B == R + k*A
        return _encode(_mul(_BASE, s)) == _encode(_add(r_point, _mul(a_point, k)))
    except (ValueError, OverflowError):
        return False


# ---------------------------------------------------------------------------
# Small-order point rejection (key-enrollment hardening)
# ---------------------------------------------------------------------------
# The eight canonical encodings of the Ed25519 small-order subgroup.  Accepting
# one of these as an enrollment key enables signature malleability / identity
# confusion, so callers reject them before persisting a public key.
_SMALL_ORDER_POINTS = frozenset(bytes.fromhex(value) for value in (
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39c7c3090566ed1a3f7896",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39c7c3090566ed1a3f7816",
))


def is_low_order_point(pub: bytes) -> bool:
    """True when ``pub`` is one of the eight small-order curve points."""
    if not isinstance(pub, (bytes, bytearray)) or len(pub) != KEY_SIZE:
        return True
    return bytes(pub) in _SMALL_ORDER_POINTS


# ---------------------------------------------------------------------------
# OpenSSH key encoding (so `ssh -i <file>` works without shelling out)
# ---------------------------------------------------------------------------

_OPENSSH_MAGIC = b"openssh-key-v1\x00"


def _ssh_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def openssh_public_key(seed: bytes, comment: str = "") -> bytes:
    """Return one ``authorized_keys`` line (with trailing newline)."""
    wire = _ssh_string(b"ssh-ed25519") + _ssh_string(public_key(seed))
    body = base64.b64encode(wire).decode("ascii")
    line = "ssh-ed25519 " + body
    if comment:
        line += " " + comment
    return (line + "\n").encode("utf-8")


def openssh_private_key(seed: bytes, comment: str = "") -> bytes:
    """Serialise an unencrypted OpenSSH-format Ed25519 private key.

    The layout is the one consumed by OpenSSH/dropbear::

        "openssh-key-v1\\0" || ciphername "none" || kdfname "none" ||
        kdfoptions "" || uint32 nkeys=1 || string public_blob ||
        string private_blob

    The private blob is ``check||check||"ssh-ed25519"||pub||seed||pub||comment||pad``
    where the padding is ``1, 2, 3, ...`` up to a multiple of 8 bytes.  Note
    that OpenSSH stores the *private* field as ``seed || public`` (64 bytes),
    matching Go's ``ed25519.PrivateKey`` layout.
    """
    pub = public_key(seed)
    check = int.from_bytes(os.urandom(4), "big")
    private = (
        struct.pack(">II", check, check)
        + _ssh_string(b"ssh-ed25519")
        + _ssh_string(pub)
        + _ssh_string(seed + pub)
        + _ssh_string(comment.encode("utf-8"))
    )
    pad = 1
    while len(private) % 8:
        private += bytes([pad])
        pad += 1
    blob = (
        _OPENSSH_MAGIC
        + _ssh_string(b"none")
        + _ssh_string(b"none")
        + _ssh_string(b"")
        + struct.pack(">I", 1)
        + _ssh_string(_ssh_string(b"ssh-ed25519") + _ssh_string(pub))
        + _ssh_string(private)
    )
    b64 = base64.b64encode(blob).decode("ascii")
    lines = [b64[i:i + 70] for i in range(0, len(b64), 70)]
    text = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + \
        "\n-----END OPENSSH PRIVATE KEY-----\n"
    return text.encode("ascii")
