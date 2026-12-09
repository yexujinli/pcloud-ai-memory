"""PENC2 authenticated encrypted object format (v0.3 §3.2).

This module implements the byte format only. Key selection, id allocation,
quota and publishing live in higher layers. The format is a DEV-02 draft that
still requires the independent cryptography review listed in the task book.
"""

from __future__ import annotations

import io
import os
import struct
from dataclasses import dataclass
from typing import BinaryIO, Callable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"PCM2"
FORMAT_VERSION = 2
CIPHER_AES256_GCM = 1
BLOCK_SIZE = 1_048_576
HEADER_SIZE = 80
TAG_SIZE = 16
HEADER_TAG_SIZE = 16
RESERVED16 = b"\x00" * 16
NONCE_PREFIX = b"\x00" * 4
MAX_BLOCKS = 2**32 - 2
HUMAN_MAX_PLAINTEXT = 2_000_000_000
AI_MAX_PLAINTEXT = 8 * 1024 * 1024

SCOPES = {
    1: "human_final",
    2: "human_chunk",
    3: "ai_version",
    4: "ai_conflict",
    5: "ai_proposal",
}

HEADER = struct.Struct(">4sBBBB I 16s 16s I Q Q 16s")

assert HEADER.size == HEADER_SIZE


class Penc2Error(RuntimeError):
    """Base class for format/authentication failures."""


class FormatError(Penc2Error):
    pass


class AuthenticationError(Penc2Error):
    pass


class TruncatedError(Penc2Error):
    pass


class SizeError(Penc2Error):
    pass


class ScopeError(Penc2Error):
    pass


class BindingMismatch(Penc2Error):
    pass


def blocks_for(plaintext_size: int) -> int:
    if plaintext_size < 0:
        raise SizeError("plaintext size must be >= 0")
    return 0 if plaintext_size == 0 else (plaintext_size + BLOCK_SIZE - 1) // BLOCK_SIZE


def ciphertext_size(plaintext_size: int, *, max_plaintext: int = HUMAN_MAX_PLAINTEXT) -> int:
    if plaintext_size < 0 or plaintext_size > max_plaintext:
        raise SizeError("plaintext size out of range")
    n = blocks_for(plaintext_size)
    if n > MAX_BLOCKS:
        raise SizeError("too many blocks")
    return HEADER_SIZE + HEADER_TAG_SIZE + plaintext_size + TAG_SIZE * n


def derive_key(master_key: bytes, enc_id: bytes, scope: int, key_id: int) -> bytes:
    if len(master_key) != 32:
        raise ValueError("master key must be 32 bytes")
    if len(enc_id) != 16:
        raise ValueError("enc_id must be 16 bytes")
    if scope not in SCOPES:
        raise ValueError("scope must be 1..5")
    if not 0 <= key_id <= 0xFFFFFFFF:
        raise ValueError("key_id out of range")
    info = b"pcloud/enc/v2/" + bytes([scope]) + key_id.to_bytes(4, "big")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=enc_id, info=info)
    return hkdf.derive(master_key)


@dataclass(frozen=True)
class Penc2Header:
    scope: int
    key_id: int
    enc_id: bytes
    binding_id: bytes
    block_size: int
    plaintext_size: int
    total_blocks: int

    def pack(self) -> bytes:
        return HEADER.pack(
            MAGIC,
            FORMAT_VERSION,
            self.scope,
            CIPHER_AES256_GCM,
            0,
            self.key_id,
            self.enc_id,
            self.binding_id,
            self.block_size,
            self.plaintext_size,
            self.total_blocks,
            RESERVED16,
        )


def parse_header(raw: bytes) -> Penc2Header:
    if len(raw) != HEADER_SIZE:
        raise FormatError("header must be 80 bytes")
    (magic, fmt, scope, cipher, reserved1, key_id, enc_id, binding_id,
     block_size, plaintext_size, total_blocks, reserved2) = HEADER.unpack(raw)
    if magic != MAGIC:
        raise FormatError("bad magic")
    if fmt != FORMAT_VERSION:
        raise FormatError("unknown format version")
    if cipher != CIPHER_AES256_GCM:
        raise FormatError("unknown cipher")
    if reserved1 != 0 or reserved2 != RESERVED16:
        raise FormatError("reserved bytes must be zero")
    if scope not in SCOPES:
        raise FormatError("unknown scope")
    if block_size != BLOCK_SIZE:
        raise FormatError("block size must be 1048576")
    if plaintext_size < 0 or plaintext_size > 2**63 - 1:
        raise FormatError("plaintext size out of range")
    expected_blocks = blocks_for(plaintext_size)
    if total_blocks != expected_blocks:
        raise FormatError("total_blocks does not match plaintext size")
    if total_blocks > MAX_BLOCKS:
        raise FormatError("too many blocks")
    return Penc2Header(
        scope=scope,
        key_id=key_id,
        enc_id=enc_id,
        binding_id=binding_id,
        block_size=block_size,
        plaintext_size=plaintext_size,
        total_blocks=total_blocks,
    )


def inspect_header(raw: bytes) -> dict[str, object]:
    """Return bounded metadata without authenticating anything."""
    header = parse_header(raw[:HEADER_SIZE])
    return {
        "magic": MAGIC.decode("ascii"),
        "format": FORMAT_VERSION,
        "cipher": CIPHER_AES256_GCM,
        "scope": header.scope,
        "scope_name": SCOPES[header.scope],
        "key_id": header.key_id,
        "enc_id": header.enc_id.hex(),
        "binding_id": header.binding_id.hex(),
        "block_size": header.block_size,
        "plaintext_size": header.plaintext_size,
        "total_blocks": header.total_blocks,
        "ciphertext_size": HEADER_SIZE + HEADER_TAG_SIZE + header.plaintext_size + TAG_SIZE * header.total_blocks,
    }


def _read_exact(source: BinaryIO, size: int) -> bytes:
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = source.read(remaining)
        if not chunk:
            raise TruncatedError(f"unexpected EOF, {remaining} bytes missing")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _nonce(counter: int) -> bytes:
    if not 0 <= counter <= 2**64 - 1:
        raise SizeError("nonce counter out of range")
    return NONCE_PREFIX + counter.to_bytes(8, "big")


def _block_aad(header_bytes: bytes, index: int, final: bool, length: int) -> bytes:
    return header_bytes + struct.pack(">Q", index) + bytes([1 if final else 0]) + struct.pack(">I", length)


@dataclass(frozen=True)
class EncryptResult:
    scope: int
    key_id: int
    enc_id: bytes
    binding_id: bytes
    plaintext_size: int
    ciphertext_size: int
    blocks: int


@dataclass(frozen=True)
class DecryptResult:
    scope: int
    key_id: int
    enc_id: bytes
    binding_id: bytes
    plaintext_size: int
    blocks: int


def encrypt_stream(
    source: BinaryIO,
    sink: BinaryIO,
    *,
    expected_size: int,
    scope: int,
    binding_id: bytes,
    key_id: int,
    master_key: bytes,
    enc_id: bytes,
    max_plaintext: int = HUMAN_MAX_PLAINTEXT,
) -> EncryptResult:
    if scope not in SCOPES:
        raise ScopeError(f"unknown scope {scope}")
    if len(binding_id) != 16:
        raise BindingMismatch("binding_id must be 16 bytes")
    if len(enc_id) != 16:
        raise FormatError("enc_id must be 16 bytes")
    total = ciphertext_size(expected_size, max_plaintext=max_plaintext)
    n = blocks_for(expected_size)
    header = Penc2Header(scope, key_id, enc_id, binding_id, BLOCK_SIZE, expected_size, n)
    header_bytes = header.pack()
    key = derive_key(master_key, enc_id, scope, key_id)
    aead = AESGCM(key)

    start = sink.tell() if hasattr(sink, "tell") else None
    sink.write(header_bytes)
    sink.write(aead.encrypt(_nonce(0), b"", header_bytes))

    remaining = expected_size
    for index in range(1, n + 1):
        block_len = min(BLOCK_SIZE, remaining)
        block = _read_exact(source, block_len)
        final = index == n
        aad = _block_aad(header_bytes, index, final, block_len)
        sink.write(aead.encrypt(_nonce(index), block, aad))
        remaining -= block_len
    if source.read(1):
        raise SizeError("source is longer than expected_size")
    if start is not None and sink.tell() - start != total:
        raise SizeError("written ciphertext length does not match C(S)")
    return EncryptResult(scope, key_id, enc_id, binding_id, expected_size, total, n)


def decrypt_range_stream(
    source: BinaryIO,
    sink: BinaryIO,
    *,
    key_for: Callable[[int], bytes],
    expected_scope: int,
    expected_binding_id: bytes,
    expected_total_bytes: int | None,
    start: int,
    length: int,
    max_plaintext: int = HUMAN_MAX_PLAINTEXT,
) -> DecryptResult:
    """Authenticate the header and only the blocks needed for ``[start, start+length)``.

    Blocks outside the requested plaintext range are skipped (seek/read-skip) and
    are NOT authenticated by this call. A full-file ETag/SHA must therefore come
    from the publish-time full verification, never from this range scan.
    """
    if start < 0 or length < 0:
        raise ValueError("range start/length must be >= 0")
    header_bytes = _read_exact(source, HEADER_SIZE)
    header = parse_header(header_bytes)
    if header.scope != expected_scope:
        raise ScopeError(f"unexpected scope {header.scope}")
    if header.binding_id != expected_binding_id:
        raise BindingMismatch("binding_id mismatch")
    if header.plaintext_size > max_plaintext:
        raise SizeError("plaintext exceeds local limit")
    total = HEADER_SIZE + HEADER_TAG_SIZE + header.plaintext_size + TAG_SIZE * header.total_blocks
    if expected_total_bytes is not None and expected_total_bytes != total:
        if expected_total_bytes < total:
            raise TruncatedError("ciphertext is shorter than the header declares")
        raise FormatError("ciphertext length does not match header")
    if start > header.plaintext_size or start + length > header.plaintext_size:
        raise SizeError("range is outside the plaintext")

    master_key = key_for(header.key_id)
    key = derive_key(master_key, header.enc_id, header.scope, header.key_id)
    aead = AESGCM(key)
    header_tag = _read_exact(source, HEADER_TAG_SIZE)
    try:
        aead.decrypt(_nonce(0), header_tag, header_bytes)
    except Exception as exc:  # noqa: BLE001
        raise AuthenticationError("header authentication failed") from exc

    if length == 0:
        return DecryptResult(
            scope=header.scope, key_id=header.key_id, enc_id=header.enc_id,
            binding_id=header.binding_id, plaintext_size=header.plaintext_size,
            blocks=header.total_blocks,
        )

    end = start + length
    remaining = header.plaintext_size
    for index in range(1, header.total_blocks + 1):
        block_len = min(BLOCK_SIZE, remaining)
        block_plain_start = (index - 1) * BLOCK_SIZE
        block_plain_end = block_plain_start + block_len
        block_file_offset = HEADER_SIZE + HEADER_TAG_SIZE + (index - 1) * (BLOCK_SIZE + TAG_SIZE)
        remaining -= block_len
        if block_plain_end <= start:
            if hasattr(source, "seek"):
                source.seek(block_file_offset)
            else:
                _read_exact(source, block_len + TAG_SIZE)
            continue
        if block_plain_start >= end:
            break
        if hasattr(source, "seek"):
            source.seek(block_file_offset)
        payload = _read_exact(source, block_len + TAG_SIZE)
        final = index == header.total_blocks
        aad = _block_aad(header_bytes, index, final, block_len)
        try:
            block = aead.decrypt(_nonce(index), payload, aad)
        except Exception as exc:  # noqa: BLE001
            raise AuthenticationError(f"block {index} authentication failed") from exc
        if len(block) != block_len:
            raise AuthenticationError(f"block {index} length mismatch")
        local_start = max(start - block_plain_start, 0)
        local_end = min(end, block_plain_end) - block_plain_start
        sink.write(block[local_start:local_end])
    return DecryptResult(
        scope=header.scope, key_id=header.key_id, enc_id=header.enc_id,
        binding_id=header.binding_id, plaintext_size=header.plaintext_size,
        blocks=header.total_blocks,
    )


def decrypt_stream(
    source: BinaryIO,
    sink: BinaryIO,
    *,
    key_for: Callable[[int], bytes],
    expected_scope: int,
    expected_binding_id: bytes,
    expected_total_bytes: int | None = None,
    max_plaintext: int = HUMAN_MAX_PLAINTEXT,
) -> DecryptResult:
    header_bytes = _read_exact(source, HEADER_SIZE)
    header = parse_header(header_bytes)
    if header.scope != expected_scope:
        raise ScopeError(f"unexpected scope {header.scope}")
    if header.binding_id != expected_binding_id:
        raise BindingMismatch("binding_id mismatch")
    if header.plaintext_size > max_plaintext:
        raise SizeError("plaintext exceeds local limit")
    total = HEADER_SIZE + HEADER_TAG_SIZE + header.plaintext_size + TAG_SIZE * header.total_blocks
    if expected_total_bytes is not None and expected_total_bytes != total:
        if expected_total_bytes < total:
            raise TruncatedError("ciphertext is shorter than the header declares")
        raise FormatError("ciphertext length does not match header")

    master_key = key_for(header.key_id)
    key = derive_key(master_key, header.enc_id, header.scope, header.key_id)
    aead = AESGCM(key)

    header_tag = _read_exact(source, HEADER_TAG_SIZE)
    try:
        aead.decrypt(_nonce(0), header_tag, header_bytes)
    except Exception as exc:  # noqa: BLE001 - normalized below
        raise AuthenticationError("header authentication failed") from exc

    remaining = header.plaintext_size
    for index in range(1, header.total_blocks + 1):
        block_len = min(BLOCK_SIZE, remaining)
        payload = _read_exact(source, block_len + TAG_SIZE)
        final = index == header.total_blocks
        aad = _block_aad(header_bytes, index, final, block_len)
        try:
            block = aead.decrypt(_nonce(index), payload, aad)
        except Exception as exc:  # noqa: BLE001
            raise AuthenticationError(f"block {index} authentication failed") from exc
        if len(block) != block_len:
            raise AuthenticationError(f"block {index} length mismatch")
        sink.write(block)
        remaining -= block_len
    if source.read(1):
        raise FormatError("trailing bytes after final block")
    return DecryptResult(
        scope=header.scope,
        key_id=header.key_id,
        enc_id=header.enc_id,
        binding_id=header.binding_id,
        plaintext_size=header.plaintext_size,
        blocks=header.total_blocks,
    )


def encrypt_bytes(
    plaintext: bytes,
    *,
    scope: int,
    binding_id: bytes,
    key_id: int,
    master_key: bytes,
    enc_id: bytes,
    max_plaintext: int = AI_MAX_PLAINTEXT,
) -> bytes:
    if len(plaintext) > max_plaintext:
        raise SizeError("plaintext exceeds AI BLOB limit")
    source = io.BytesIO(plaintext)
    sink = io.BytesIO()
    encrypt_stream(
        source,
        sink,
        expected_size=len(plaintext),
        scope=scope,
        binding_id=binding_id,
        key_id=key_id,
        master_key=master_key,
        enc_id=enc_id,
        max_plaintext=max_plaintext,
    )
    return sink.getvalue()


def decrypt_bytes(
    ciphertext: bytes,
    *,
    key_for: Callable[[int], bytes],
    expected_scope: int,
    expected_binding_id: bytes,
    max_plaintext: int = AI_MAX_PLAINTEXT,
) -> bytes:
    source = io.BytesIO(ciphertext)
    sink = io.BytesIO()
    decrypt_stream(
        source,
        sink,
        key_for=key_for,
        expected_scope=expected_scope,
        expected_binding_id=expected_binding_id,
        expected_total_bytes=len(ciphertext),
        max_plaintext=max_plaintext,
    )
    return sink.getvalue()


def new_enc_id() -> bytes:
    return os.urandom(16)


def new_binding_id() -> bytes:
    return os.urandom(16)


__all__ = [
    "AI_MAX_PLAINTEXT",
    "AuthenticationError",
    "BLOCK_SIZE",
    "BindingMismatch",
    "CIPHER_AES256_GCM",
    "DecryptResult",
    "EncryptResult",
    "FormatError",
    "HUMAN_MAX_PLAINTEXT",
    "HEADER_SIZE",
    "MAX_BLOCKS",
    "MAGIC",
    "Penc2Error",
    "Penc2Header",
    "SCOPES",
    "ScopeError",
    "SizeError",
    "TAG_SIZE",
    "TruncatedError",
    "blocks_for",
    "ciphertext_size",
    "decrypt_bytes",
    "decrypt_stream",
    "derive_key",
    "encrypt_bytes",
    "encrypt_stream",
    "inspect_header",
    "new_binding_id",
    "new_enc_id",
    "parse_header",
]
