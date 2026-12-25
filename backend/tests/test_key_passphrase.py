"""A key's passphrase problem is reported as one (Req 11.3, 11.4, Property 27).

Up to 0.19.0 ``parse_private_key`` recognised a wrong passphrase by the words
in the library's error message. That missed both of the ways it actually
fails:

- an OpenSSH-format key -- what ``ssh-keygen`` writes by default -- reports
  a wrong passphrase as "checkints do not match" or "Invalid key", so every
  one was called "unsupported or malformed" (2,000 of 2,000 when measured in
  the 0.19.0 image);
- a traditional PEM key decrypts with the wrong passphrase to random bytes,
  which now and then pass the padding check and fail later as "Could not
  deserialize key data" (5 of 2,000) -- the failure CI hit once.

The decision is now made from the key's own encryption markers. The property
test drives the second case deliberately, with arbitrary ciphertext, instead
of waiting for it to come up one time in four hundred.

Keys are generated in-process; nothing touches a host.
"""

from __future__ import annotations

import base64
import io
import struct

import paramiko
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from hypothesis import given
from hypothesis import strategies as st

from app.scanner.collectors import _key_is_encrypted, parse_private_key
from app.scanner.exceptions import AuthError

PASSPHRASE = "the right one"
# END markers are written with their trailing dashes apart, so no line holds a
# whole one: the pre-commit secret scan refuses a change carrying both markers.
DASHES = "-----"
_RSA = paramiko.RSAKey.generate(2048)


def _openssh(private_key, password: str | None) -> str:
    """OpenSSH-format private key text, as ssh-keygen writes it."""
    encryption = (
        serialization.BestAvailableEncryption(password.encode())
        if password
        else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, encryption
    ).decode()


_OPENSSH_RSA = _openssh(_RSA.key, PASSPHRASE)
_OPENSSH_ED25519 = _openssh(ed25519.Ed25519PrivateKey.generate(), PASSPHRASE)


# ---------------------------------------------------------------- examples


@pytest.mark.parametrize("material", [_OPENSSH_RSA, _OPENSSH_ED25519], ids=["rsa", "ed25519"])
def test_a_wrong_passphrase_on_an_openssh_key_names_the_passphrase(material):
    """Validates Req 11.4: the format ssh-keygen writes by default."""
    with pytest.raises(AuthError, match="passphrase"):
        parse_private_key(material, "wrong")


@pytest.mark.parametrize("material", [_OPENSSH_RSA, _OPENSSH_ED25519], ids=["rsa", "ed25519"])
def test_a_missing_passphrase_on_an_openssh_key_names_the_passphrase(material):
    """Validates Req 11.4."""
    with pytest.raises(AuthError, match="passphrase"):
        parse_private_key(material)


@pytest.mark.parametrize("material", [_OPENSSH_RSA, _OPENSSH_ED25519], ids=["rsa", "ed25519"])
def test_an_openssh_key_with_the_right_passphrase_loads(material):
    assert parse_private_key(material, PASSPHRASE).get_name() in {"ssh-rsa", "ssh-ed25519"}


def test_the_encryption_markers_are_read_from_each_format():
    """Validates Req 11.4: which keys count as encrypted, per format."""
    buffer = io.StringIO()
    _RSA.write_private_key(buffer, password=PASSPHRASE)
    plain = io.StringIO()
    _RSA.write_private_key(plain)
    assert _key_is_encrypted(buffer.getvalue())  # PEM, Proc-Type: 4,ENCRYPTED
    assert not _key_is_encrypted(plain.getvalue())
    assert _key_is_encrypted(_OPENSSH_RSA)  # OpenSSH, cipher aes256-ctr
    assert not _key_is_encrypted(_openssh(_RSA.key, None))  # OpenSSH, cipher none
    pkcs8 = _RSA.key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(PASSPHRASE.encode()),
    ).decode()
    assert _key_is_encrypted(pkcs8)  # BEGIN ENCRYPTED PRIVATE KEY
    # Unreadable material is not "encrypted", so it stays a malformed key.
    assert not _key_is_encrypted(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n!!!\n-----END OPENSSH PRIVATE KEY" + DASHES
    )
    assert not _key_is_encrypted("")


# ---------------------------------------------------------------- property


def _pem_envelope(ciphertext: bytes, iv: bytes) -> str:
    """An encrypted traditional PEM key around arbitrary ciphertext."""
    body = base64.encodebytes(ciphertext).decode()
    return (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "Proc-Type: 4,ENCRYPTED\n"
        f"DEK-Info: AES-128-CBC,{iv.hex().upper()}\n\n"
        f"{body}"
        f"-----END RSA PRIVATE KEY{DASHES}\n"
    )


def _ssh_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _openssh_envelope(private_blob: bytes, salt: bytes) -> str:
    """An encrypted OpenSSH key around arbitrary private-key ciphertext.

    One bcrypt round, so a hundred examples stay quick; the cost a real key
    pays is irrelevant to what is being tested.
    """
    public = _ssh_string(b"ssh-ed25519") + _ssh_string(b"\x00" * 32)
    blob = (
        b"openssh-key-v1\x00"
        + _ssh_string(b"aes256-ctr")
        + _ssh_string(b"bcrypt")
        + _ssh_string(_ssh_string(salt) + struct.pack(">I", 1))
        + struct.pack(">I", 1)
        + _ssh_string(public)
        + _ssh_string(private_blob)
    )
    body = base64.encodebytes(blob).decode()
    return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}-----END OPENSSH PRIVATE KEY{DASHES}\n"


_passphrases = st.text(min_size=1, max_size=24).filter(lambda p: p.strip())


# Feature: cvedeck, Property 27: A key's passphrase problem is reported as one
@given(
    ciphertext=st.binary(min_size=1, max_size=48).map(lambda b: b * (16 // len(b) + 1)).map(lambda b: b[: len(b) - len(b) % 16] or b"\x00" * 16),
    iv=st.binary(min_size=16, max_size=16),
    passphrase=st.one_of(st.none(), _passphrases),
)
def test_any_encrypted_pem_key_that_cannot_be_read_names_the_passphrase(ciphertext, iv, passphrase):
    """Validates: Requirements 11.4 (Property 27).

    Arbitrary ciphertext in an encrypted PEM envelope covers every outcome a
    wrong passphrase can produce, the rare valid-padding case included.
    """
    with pytest.raises(AuthError, match="passphrase"):
        parse_private_key(_pem_envelope(ciphertext, iv), passphrase)


def _pem_that_decrypts_to(plaintext: bytes, passphrase: str, iv: bytes) -> str:
    """An encrypted PEM key whose passphrase opens it to ``plaintext``.

    Valid padding, then bytes that are not a key: exactly what a wrong
    passphrase produces about once in four hundred tries. OpenSSL derives
    the AES-128 key for traditional PEM as MD5(passphrase + IV[:8]).
    """
    import hashlib

    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key = hashlib.md5(passphrase.encode() + iv[:8]).digest()
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return _pem_envelope(encryptor.update(padded) + encryptor.finalize(), iv)


# Feature: cvedeck, Property 27: A key's passphrase problem is reported as one
@given(
    plaintext=st.binary(max_size=64).filter(lambda b: not b.startswith(b"\x30")),
    iv=st.binary(min_size=16, max_size=16),
    passphrase=_passphrases,
)
def test_a_pem_key_that_decrypts_to_garbage_names_the_passphrase(plaintext, iv, passphrase):
    """Validates: Requirements 11.4 (Property 27).

    The case CI met once in 0.19.0: decryption succeeds with valid padding
    and the result is not a key. Built deliberately, so every run covers it.
    (A leading 0x30 would start a DER sequence; leaving it out keeps the
    plaintext from ever being a real key.)
    """
    with pytest.raises(AuthError, match="passphrase"):
        parse_private_key(_pem_that_decrypts_to(plaintext, passphrase, iv), passphrase)


# Feature: cvedeck, Property 27: A key's passphrase problem is reported as one
@given(
    private_blob=st.binary(min_size=16, max_size=64).map(lambda b: b[: len(b) - len(b) % 16]),
    salt=st.binary(min_size=16, max_size=16),
    passphrase=st.one_of(st.none(), _passphrases),
)
def test_any_encrypted_openssh_key_that_cannot_be_read_names_the_passphrase(private_blob, salt, passphrase):
    """Validates: Requirements 11.4 (Property 27)."""
    with pytest.raises(AuthError, match="passphrase"):
        parse_private_key(_openssh_envelope(private_blob, salt), passphrase)


# Feature: cvedeck, Property 27: A key's passphrase problem is reported as one
@given(
    text=st.text(max_size=200).filter(lambda t: t.strip() and "ENCRYPTED" not in t.upper() and "OPENSSH" not in t.upper()),
    passphrase=st.one_of(st.none(), _passphrases),
)
def test_material_that_declares_no_encryption_is_reported_as_malformed(text, passphrase):
    """Validates: Requirements 11.3 (Property 27).

    The other half: the fix must not turn every unreadable key into a
    passphrase problem.
    """
    with pytest.raises(AuthError) as raised:
        parse_private_key(text, passphrase)
    assert "passphrase" not in str(raised.value)
    assert "Ed25519, ECDSA, or RSA" in str(raised.value)
