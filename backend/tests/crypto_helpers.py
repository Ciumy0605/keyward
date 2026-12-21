"""Python re-implementation of the client-side crypto, used by tests to act
as a real browser client would. Formats match frontend/src/crypto and the
browser extension exactly:

- public_key:            base64(SPKI DER)
- encrypted_private_key: JSON {"v":1,"kdf":"PBKDF2-SHA256","iter":N,"salt":b64,"iv":b64,"ct":b64}
                         ct = AES-GCM(PKCS8 DER of the RSA private key)
- wrapped item-key:      base64(RSA-OAEP-SHA256(raw 32-byte AES key))
- item ciphertext:       JSON {"v":1,"iv":b64,"ct":b64}  (AES-GCM with the item-key)
- hybrid wrap (group private key for a member): JSON
                         {"v":1,"key":b64(RSA-OAEP(aes key)),"iv":b64,"ct":b64}
"""
import base64
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

TEST_KDF_ITERATIONS = 10_000  # fast for tests; frontend uses 600k


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(data: str) -> bytes:
    return base64.b64decode(data)


def generate_rsa_keypair():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, private.public_key()


def public_key_to_b64(public_key) -> str:
    return b64e(
        public_key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


def public_key_from_b64(data: str):
    return serialization.load_der_public_key(b64d(data))


def derive_key(password: str, salt: bytes, iterations: int = TEST_KDF_ITERATIONS) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode())


def encrypt_private_key(private_key, password: str) -> str:
    salt = os.urandom(16)
    iv = os.urandom(12)
    aes_key = derive_key(password, salt)
    pkcs8 = private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    ct = AESGCM(aes_key).encrypt(iv, pkcs8, None)
    return json.dumps(
        {
            "v": 1,
            "kdf": "PBKDF2-SHA256",
            "iter": TEST_KDF_ITERATIONS,
            "salt": b64e(salt),
            "iv": b64e(iv),
            "ct": b64e(ct),
        }
    )


def decrypt_private_key(blob: str, password: str):
    data = json.loads(blob)
    aes_key = derive_key(password, b64d(data["salt"]), data["iter"])
    pkcs8 = AESGCM(aes_key).decrypt(b64d(data["iv"]), b64d(data["ct"]), None)
    return serialization.load_der_private_key(pkcs8, password=None)


_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None
)


def wrap_key(public_key, raw_key: bytes) -> str:
    return b64e(public_key.encrypt(raw_key, _OAEP))


def unwrap_key(private_key, wrapped: str) -> bytes:
    return private_key.decrypt(b64d(wrapped), _OAEP)


def new_item_key() -> bytes:
    return os.urandom(32)


def encrypt_payload(item_key: bytes, plaintext: bytes) -> str:
    iv = os.urandom(12)
    ct = AESGCM(item_key).encrypt(iv, plaintext, None)
    return json.dumps({"v": 1, "iv": b64e(iv), "ct": b64e(ct)})


def decrypt_payload(item_key: bytes, blob: str) -> bytes:
    data = json.loads(blob)
    return AESGCM(item_key).decrypt(b64d(data["iv"]), b64d(data["ct"]), None)


def encrypt_meta(item_key: bytes, meta: dict) -> str:
    return encrypt_payload(item_key, json.dumps(meta).encode())


def decrypt_meta(item_key: bytes, blob: str) -> dict:
    return json.loads(decrypt_payload(item_key, blob))


def hybrid_wrap(public_key, data: bytes) -> str:
    """Encrypt arbitrary-size data to a public key (AES key wrapped via RSA)."""
    aes_key = os.urandom(32)
    iv = os.urandom(12)
    ct = AESGCM(aes_key).encrypt(iv, data, None)
    return json.dumps({"v": 1, "key": wrap_key(public_key, aes_key), "iv": b64e(iv), "ct": b64e(ct)})


def hybrid_unwrap(private_key, blob: str) -> bytes:
    data = json.loads(blob)
    aes_key = unwrap_key(private_key, data["key"])
    return AESGCM(aes_key).decrypt(b64d(data["iv"]), b64d(data["ct"]), None)


def private_key_to_pkcs8(private_key) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def private_key_from_pkcs8(data: bytes):
    return serialization.load_der_private_key(data, password=None)
