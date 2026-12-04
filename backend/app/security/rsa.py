import base64
import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.exceptions import InvalidSignature
from app.core.config import settings

def _paths() -> tuple[str, str]:
    directory = os.path.join(os.path.dirname(settings.DB_PATH), "keys")
    return os.path.join(directory, "node-rsa4096-private.pem"), os.path.join(directory, "node-rsa4096-public.pem")

def _load_or_create_private_key():
    private_path, public_path = _paths()
    if os.path.exists(private_path):
        with open(private_path, "rb") as handle:
            key = serialization.load_pem_private_key(handle.read(), password=None)
        if key.key_size != 4096:
            raise ValueError("Configured RSA node key is not 4096 bits")
        return key
    os.makedirs(os.path.dirname(private_path), exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    with open(private_path, "wb") as handle:
        handle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    with open(public_path, "wb") as handle:
        handle.write(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return key

def sign(data: bytes) -> str:
    signature = _load_or_create_private_key().sign(
        data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    return base64.b64encode(signature).decode("ascii")

def verify(data: bytes, encoded_signature: str) -> bool:
    try:
        _load_or_create_private_key().public_key().verify(
            base64.b64decode(encoded_signature), data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False

def public_key_pem() -> str:
    return _load_or_create_private_key().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
