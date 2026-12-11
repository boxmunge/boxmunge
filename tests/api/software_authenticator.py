# SPDX-License-Identifier: Apache-2.0
"""A software authenticator for rejection-path tests, never production."""
import hashlib
import json
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from boxmunge.api.webauthn import encode


def cbor(value):
    def head(major, number):
        if number < 24:
            return bytes([major << 5 | number])
        width = 1 if number <= 255 else 2 if number <= 65535 else 4
        extra = {1: 24, 2: 25, 4: 26}[width]
        return bytes([major << 5 | extra]) + number.to_bytes(width, "big")
    if type(value) is int:
        return head(0 if value >= 0 else 1, value if value >= 0 else -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())


class Authenticator:
    def __init__(self, algorithm=-7):
        self.algorithm = algorithm
        self.id = b"software-authenticator-credential"
        if algorithm == -7:
            self.private = ec.generate_private_key(ec.SECP256R1())
            public = self.private.public_key().public_numbers()
            self.cose = {1: 2, 3: -7, -1: 1, -2: public.x.to_bytes(32, "big"),
                         -3: public.y.to_bytes(32, "big")}
        elif algorithm == -8:
            self.private = ed25519.Ed25519PrivateKey.generate()
            public = self.private.public_key().public_bytes(serialization.Encoding.Raw,
                                                           serialization.PublicFormat.Raw)
            self.cose = {1: 1, 3: -8, -1: 6, -2: public}
        else:
            self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            public = self.private.public_key().public_numbers()
            self.cose = {1: 3, 3: -257, -1: public.n.to_bytes(256, "big"),
                         -2: public.e.to_bytes(3, "big")}

    def response(self, challenge, rp="auth.box.example.com", *, counter=1,
                 registering=False, origin=None, flags=None, kind=None):
        client = json.dumps({"type": kind or ("webauthn.create" if registering else "webauthn.get"),
                             "challenge": encode(challenge), "origin": origin or f"https://{rp}",
                             "crossOrigin": False}).encode()
        flags = (0x45 if registering else 5) if flags is None else flags
        auth = hashlib.sha256(rp.encode()).digest() + bytes([flags]) + struct.pack(">I", counter)
        if registering:
            auth += bytes(16) + len(self.id).to_bytes(2, "big") + self.id + cbor(self.cose)
        signed = auth + hashlib.sha256(client).digest()
        if self.algorithm == -7:
            signature = self.private.sign(signed, ec.ECDSA(hashes.SHA256()))
        elif self.algorithm == -8:
            signature = self.private.sign(signed)
        else:
            signature = self.private.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        return {"rawId": encode(self.id), "clientDataJSON": encode(client),
                "authenticatorData": encode(auth), "signature": encode(signature)}
