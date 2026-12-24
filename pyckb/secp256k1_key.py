import json

import pyckb.secp256k1
import pyckb.secp256k1_ecdsa


class PriKey:
    def __init__(self, n: int) -> None:
        assert n > 0
        assert n < pyckb.secp256k1.N
        self.n = n

    def __repr__(self) -> str:
        return json.dumps(self.json())

    def __eq__(self, other: object) -> bool:
        assert isinstance(other, PriKey)
        return self.n == other.n

    def ec(self) -> pyckb.secp256k1.Fr:
        # Convert the private key to secp256k1 field representation.
        return pyckb.secp256k1.Fr(self.n)

    @classmethod
    def ec_decode(cls, data: pyckb.secp256k1.Fr) -> PriKey:
        # Convert the secp256k1 field representation to private key.
        return PriKey(data.n)

    def hex(self) -> str:
        # Convert the private key to hex representation.
        return self.n.to_bytes(32).hex()

    @classmethod
    def hex_decode(cls, data: str) -> PriKey:
        # Convert the hex representation to private key.
        return PriKey(int.from_bytes(bytearray.fromhex(data)))

    def json(self) -> dict:
        return {
            'n': f'{self.n:064x}',
        }

    def molecule(self) -> bytearray:
        return bytearray(self.n.to_bytes(32))

    @classmethod
    def molecule_decode(cls, data: bytearray) -> PriKey:
        assert len(data) == 32
        return PriKey(int.from_bytes(data))

    def pubkey(self) -> PubKey:
        pubkey = pyckb.secp256k1.G * pyckb.secp256k1.Fr(self.n)
        return PubKey(pubkey.x.n, pubkey.y.n)

    @classmethod
    def random(cls) -> PriKey:
        return PriKey(pyckb.secp256k1.Fr.random().n)

    def sign(self, data: bytearray) -> bytearray:
        assert len(data) == 32
        m = pyckb.secp256k1.Fr(int.from_bytes(data))
        r, s, v = pyckb.secp256k1_ecdsa.sign(pyckb.secp256k1.Fr(self.n), m)
        return bytearray(r.n.to_bytes(32)) + bytearray(s.n.to_bytes(32)) + bytearray([v])


class PubKey:
    def __init__(self, x: int, y: int) -> None:
        assert x >= 0
        assert x < pyckb.secp256k1.P
        assert y >= 0
        assert y < pyckb.secp256k1.P
        assert x != 0 or y != 0
        # The public key must be on the curve.
        _ = pyckb.secp256k1.Pt(pyckb.secp256k1.Fq(x), pyckb.secp256k1.Fq(y))
        self.x = x
        self.y = y

    def __repr__(self) -> str:
        return json.dumps(self.json())

    def __eq__(self, other: object) -> bool:
        assert isinstance(other, PubKey)
        return all([
            self.x == other.x,
            self.y == other.y,
        ])

    def json(self) -> dict:
        return {
            'x': f'{self.x:064x}',
            'y': f'{self.y:064x}'
        }

    def ec(self) -> pyckb.secp256k1.Pt:
        return pyckb.secp256k1.Pt(pyckb.secp256k1.Fq(self.x), pyckb.secp256k1.Fq(self.y))

    @classmethod
    def ec_decode(cls, data: pyckb.secp256k1.Pt) -> PubKey:
        return PubKey(data.x.n, data.y.n)

    def sec(self) -> bytearray:
        # The Standards of Efficient Cryptography (SEC) encoding is used to serialize ECDSA public keys. Public keys in
        # Bitcoin are ECDSA points consisting of two coordinates (x,y). x and y may be smaller than 32 bytes in which
        # case they must be padded with zeros to 32 bytes (H/T Coding Enthusiast).
        r = bytearray()
        if self.y & 1 == 0:
            r.append(0x02)
        else:
            r.append(0x03)
        r.extend(self.x.to_bytes(32))
        return r

    @classmethod
    def sec_decode(cls, data: bytearray) -> PubKey:
        p = data[0]
        assert p in [0x02, 0x03, 0x04]
        x = int.from_bytes(data[1:33])
        if p == 0x04:
            y = int.from_bytes(data[33:65])
        else:
            y_x_y = x * x * x + pyckb.secp256k1.A.n * x + pyckb.secp256k1.B.n
            y = pow(y_x_y, (pyckb.secp256k1.P + 1) // 4, pyckb.secp256k1.P)
            if y & 1 != p - 2:
                y = -y % pyckb.secp256k1.P
        return PubKey(x, y)
