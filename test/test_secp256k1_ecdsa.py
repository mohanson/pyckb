import pyckb


def test_failure():
    for _ in range(4):
        pubkey = pyckb.secp256k1.Pt.random()
        m = pyckb.secp256k1.Fr.random()
        r = pyckb.secp256k1.Fr.random()
        s = pyckb.secp256k1.Fr.random()
        assert not pyckb.secp256k1_ecdsa.verify(pubkey, m, r, s)


def test_success():
    for _ in range(4):
        prikey = pyckb.secp256k1.Fr.random()
        pubkey = pyckb.secp256k1.G * prikey
        m = pyckb.secp256k1.Fr.random()
        r, s, v = pyckb.secp256k1_ecdsa.sign(prikey, m)
        assert pyckb.secp256k1_ecdsa.verify(pubkey, m, r, s)
        assert pyckb.secp256k1_ecdsa.pubkey(m, r, s, v) == pubkey
