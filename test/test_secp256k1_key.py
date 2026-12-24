import pyckb


def test_addr():
    pyckb.config.upgrade('http://127.0.0.1:8114')
    pyckb.config.current = pyckb.config.develop
    prikey = pyckb.secp256k1_key.PriKey(1)
    pubkey = prikey.pubkey()
    args = pyckb.transaction.hash(pubkey.sec())[:20]
    script = pyckb.transaction.Script(
        pyckb.config.current.script.secp256k1_blake160.code_hash,
        pyckb.config.current.script.secp256k1_blake160.hash_type,
        args
    )
    addr = script.addr()
    assert addr == 'ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt4z78ng4yutl5u6xsv27ht6q08mhujf8s2r0n40'
    assert pyckb.transaction.Script.addr_decode(addr) == script
    assert script.hash().hex() == '0b1bae4beaf456349c63c3ce67491fc75a1276d7f9eedd7ea84d6a77f9f3f5f7'
    assert pyckb.transaction.Script.molecule_decode(script.molecule()) == script

    pyckb.config.current = pyckb.config.mainnet
    addrv0 = 'ckb1qyqt8xaupvm8837nv3gtc9x0ekkj64vud3jqfwyw5v'
    addrv1 = 'ckb1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqdnnw7qkdnnclfkg59uzn8umtfd2kwxceqxwquc4'
    a = pyckb.transaction.Script.addr_decode_v0(addrv0)
    b = pyckb.transaction.Script.addr_decode_v1(addrv1)
    c = pyckb.transaction.Script.addr_decode(addrv0)
    d = pyckb.transaction.Script.addr_decode(addrv1)
    assert a == b
    assert b == c
    assert c == d
