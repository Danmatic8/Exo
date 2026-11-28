"""Test de bout en bout : génère un lab dans un dossier temporaire et vérifie que
chaque outil du toolkit retrouve le flag. Lancer : python -m pytest -q tests/
"""
import hashlib
import importlib
import json
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "toolkit"))
sys.path.insert(0, os.path.join(ROOT, "lab"))


@pytest.fixture(scope="session")
def lab(tmp_path_factory):
    out = tmp_path_factory.mktemp("lab")
    os.environ["LAB_OUT"] = str(out / "challenges")
    os.environ["LAB_SRC"] = str(out / "src")
    import gen_challenges
    importlib.reload(gen_challenges)
    gen_challenges.R.seed(1337)
    sys.argv = ["gen"]
    gen_challenges.main()
    ans = json.load(open(out / "challenges" / ".answers.json"))
    return out / "challenges", ans


def read(p):
    return open(p, encoding="utf-8").read()


def test_rot13(lab):
    from crypto.classical import caesar_all
    d, ans = lab
    assert caesar_all(read(d / "c01_rotten/cipher.txt").strip())[0][2] == ans["c01_rotten"]["flag"]


def test_xor(lab):
    from common import find_flags
    from crypto.xor_attack import guess_keylen, repeating_key
    d, ans = lab
    data = open(d / "c02_xor/cipher.bin", "rb").read()
    for L in guess_keylen(data):
        _, pt = repeating_key(data, L)
        if find_flags(pt):
            assert find_flags(pt) == [ans["c02_xor"]["flag"]]
            return
    pytest.fail("clé XOR non trouvée")


@pytest.mark.parametrize("name", ["c03_rsa_e3", "c05_common_modulus", "c11_wiener", "c12_hastad", "c13_fermat"])
def test_rsa(lab, name):
    from common import find_flags
    from crypto.rsa_attack import parse_file, run_all
    d, ans = lab
    res = run_all(parse_file(str(d / name / "params.txt")), quiet=True)
    assert any(ans[name]["flag"] in find_flags(r) for r in res)


def test_ecb(lab):
    import servers
    importlib.reload(servers)
    from crypto.aes_attacks import ecb_byte_at_a_time
    _, ans = lab
    assert ecb_byte_at_a_time(servers.ecb_oracle, verbose=False).decode() == ans["c04_ecb"]["flag"]


def test_ecdsa(lab):
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
    from crypto.ecdsa_nonce import ORDERS, hash_to_int, recover_d, recover_k
    d, ans = lab
    t = read(d / "c06_ecdsa/sigs.txt")
    g = lambda k: re.search(rf"^{k} = (.+)$", t, re.M).group(1)  # noqa: E731
    n = ORDERS["secp256k1"]
    r, s1, s2 = int(g("r")), int(g("s1")), int(g("s2"))
    z1, z2 = hash_to_int(g("msg1").encode(), n), hash_to_int(g("msg2").encode(), n)
    priv = recover_d(r, s1, z1, recover_k(r, s1, z1, s2, z2, n), n)
    enc = bytes.fromhex(re.search(r"= ([0-9a-f]+)\s*$", t).group(1))
    key = hashlib.sha256(str(priv).encode()).digest()[:16]
    assert unpad(AES.new(key, AES.MODE_ECB).decrypt(enc), 16).decode() == ans["c06_ecdsa"]["flag"]


def test_padding_oracle(lab):
    import servers
    importlib.reload(servers)
    from crypto.aes_attacks import padding_oracle_decrypt
    _, ans = lab
    pt = padding_oracle_decrypt(bytes.fromhex(ans["c07_padding"]["token"]), servers.padding_check, verbose=False)
    assert ans["c07_padding"]["flag"].encode() in pt


def test_padding_oracle_encrypt(lab):
    import servers
    importlib.reload(servers)
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
    from crypto.aes_attacks import padding_oracle_encrypt
    _, ans = lab
    forged = padding_oracle_encrypt(b"user=admin", servers.padding_check)
    key = bytes.fromhex(ans["c07_padding"]["key"])
    assert unpad(AES.new(key, AES.MODE_CBC, forged[:16]).decrypt(forged[16:]), 16) == b"user=admin"


def test_hash_extension(lab):
    import servers
    importlib.reload(servers)
    from crypto.hash_ext import extend
    _, ans = lab
    c = ans["c08_hashext"]
    for k in range(1, 33):
        h, msg = extend("sha1", c["mac"], c["msg"].encode(), b"&admin=1", k)
        r = servers.hashext_check(msg, h)
        if r.startswith("CONGO"):
            assert r == c["flag"]
            return
    pytest.fail("extension non trouvée")


@pytest.mark.parametrize("algo", ["md5", "sha1", "sha256", "sha512"])
def test_hash_ext_all_algos(algo):
    from crypto.hash_ext import extend
    secret, data, add = b"S3cr3tK3y!", b"user=bob", b"&admin=1"
    h0 = hashlib.new(algo, secret + data).hexdigest()
    h, msg = extend(algo, h0, data, add, len(secret))
    assert hashlib.new(algo, secret + msg).hexdigest() == h


def test_dlog(lab):
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
    from sympy import factorint
    from crypto.dlog import pohlig_hellman
    d, ans = lab
    t = read(d / "c09_dh/intercept.txt")
    v = {k: int(x) for k, x in re.findall(r"^(\w) = (\d+)", t, re.M)}
    p = v["p"]
    a = pohlig_hellman(v["g"], v["A"], p, factorint(p - 1), p - 1)
    shared = pow(v["B"], a, p)
    enc = bytes.fromhex(re.search(r"enc = ([0-9a-f]+)", t).group(1))
    key = hashlib.sha256(str(shared).encode()).digest()[:16]
    assert unpad(AES.new(key, AES.MODE_ECB).decrypt(enc), 16).decode() == ans["c09_dh"]["flag"]


def test_vigenere(lab):
    from crypto.classical import vigenere_crack
    d, ans = lab
    res, _ = vigenere_crack(read(d / "c10_vigenere/cipher.txt"))
    assert res[0][2] == ans["c10_vigenere"]["key"]
    assert ans["c10_vigenere"]["flag"] in res[0][3]


def test_layers(lab):
    from crypto.decode import search
    d, ans = lab
    res = search(open(d / "c14_layers/mystery.txt", "rb").read().strip(), 6)
    assert any(ans["c14_layers"]["flag"] in f for _, f, _ in res)


def test_pyc_exists(lab):
    d, _ = lab
    assert (d / "r03_pyc/logic.pyc").stat().st_size > 100
