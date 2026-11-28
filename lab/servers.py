#!/usr/bin/env python3
"""Services réseau d'entraînement (simulent les challenges « nc host port » de la finale).

    python servers.py ecb      --port 9001     # oracle AES-ECB(input + flag)
    python servers.py padding  --port 9002     # oracle de padding AES-CBC
    python servers.py hashext  --port 9003     # SHA1(secret || msg), admin=1 -> flag

La configuration (clés, flag) est lue dans challenges/.answers.json (créé par gen_challenges.py).
Protocole ligne par ligne, en hexadécimal, comme beaucoup de challenges réels.
Client : pwntools `r = remote("127.0.0.1", 9001)` (voir docs/01-methodologie-crypto.md).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socketserver

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = json.load(open(os.path.join(os.environ.get("LAB_OUT", os.path.join(HERE, "challenges")), ".answers.json")))


# ----------------------------------------------------- logique (testable sans réseau)
def ecb_oracle(data: bytes) -> bytes:
    c = CFG["c04_ecb"]
    prefix = bytes.fromhex(c["prefix"])
    return AES.new(bytes.fromhex(c["key"]), AES.MODE_ECB).encrypt(pad(prefix + data + c["flag"].encode(), 16))


def padding_check(iv_ct: bytes) -> bool:
    c = CFG["c07_padding"]
    try:
        unpad(AES.new(bytes.fromhex(c["key"]), AES.MODE_CBC, iv_ct[:16]).decrypt(iv_ct[16:]), 16)
        return True
    except ValueError:
        return False


def hashext_check(msg: bytes, mac: str) -> str:
    c = CFG["c08_hashext"]
    if hashlib.sha1(c["secret"].encode() + msg).hexdigest() != mac:
        return "bad mac"
    if b"admin=1" in msg.split(b"&"):
        return c["flag"]
    return "hello user"


# ----------------------------------------------------------------- réseau
class Handler(socketserver.StreamRequestHandler):
    mode = "ecb"

    def send(self, s):
        self.wfile.write((s + "\n").encode())

    def handle(self):
        try:
            if self.mode == "ecb":
                self.send("Encryption oracle: AES-ECB(input || flag). Send hex.")
                while True:
                    self.wfile.write(b"> ")
                    line = self.rfile.readline().strip()
                    if not line:
                        break
                    self.send(ecb_oracle(bytes.fromhex(line.decode())).hex())
            elif self.mode == "padding":
                self.send("Encrypted token (iv||ct): " + CFG["c07_padding"]["token"])
                self.send("Send iv||ct in hex, I'll tell you if it is valid.")
                while True:
                    self.wfile.write(b"> ")
                    line = self.rfile.readline().strip()
                    if not line:
                        break
                    self.send("OK" if padding_check(bytes.fromhex(line.decode())) else "PADDING ERROR")
            elif self.mode == "hashext":
                c = CFG["c08_hashext"]
                self.send(f"msg = {c['msg']}  mac = sha1(secret||msg) = {c['mac']}")
                self.send("Send: <msg_hex> <mac_hex>")
                while True:
                    self.wfile.write(b"> ")
                    line = self.rfile.readline().strip()
                    if not line:
                        break
                    m, mac = line.decode().split()
                    self.send(hashext_check(bytes.fromhex(m), mac))
        except (BrokenPipeError, ConnectionResetError, ValueError):
            pass


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["ecb", "padding", "hashext"])
    ap.add_argument("--port", type=int, default=9001)
    a = ap.parse_args()
    Handler.mode = a.mode
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("127.0.0.1", a.port), Handler) as srv:
        print(f"[*] {a.mode} sur 127.0.0.1:{a.port}")
        srv.serve_forever()


if __name__ == "__main__":
    main()
