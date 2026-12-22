"""python3 -I -m unittest discover -s packages/python/tests   (SENDFORAI_LIVE=1 also sends to the simulator)"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import sendforai as sfa  # noqa: E402

# RFC 8032 section 7.1 test vectors 1-3: (secret seed, public key, message, signature)
VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


def pem_for(seed_hex):
    return "-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(sfa._PKCS8_PREFIX + bytes.fromhex(seed_hex)).decode() + "\n-----END PRIVATE KEY-----\n"


class Ed25519(unittest.TestCase):
    def test_rfc8032_vectors_reference(self):
        for seed, pub, msg, sig in VECTORS:
            s, m = bytes.fromhex(seed), bytes.fromhex(msg)
            self.assertEqual(sfa._ref_public(s).hex(), pub)
            self.assertEqual(sfa._ref_sign(s, m).hex(), sig)
            self.assertTrue(sfa.ed25519_verify(bytes.fromhex(pub), m, bytes.fromhex(sig)))
            self.assertFalse(sfa.ed25519_verify(bytes.fromhex(pub), m + b"x", bytes.fromhex(sig)))

    def test_active_backend_matches(self):
        for seed, pub, msg, sig in VECTORS:
            self.assertEqual(sfa.ed25519_sign(bytes.fromhex(seed), bytes.fromhex(msg)).hex(), sig)


class Protocol(unittest.TestCase):
    def test_pem_roundtrip_and_sandbox_name(self):
        pem = sfa.generate_private_key()
        pub = sfa.public_key(pem)
        self.assertEqual(len(base64.b64decode(pub)), 32)
        dom = sfa.sandbox_domain_for(pub)
        self.assertRegex(dom, r"^k[0-9a-f]{24}\.sandbox\.sendforai\.com$")
        self.assertEqual(sfa.public_key(pem.replace("\n", "\\n")), pub)

    def test_signature_over_canonical_string(self):
        pem = pem_for(VECTORS[0][0])
        h = sfa.sign_request("Example.com", pem, "post", "/v1/emails", b'{"a":1}', timestamp=1700000000)
        canonical = "\n".join(["sfa1", "POST", "/v1/emails", "1700000000", "example.com",
                               __import__("hashlib").sha256(b'{"a":1}').hexdigest()])
        sig = base64.b64decode(h["SendForAI-Signature"][5:])
        self.assertTrue(sfa.ed25519_verify(bytes.fromhex(VECTORS[0][1]), canonical.encode(), sig))
        self.assertNotIn("SendForAI-Public-Key", h)
        sb = sfa.sandbox_domain_for(sfa.public_key(pem))
        self.assertEqual(sfa.sign_request(sb, pem, "GET", "/v1/account")["SendForAI-Public-Key"], sfa.public_key(pem))

    def test_token(self):
        pem = pem_for(VECTORS[1][0])
        sb = sfa.sandbox_domain_for(sfa.public_key(pem))
        t = sfa.mint_token(sb, pem, days=200, now=1700000000)
        head, payload, sig = t.split(".")
        self.assertEqual(head, "sfat1")
        p = json.loads(base64.urlsafe_b64decode(payload + "=="))
        self.assertEqual(p, {"d": sb, "iat": 1700000000, "exp": 1700000000 + 90 * 86400, "p": sfa.public_key(pem)})
        self.assertTrue(sfa.ed25519_verify(bytes.fromhex(VECTORS[1][1]), (head + "." + payload).encode(),
                                           base64.urlsafe_b64decode(sig + "==")))
        self.assertEqual(sfa.SendForAI(token=t).domain, sb)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class NodeInterop(unittest.TestCase):
    """Keys, signatures and tokens must be interchangeable with the Node SDK / CLI."""

    def node(self, script, *args):
        return subprocess.run(["node", "-e", script, "--", *args], check=True, capture_output=True, text=True).stdout.strip()

    def test_python_key_in_node(self):
        pem = sfa.generate_private_key()
        js = ("const c=require('crypto');const k=c.createPrivateKey(process.argv[1]);"
              "const d=c.createPublicKey(k).export({type:'spki',format:'der'});"
              "process.stdout.write(d.subarray(d.length-32).toString('base64')+' '+c.sign(null,Buffer.from(process.argv[2]),k).toString('base64'))")
        pub, sig = self.node(js, pem, "hello").split()
        self.assertEqual(pub, sfa.public_key(pem))
        self.assertEqual(sig, base64.b64encode(sfa.ed25519_sign(sfa._seed(pem), b"hello")).decode())

    def test_node_key_in_python(self):
        js = ("const c=require('crypto');const {privateKey,publicKey}=c.generateKeyPairSync('ed25519');"
              "const d=publicKey.export({type:'spki',format:'der'});"
              "process.stdout.write(JSON.stringify({pem:privateKey.export({type:'pkcs8',format:'pem'}),pub:d.subarray(d.length-32).toString('base64')}))")
        out = json.loads(self.node(js))
        self.assertEqual(sfa.public_key(out["pem"]), out["pub"])


class Cli(unittest.TestCase):
    def test_help_and_missing_identity(self):
        home = tempfile.mkdtemp()
        env = {k: v for k, v in os.environ.items() if not k.startswith("SENDFORAI_")}
        env["SENDFORAI_HOME"] = home
        mod = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sendforai.py")
        r = subprocess.run([sys.executable, "-I", mod, "--help"], capture_output=True, text=True, env=env)
        self.assertIn("sandbox", r.stdout)
        r = subprocess.run([sys.executable, "-I", mod, "account"], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads(r.stderr)["error"]["code"], "no_identity")


@unittest.skipUnless(os.environ.get("SENDFORAI_LIVE"), "set SENDFORAI_LIVE=1 to hit the real API")
class Live(unittest.TestCase):
    def test_sandbox_send(self):
        c = sfa.SendForAI.sandbox(directory=tempfile.mkdtemp())
        self.assertTrue(os.path.exists(c.key_file))
        r = c.send(from_="python-test@" + c.domain, to=sfa.SIMULATOR, subject="python client test", text="ok")
        self.assertEqual(r["status"], "sent")
        tok = sfa.SendForAI(token=c.token(days=1))
        self.assertIsInstance(tok.account(), dict)
        again = sfa.SendForAI.sandbox(directory=os.path.dirname(c.key_file))
        self.assertEqual(again.domain, c.domain)


if __name__ == "__main__":
    unittest.main()
