"""检查目录与独立见证签名使用不同公钥。"""
from base64 import b64decode
import json
from pathlib import Path
import unittest

from cryptography.hazmat.primitives.serialization import load_pem_public_key


WIRE = Path(__file__).resolve().parents[1] / "wire"


class DirectoryWireTests(unittest.TestCase):
    def test_two_independent_signers(self):
        bundle = json.loads((WIRE / "checkpoints.json").read_text())[0]
        observation = bundle["observation"]
        checkpoint = bundle["checkpoint"]
        self.assertNotEqual(observation["key"], checkpoint["key"])
        self.assertEqual(observation["value"]["witnessed"], checkpoint["value"])
        for item in (checkpoint, observation):
            data = json.dumps(item["value"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
            key = load_pem_public_key((WIRE / (item["key"] + ".pub")).read_bytes())
            key.verify(b64decode(item["signature"]), data)
