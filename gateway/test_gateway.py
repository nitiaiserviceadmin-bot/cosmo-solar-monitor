import json
import os
import tempfile
import unittest
from unittest import mock

import cosmo_gateway as g


class Decode(unittest.TestCase):
    def test_signed_32bit_little_word_order(self):
        # -1500 W as int32, low word first, scale 0.001 → -1.5 kW
        raw = (-1500) & 0xFFFFFFFF
        regs = [raw & 0xFFFF, raw >> 16]
        self.assertAlmostEqual(g.decode(regs, {"words": 2, "signed": True, "word_order": "little", "scale": 0.001}), -1.5)

    def test_unsigned_16bit_scale(self):
        self.assertAlmostEqual(g.decode([875], {"scale": 0.1}), 87.5)


class Config(unittest.TestCase):
    def write(self, cfg):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(cfg, f)
        f.close()
        return f.name

    def test_write_function_codes_are_refused(self):
        path = self.write({"server": "https://x.test", "registers": {"pv_kw": {"fc": 6, "address": 1}}})
        with self.assertRaises(SystemExit):
            g.load_config(path)

    def test_plain_http_is_refused_except_localhost(self):
        with self.assertRaises(SystemExit):
            g.load_config(self.write({"server": "http://x.test"}))
        g.load_config(self.write({"server": "http://localhost:8080"}))


class Offline(unittest.TestCase):
    def test_readings_are_kept_while_server_is_down_then_sent(self):
        with tempfile.TemporaryDirectory() as d:
            buf = g.Buffer(os.path.join(d, "b.sqlite"))
            buf.add({"ts": "2026-12-19T01:00:00+00:00", "pv_kw": 1, "load_kw": 1, "grid_kw": 0})
            cfg = {"server": "https://x.test"}
            down = mock.Mock()
            down.post.side_effect = g.requests.ConnectionError()
            self.assertFalse(g.upload(down, cfg, "t", buf))
            self.assertEqual(buf.size(), 1)
            up = mock.Mock()
            up.post.return_value = mock.Mock(status_code=200, json=lambda: {"inserted": 1, "rejected": 0})
            self.assertTrue(g.upload(up, cfg, "t", buf))
            self.assertEqual(buf.size(), 0)
            self.assertEqual(up.post.call_args.kwargs["headers"]["Authorization"], "Bearer t")


if __name__ == "__main__":
    unittest.main()
