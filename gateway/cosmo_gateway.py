#!/usr/bin/env python3
"""Cosmo Solar Monitor gateway.

Runs on a small computer at the site (e.g. Raspberry Pi) on the same LAN as the
inverter / meter. Every interval it:
  1. reads values over Modbus TCP using READ-ONLY function codes (3 and 4 only);
  2. stores them in a local SQLite buffer, so nothing is lost while the internet is down;
  3. sends buffered readings to the server over HTTPS with this gateway's own token.

Security notes
* The gateway only makes outbound HTTPS connections. Open no inbound ports for it.
* It never writes to the inverter: no write function code exists in this program.
* The token is read from the COSMO_TOKEN environment variable or a file readable
  only by this user (chmod 600). Never put it in the config file or in git.
"""
import argparse
import json
import logging
import math
import os
import random
import signal
import sqlite3
import stat
import struct
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

log = logging.getLogger("cosmo-gateway")
FIELDS = ("pv_kw", "load_kw", "grid_kw", "soc", "irr")
READ_ONLY_FC = {3, 4}
BATCH = 500


# ---------------------------------------------------------------- config
def load_config(path):
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    url = urlparse(cfg["server"])
    local = url.hostname in ("localhost", "127.0.0.1")
    if url.scheme != "https" and not local:
        raise SystemExit("server must be an https:// URL")
    for name, reg in cfg.get("registers", {}).items():
        if name not in FIELDS:
            raise SystemExit(f"unknown register field {name!r}; use {FIELDS}")
        if reg.get("fc", 4) not in READ_ONLY_FC:
            raise SystemExit(f"{name}: only function codes 3 and 4 (read) are allowed")
    cfg.setdefault("interval_seconds", 60)
    cfg.setdefault("buffer_path", "cosmo-buffer.sqlite")
    return cfg


def load_token(cfg):
    token = os.environ.get("COSMO_TOKEN")
    if token:
        return token.strip()
    path = cfg.get("token_file")
    if not path:
        raise SystemExit("set COSMO_TOKEN or token_file")
    mode = os.stat(path).st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise SystemExit(f"{path} must be readable only by its owner: chmod 600 {path}")
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


# ---------------------------------------------------------------- modbus
def decode(regs, reg):
    words = reg.get("words", 1)
    raw = b"".join(struct.pack(">H", r) for r in regs[:words])
    if reg.get("word_order", "big") == "little" and words == 2:
        raw = raw[2:] + raw[:2]
    fmt = {(1, False): ">H", (1, True): ">h", (2, False): ">I", (2, True): ">i"}[(words, bool(reg.get("signed")))]
    value = struct.unpack(fmt, raw)[0]
    return value * reg.get("scale", 1) + reg.get("offset", 0)


class ModbusReader:
    def __init__(self, cfg):
        from pymodbus.client import ModbusTcpClient  # imported here so --simulate needs no pymodbus

        m = cfg["modbus"]
        self.client = ModbusTcpClient(m["host"], port=m.get("port", 502), timeout=m.get("timeout", 3))
        self.unit = m.get("unit", 1)
        self.registers = cfg["registers"]

    def read(self):
        if not self.client.connected:
            self.client.connect()
        out = {}
        for name, reg in self.registers.items():
            fc, count = reg.get("fc", 4), reg.get("words", 1)
            assert fc in READ_ONLY_FC  # belt and braces: never send a write
            fn = self.client.read_input_registers if fc == 4 else self.client.read_holding_registers
            rr = fn(reg["address"], count=count, device_id=self.unit)
            if rr.isError():
                raise IOError(f"modbus read {name} failed: {rr}")
            out[name] = decode(rr.registers, reg)
        if "grid_kw" not in out and "pv_kw" in out and "load_kw" in out:
            out["grid_kw"] = out["load_kw"] - out["pv_kw"]
        if "load_kw" not in out and "pv_kw" in out and "grid_kw" in out:
            out["load_kw"] = out["grid_kw"] + out["pv_kw"]
        return out


class SimReader:
    """Fake values for testing the connection without an inverter."""

    def __init__(self, kwp=10):
        self.kwp = kwp

    def read(self):
        now = datetime.now()
        m = now.hour * 60 + now.minute
        sun = math.sin(math.pi * (m - 360) / 750) ** 1.3 if 360 < m < 1110 else 0
        pv = round(self.kwp * 0.82 * sun * random.uniform(0.9, 1.0), 2)
        load = round(0.6 + (2.4 if 1080 < m < 1380 else 0) + random.uniform(0, 0.3), 2)
        return {"pv_kw": pv, "load_kw": load, "grid_kw": round(load - pv, 2), "irr": round(1000 * sun)}


# ---------------------------------------------------------------- buffer
class Buffer:
    def __init__(self, path, keep_days=7):
        self.db = sqlite3.connect(path)
        self.db.execute("create table if not exists r (ts text primary key, body text not null)")
        self.keep_days = keep_days

    def add(self, reading):
        self.db.execute("insert or ignore into r values (?, ?)", (reading["ts"], json.dumps(reading)))
        # The server refuses readings older than 8 days; drop them here too.
        self.db.execute("delete from r where ts < datetime('now', ?)", (f"-{self.keep_days} days",))
        self.db.commit()

    def pending(self, n=BATCH):
        return [json.loads(b) for (b,) in self.db.execute("select body from r order by ts limit ?", (n,))]

    def drop(self, readings):
        self.db.executemany("delete from r where ts = ?", [(x["ts"],) for x in readings])
        self.db.commit()

    def size(self):
        return self.db.execute("select count(*) from r").fetchone()[0]


# ---------------------------------------------------------------- upload
def upload(session, cfg, token, buf):
    """Sends buffered readings. Returns False when the server cannot be reached."""
    url = cfg["server"].rstrip("/") + "/ingest/readings"
    while True:
        batch = buf.pending()
        if not batch:
            return True
        try:
            r = session.post(url, json={"readings": batch}, timeout=20,
                             headers={"Authorization": f"Bearer {token}"})
        except requests.RequestException as e:
            log.warning("server unreachable, %d readings kept: %s", buf.size(), e.__class__.__name__)
            return False
        if r.status_code == 200:
            buf.drop(batch)
            res = r.json()
            if res.get("rejected"):
                log.warning("server rejected %d readings (out of range or clock wrong)", res["rejected"])
            continue
        if r.status_code == 401:
            log.error("token refused (revoked?). Readings are kept until a new token is set.")
            return False
        if r.status_code == 400:
            log.error("server refused a batch as invalid; dropping it: %s", r.text[:200])
            buf.drop(batch)
            continue
        log.warning("server answered %s, will retry", r.status_code)
        return False


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("-c", "--config", default="config.json")
    ap.add_argument("--simulate", action="store_true", help="send fake values instead of reading Modbus")
    ap.add_argument("--once", action="store_true", help="read and send once, then exit")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    cfg = load_config(args.config)
    token = load_token(cfg)
    reader = SimReader(cfg.get("kwp", 10)) if args.simulate else ModbusReader(cfg)
    buf = Buffer(cfg["buffer_path"])
    session = requests.Session()  # verifies TLS certificates by default; never turn that off
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))

    while not stop:
        started = time.monotonic()
        try:
            values = reader.read()
            reading = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds")}
            reading.update({k: round(float(v), 3) for k, v in values.items() if k in FIELDS and v is not None})
            buf.add(reading)
        except Exception as e:  # keep running through inverter hiccups
            log.warning("read failed: %s", e)
        upload(session, cfg, token, buf)
        if args.once:
            break
        time.sleep(max(1, cfg["interval_seconds"] - (time.monotonic() - started)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
