#!/usr/bin/env python3
"""Disposable two-EPC S10 integration lab; Linux only, no external traffic.

Run on a dedicated CI VM with MongoDB on loopback and ogstun configured.
The driver uses native simulated S1AP/NAS and real NF executables.
"""
import argparse
import copy
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import time
import uuid

import yaml


A_MME, B_MME = "127.0.0.2", "127.0.2.2"
A_SGW, B_SGW = "127.0.0.3", "127.0.2.3"
PGW = "127.0.0.4"
IMSI = "999703746000006"


def configure(build, out, mode):
    base = yaml.safe_load((build / "configs/attach.yaml").read_text())
    base["db_uri"] = "mongodb://127.0.0.1/open5gs_s10_" + uuid.uuid4().hex
    params = base.setdefault("global", {}).setdefault("parameter", {})
    for nf in ("nrf", "scp", "amf", "ausf", "udm", "pcf", "nssf",
               "bsf", "udr", "eir", "sepp"):
        params["no_" + nf] = True
    base["mme"].pop("eir", None)
    base["smf"]["s10_sgw_peers"] = [A_SGW, B_SGW]
    # Keep the original attach config's Diameter dictionaries and local
    # PGW/PCRF/HSS selection. Both EPCs access the same home subscriber DB.
    base["hss"]["freeDiameter"]["connect"].append(
        {"identity": "mme-b.localdomain", "address": B_MME})
    for nf in ("smf", "upf"):
        base[nf]["session"] = [
            s for s in base[nf]["session"] if ":" not in s["subnet"]]
    visited = copy.deepcopy(base)
    mme = visited["mme"]
    mme["freeDiameter"].update(identity="mme-b.localdomain", listen_on=B_MME)
    mme["s1ap"]["server"][0]["address"] = B_MME
    mme["gtpc"]["server"][0]["address"] = B_MME
    mme["gtpc"]["client"]["sgwc"][0]["address"] = B_SGW
    mme["metrics"]["server"][0]["address"] = B_MME
    mme["gummei"][0].update(plmn_id={"mcc": 999, "mnc": 71},
                           mme_gid=3, mme_code=2)
    mme["tai"] = [{"plmn_id": {"mcc": 999, "mnc": 71}, "tac": 2}]
    visited["sgwc"]["gtpc"]["server"][0]["address"] = B_SGW
    visited["sgwc"]["pfcp"]["server"][0]["address"] = B_SGW
    visited["sgwc"]["pfcp"]["client"]["sgwu"][0]["address"] = "127.0.2.6"
    visited["sgwu"]["gtpu"]["server"][0]["address"] = "127.0.2.6"
    visited["sgwu"]["pfcp"]["server"][0]["address"] = "127.0.2.6"
    for config, remote, mnc, tac in (
            (base, B_MME, 71, 2), (visited, A_MME, 70, 1)):
        config["mme"]["gtpc"]["client"]["mme"] = [{
            "address": remote,
            "prepare_only": mode == "prepare",
            "experimental_handover": mode != "prepare",
            "equivalent_plmn": mode != "prepare",
            "authorized_imsi": [IMSI],
            "authorized_apn": "internet",
            "tai": [{"plmn_id": {"mcc": 999, "mnc": mnc}, "tac": tac}],
        }]
    for label, config in (("a", base), ("b", visited)):
        path = out / (label + ".yaml")
        path.write_text(yaml.safe_dump(config, sort_keys=False))
    return out / "a.yaml", out / "b.yaml"


class Lab:
    def __init__(self, build, out):
        self.build, self.out = build, out
        self.children = []

    def start(self, name, cmd):
        log = (self.out / (name + ".log")).open("w")
        try:
            proc = subprocess.Popen([str(x) for x in cmd], stdout=log,
                                    stderr=subprocess.STDOUT,
                                    start_new_session=True)
        finally:
            log.close()
        self.children.append((name, proc))
        return proc

    def nf(self, name, config, suffix):
        return self.start(name + "-" + suffix,
                          [self.build / "src" / name / ("open5gs-" + name + "d"),
                           "-c", config])

    def check(self, exclude=()):
        for name, proc in self.children:
            if name not in exclude and proc.poll() is not None:
                raise RuntimeError(f"{name} exited prematurely: {proc.returncode}")

    @staticmethod
    def stop(proc):
        if proc.poll() is not None:
            return
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()

    def close(self):
        for _, proc in reversed(self.children):
            self.stop(proc)


def gtpc_packets(path):
    """Independently read GTPv2-C headers from classic Ethernet pcap.

    Only loopback IPv4/UDP 2123 traffic is selected, not user payload.
    Reject unexpected capture formats instead of silently passing.
    """
    with path.open("rb") as f:
        header = f.read(24)
        if len(header) != 24:
            raise RuntimeError("empty/truncated pcap")
        if header[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif header[:4] in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise RuntimeError("unsupported pcap magic")
        if struct.unpack_from(endian + "I", header, 20)[0] != 1:
            raise RuntimeError("capture must be Ethernet (EN10MB)")
        while (record := f.read(16)):
            if len(record) != 16:
                raise RuntimeError("truncated packet header")
            _, _, size, _ = struct.unpack(endian + "IIII", record)
            if size > 1_000_000:
                raise RuntimeError("invalid captured packet length")
            frame = f.read(size)
            if len(frame) != size:
                raise RuntimeError("truncated packet")
            if len(frame) < 42 or frame[12:14] != b"\x08\x00":
                continue
            ip = frame[14:]
            ihl = (ip[0] & 15) * 4
            if len(ip) < ihl + 12 or ip[9] != 17:
                continue
            sport, dport = struct.unpack_from("!HH", ip, ihl)
            if 2123 not in (sport, dport):
                continue
            data = ip[ihl + 8:]
            if data[0] >> 5 != 2:
                continue
            has_teid = bool(data[0] & 8)
            start = 12 if has_teid else 8
            end = 4 + struct.unpack_from("!H", data, 2)[0]
            if not start <= end <= len(data):
                raise RuntimeError("invalid GTPv2-C message length")
            teid = struct.unpack_from("!I", data, 4)[0] if has_teid else 0
            seq = int.from_bytes(data[start - 4:start - 1], "big")
            ies = []
            offset = start
            while offset < end:
                if offset + 4 > end:
                    raise RuntimeError("truncated GTPv2-C IE header")
                kind, length, instance = struct.unpack_from("!BHB", data, offset)
                offset += 4
                if offset + length > end:
                    raise RuntimeError("truncated GTPv2-C IE")
                ies.append((kind, instance & 15, data[offset:offset + length]))
                offset += length
            yield (".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20])),
                   data[1], teid, seq, ies)


def check_wire(path, mode):
    packets = list(gtpc_packets(path))
    # GTPv2-C message types: CSR 32/33, MBR 34/35, DSR 36/37,
    # Forward Relocation 133/134, Complete 135/136, Access Context 137/138.
    def require(src, dst, kind, accepted=None):
        found = [p for p in packets if p[:3] == (src, dst, kind)]
        if accepted is not None:
            def cause(p):
                return next((v[0] for t, i, v in p[5]
                             if t == 2 and i == 0 and v), None)
            found = [p for p in found if cause(p) is not None and
                     (cause(p) == 16) == accepted]
        if not found:
            raise RuntimeError(f"missing GTPv2-C message {kind}: {src} -> {dst}, accepted={accepted}")
        return found

    require(A_MME, B_MME, 133)
    require(B_MME, A_MME, 134, accepted=mode == "positive")
    require(B_MME, B_SGW, 32)
    require(B_SGW, B_MME, 33, accepted=True)
    initial = require(A_SGW, PGW, 32)
    # Retransmission is allowed; replacement Create Session is not.
    if len({p[4] for p in initial}) != 1 or any(
            p[1] == PGW and p[2] == 32 and p[0] != A_SGW for p in packets):
        raise RuntimeError("replacement home PDN Create Session detected")
    initial_rsp = require(PGW, A_SGW, 33, accepted=True)
    anchor = set()
    for p in initial_rsp:
        for kind, _, value in p[5]:
            # F-TEID IE, S5/S8 PGW GTP-C interface type (7).
            if kind == 87 and len(value) >= 5 and value[0] & 63 == 7:
                anchor.add(struct.unpack_from("!I", value, 1)[0])
    if len(anchor) != 1 or 0 in anchor:
        raise RuntimeError("initial PGW control F-TEID missing or inconsistent")
    pgw_teid = next(iter(anchor))
    if mode != "positive":
        require(B_MME, B_SGW, 36)
        require(B_SGW, B_MME, 37, accepted=True)
        if any(p[:3] == (B_SGW, PGW, 34) for p in packets):
            raise RuntimeError("failed preparation changed PGW path")
    else:
        for source, target, old_sgw, new_sgw in (
                (A_MME, B_MME, A_SGW, B_SGW),
                (B_MME, A_MME, B_SGW, A_SGW)):
            require(source, target, 133)
            require(target, source, 134, accepted=True)
            require(source, target, 137)
            require(target, source, 138, accepted=True)
            require(target, source, 135)
            require(source, target, 136, accepted=True)
            require(target, new_sgw, 34)
            require(new_sgw, target, 35, accepted=True)
            require(source, old_sgw, 36)
            require(old_sgw, source, 37, accepted=True)
            mbr = require(new_sgw, PGW, 34)
            if any(p[3] != pgw_teid for p in mbr):
                raise RuntimeError("Modify Bearer changed original home PGW TEID")
            require(PGW, new_sgw, 35, accepted=True)
    if any(p[1] == PGW and p[2] == 36 for p in packets):
        raise RuntimeError("home PGW received a destructive Delete Session")
    print(f"Wire checks passed: {len(packets)} GTPv2-C packets, PGW TEID={pgw_teid:#x}",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--mode", choices=("prepare", "reject", "positive"), required=True)
    args = parser.parse_args()
    build, out = args.build.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    lab = Lab(build, out)
    capture = None
    try:
        a, b = configure(build, out, args.mode)
        capture = lab.start("tcpdump", ["tcpdump", "-i", "lo", "-y", "EN10MB",
                            "-U", "-s", "0", "-w", out / "gtpc.pcap",
                            "udp port 2123"])
        time.sleep(0.5)
        lab.check()
        for name in ("hss", "pcrf", "upf", "sgwu", "smf", "sgwc"):
            lab.nf(name, a, "a")
        for name in ("sgwu", "sgwc"):
            lab.nf(name, b, "b")
        lab.nf("mme", a, "a")
        lab.nf("mme", b, "b")
        time.sleep(7)
        lab.check()
        env = dict(os.environ, S10_PREPARE_ONLY="1" if args.mode == "prepare" else "0",
                   S10_REJECT_TARGET="1" if args.mode == "reject" else "0",
                   TEST_GNB1_ADDR="127.0.3.2", TEST_GNB2_ADDR="127.0.3.3")
        with (out / "driver.log").open("w") as log:
            driver = subprocess.Popen([str(build / "tests/transfer/inter-plmn-s10"),
                                       "-c", str(a)], env=env, stdout=log,
                                      stderr=subprocess.STDOUT, start_new_session=True)
        lab.children.append(("driver", driver))
        deadline = time.monotonic() + 150
        while driver.poll() is None:
            lab.check(exclude=("driver",))
            if time.monotonic() >= deadline:
                raise RuntimeError("S10 driver exceeded 150 seconds")
            time.sleep(0.25)
        if driver.returncode:
            raise RuntimeError(f"S10 driver failed: {driver.returncode}")
        lab.check(exclude=("driver",))
        # Allow asynchronous target rollback response/source release to
        # reach the capture before stopping; wire checks remain mandatory.
        time.sleep(0.5)
        lab.check(exclude=("driver",))
        lab.stop(capture)
        capture = None
        check_wire(out / "gtpc.pcap", args.mode)
        print(f"S10 {args.mode} integration passed", flush=True)
    except Exception as exc:
        print(f"S10 {args.mode} failed: {exc}", file=sys.stderr)
        for log in sorted(out.glob("*.log")):
            print(f"--- {log.name} (tail) ---", file=sys.stderr)
            print("\n".join(log.read_text(errors="replace").splitlines()[-60:]),
                  file=sys.stderr)
        return 1
    finally:
        lab.close()
        for path in out.iterdir():
            if path.is_file():
                path.chmod(0o644)
    return 0


if __name__ == "__main__":
    sys.exit(main())
