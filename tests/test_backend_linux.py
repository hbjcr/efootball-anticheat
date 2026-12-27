"""Runs the real Linux backend loop against stub NFQUEUE and Scapy modules."""
import sys, types, unittest
from unittest import mock

from anticheat import ANOMALY_TYPES
from backends import linux_nfqueue

ALL = set(ANOMALY_TYPES)
PEER, LOCAL = "8.8.4.4", "10.0.0.30"

class Packet:
    def __init__(self, t, payload, inbound=True):
        self.t, self.payload, self.verdicts = t, payload, []
        self.src, self.dst = (PEER, LOCAL) if inbound else (LOCAL, PEER)
    def get_payload(self): return b"\x45"
    def accept(self): self.verdicts.append("accept")
    def drop(self): self.verdicts.append("drop")

def p2p(seq): return b"\x00\x00" + seq.to_bytes(2, "big") + bytes(12)
def cs(seq): return b"\xf1\x88" + bytes(7) + ((0xFFFF - seq) ^ 0x113F).to_bytes(2, "big") + bytes(13)

def run(packets, monitor_only=False, block=ALL):
    current = []
    class Queue:
        def bind(self, number, handler): self.handler = handler
        def unbind(self): pass
        def run(self):
            for p in packets:
                current[:] = [p]
                self.handler(p)
    def ip(raw):
        p = current[0]
        udp = types.SimpleNamespace(sport=5735, dport=5735, payload=p.payload)
        return types.SimpleNamespace(src=p.src, dst=p.dst, getlayer=lambda layer: udp)
    modules = {"netfilterqueue": types.SimpleNamespace(NetfilterQueue=Queue),
               "scapy": types.ModuleType("scapy"),
               "scapy.all": types.SimpleNamespace(IP=ip, IPv6=ip, UDP="UDP")}
    args = types.SimpleNamespace(block_types=block, monitor_only=monitor_only, max_drop_run=0, queue_num=230)
    with mock.patch.dict(sys.modules, modules), mock.patch("time.monotonic", lambda: current[0].t):
        linux_nfqueue.run(args, None)
    return [i for i, p in enumerate(packets) if p.verdicts == ["drop"]]

def stream(build, prefix=()):
    """150 clean packets, then one arriving 100 ms late."""
    return list(prefix) + [Packet(1 + i / 54, build(i)) for i in range(150)] + [Packet(1 + 149 / 54 + .1, build(150))]

class LinuxBackendTests(unittest.TestCase):
    def test_hold_is_dropped_and_logged(self):
        packets = stream(p2p)
        with self.assertLogs(level="WARNING") as logs:
            self.assertEqual(run(packets), [150])
        self.assertIn("Blocked inbound HOLD anomaly", logs.records[0].getMessage())

    def test_client_server_activates_and_drops(self):
        handshake = [Packet(.5, b"\xe6\x60" + bytes(20), inbound=False), Packet(.6, b"\xf0\x88" + bytes(20))]
        self.assertEqual(run(stream(cs, handshake)), [152])

    def test_monitor_only_passes_everything(self):
        self.assertEqual(run(stream(p2p), monitor_only=True), [])

    def test_every_packet_gets_exactly_one_verdict(self):
        packets = stream(p2p)
        run(packets)
        self.assertTrue(all(len(p.verdicts) == 1 for p in packets))

if __name__ == "__main__":
    unittest.main()
