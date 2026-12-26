import unittest
from slip_blocker import SlipClassifier, SequenceUnwrapper, CS_SERVER_MASK

def p2p(seq):
    d=bytearray(16); d[:2]=b'\x00\x00'; d[2:4]=seq.to_bytes(2,'big'); return bytes(d)

def cs(seq):
    d=bytearray(24); d[:2]=b'\xf1\x88'
    raw=(0xffff-seq)^CS_SERVER_MASK
    d[9:11]=raw.to_bytes(2,'big')
    return bytes(d)

class Tests(unittest.TestCase):
    def test_clean_54fps(self):
        c=SlipClassifier()
        for i in range(10):
            r=c.inspect(p2p(i),i/54)
            if i: self.assertFalse(r.slip)
    def test_burst_flags_current_packet(self):
        c=SlipClassifier(); c.inspect(p2p(0),0.0)
        r=c.inspect(p2p(5),1/54)
        self.assertTrue(r.slip); self.assertGreaterEqual(abs(r.jump_ms),40)
    def test_pause_reanchors(self):
        c=SlipClassifier(); c.inspect(p2p(10),0.0)
        self.assertFalse(c.inspect(p2p(11),0.5).slip)
        self.assertFalse(c.inspect(p2p(12),0.5+1/54).slip)
    def test_rollover(self):
        u=SequenceUnwrapper(); self.assertEqual(u.push(65534),65534); self.assertEqual(u.push(65535),65535); self.assertEqual(u.push(0),65536); self.assertEqual(u.push(1),65537)
    def test_non_game_payload(self):
        self.assertIsNone(SlipClassifier().inspect(b'ordinary UDP payload',0.0))
    def test_client_server_clean_sequence(self):
        c=SlipClassifier()
        for i in range(10):
            r=c.inspect_client_server(cs(i),i/54)
            if i: self.assertFalse(r.slip)
    def test_client_server_slip(self):
        c=SlipClassifier(); c.inspect_client_server(cs(0),0.0)
        r=c.inspect_client_server(cs(5),1/54)
        self.assertTrue(r.slip)
        self.assertEqual(r.mode,"client-server")
    def test_rejects_other_client_server_payload(self):
        self.assertIsNone(SlipClassifier().inspect_client_server(b'\x00\x00'+bytes(20),0.0))

if __name__ == '__main__': unittest.main()
