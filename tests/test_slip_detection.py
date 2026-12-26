import unittest
from slip_blocker import SlipClassifier, SequenceUnwrapper

def pkt(seq):
    d=bytearray(16); d[:2]=b'\\x00\\x00'; d[2:4]=seq.to_bytes(2,'big'); return bytes(d)

class Tests(unittest.TestCase):
    def test_clean_54fps(self):
        c=SlipClassifier()
        for i in range(10):
            r=c.inspect(pkt(i),i/54)
            if i: self.assertFalse(r.slip)
    def test_burst_flags_current_packet(self):
        c=SlipClassifier(); c.inspect(pkt(0),0.0)
        r=c.inspect(pkt(5),1/54)
        self.assertTrue(r.slip); self.assertGreaterEqual(abs(r.jump_ms),40)
    def test_pause_reanchors(self):
        c=SlipClassifier(); c.inspect(pkt(10),0.0)
        self.assertFalse(c.inspect(pkt(11),0.5).slip)
        self.assertFalse(c.inspect(pkt(12),0.5+1/54).slip)
    def test_rollover(self):
        u=SequenceUnwrapper(); self.assertEqual(u.push(65534),65534); self.assertEqual(u.push(65535),65535); self.assertEqual(u.push(0),65536); self.assertEqual(u.push(1),65537)
    def test_non_game_payload(self):
        self.assertIsNone(SlipClassifier().inspect(b'ordinary UDP payload',0.0))

if __name__ == '__main__': unittest.main()
