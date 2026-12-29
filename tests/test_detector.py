import unittest

from sentinel.detector import detect_ssh, detect_web


def fail(second):
    return f"Dec 29 10:{second // 60:02}:{second % 60:02} h sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2"


class DetectorTests(unittest.TestCase):
    def test_brute_force(self):
        alerts = detect_ssh([fail(i) for i in range(5)])
        self.assertEqual([a.rule for a in alerts], ["SSH brute force"])

    def test_slow_failures_ignored(self):
        self.assertEqual(detect_ssh([fail(i * 100) for i in range(5)]), [])

    def test_encoded_xss(self):
        line = '10.0.0.2 - - [x] "GET /?q=%3Cscript%3E HTTP/1.1" 200 1'
        self.assertEqual(detect_web([line])[0].rule, "Cross-site scripting attempt")

    def test_normal_request(self):
        self.assertEqual(detect_web(['10.0.0.2 - - [x] "GET /about HTTP/1.1" 200 1']), [])


if __name__ == "__main__":
    unittest.main()
