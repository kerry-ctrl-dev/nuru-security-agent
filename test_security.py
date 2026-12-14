import unittest
from agent import analyze_text

class LoginEvidenceTests(unittest.TestCase):
    def test_success_address_not_attributed_to_failures(self):
        text = 'failed login\nfailed login\nfailed login\nlogin successful from 192.0.2.1'
        explanations = [f.explanation for f in analyze_text(text)]
        self.assertFalse(any('Repeated source in failed logins' in e for e in explanations))

    def test_repeated_failed_source_detected(self):
        text = '\n'.join(['failed login from 192.0.2.1'] * 3)
        explanations = [f.explanation for f in analyze_text(text)]
        self.assertTrue(any('Repeated source in failed logins' in e for e in explanations))

if __name__ == '__main__':
    unittest.main()
