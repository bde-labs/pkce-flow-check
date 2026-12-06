import unittest

from pkce_flow_check.rules import Finding, check_pair, scan
from tests.helpers import CHALLENGE, HEX, RFC_CHALLENGE, RFC_VERIFIER, STANDARD, VERIFIER, auth, codes, run, token

DOWNGRADE = ("the token request has code_verifier but the authorization request had no code_challenge; "
             "the server MUST reject this token request (RFC 9700 Section 4.8.2)")
MISSING = ("the authorization request has code_challenge but the token request has no code_verifier, "
           "which is REQUIRED (RFC 7636 Section 4.5)")


class RulesTests(unittest.TestCase):
    def test_rfc_example_pair_is_clean(self):
        self.assertEqual(run(RFC_CHALLENGE, "S256", RFC_VERIFIER), [])
        self.assertEqual(run(RFC_CHALLENGE, "S256", RFC_VERIFIER, public_client=True), [])
        self.assertEqual(run(), [])
        self.assertEqual(codes(run(RFC_CHALLENGE, "S256", "x" + RFC_VERIFIER[1:])),
                         [("error", "challenge-mismatch", "pair")])

    def test_method_table(self):
        table = [
            (CHALLENGE, None, VERIFIER, [("warning", "method-defaults-to-plain", "code_challenge_method"),
                                         ("error", "challenge-mismatch", "pair")]),
            (VERIFIER, None, VERIFIER, [("warning", "method-defaults-to-plain", "code_challenge_method")]),
            (VERIFIER, "plain", VERIFIER, [("warning", "plain-method", "code_challenge_method")]),
            (CHALLENGE, "s256", VERIFIER, [("error", "unknown-method", "code_challenge_method")]),
            (CHALLENGE, "S512", VERIFIER, [("error", "unknown-method", "code_challenge_method")]),
            (CHALLENGE, "", VERIFIER, [("warning", "method-defaults-to-plain", "code_challenge_method"),
                                       ("error", "challenge-mismatch", "pair")]),
            (None, "S256", VERIFIER, [("warning", "method-without-challenge", "code_challenge_method"),
                                      ("error", "pkce-downgrade", "pair")]),
            (None, "s256", None, [("warning", "method-without-challenge", "code_challenge_method"),
                                  ("warning", "pkce-required", "pair")]),
        ]
        for challenge, method, verifier, expected in table:
            with self.subTest(method=method, challenge=(challenge or "")[:8]):
                self.assertEqual(codes(run(challenge, method, verifier)), expected)
        messages = [f.message for f in run(CHALLENGE, None, VERIFIER)[:1] + run(VERIFIER, "plain", VERIFIER)
                    + run(CHALLENGE, "s256", VERIFIER) + run(None, "S256", None)[:1]]
        self.assertEqual(messages, [
            "code_challenge_method is absent, so the server uses plain (RFC 7636 Section 4.3); "
            "send S256 (RFC 9700 Section 2.1.1)",
            "plain sends the verifier itself in the authorization request; a client that can use S256 must use it "
            "(RFC 7636 Section 4.2, RFC 9700 Section 2.1.1)",
            '"s256" is not plain or S256 (method names are case-sensitive); the server must answer invalid_request '
            "(RFC 7636 Section 4.4.1)",
            "code_challenge_method is sent without code_challenge, so it binds nothing",
        ])
        long_method = run(CHALLENGE, "M" * 100 + "\n", VERIFIER)[0].message
        self.assertTrue(long_method.startswith('"' + "M" * 64 + '" is not plain'), long_method)

    def test_syntax_findings(self):
        self.assertEqual(run(CHALLENGE + "=", "S256", VERIFIER), [
            Finding("error", "challenge-syntax", "code_challenge",
                    'code_challenge character "=" at offset 43 is not unreserved (A-Z a-z 0-9 - . _ ~) '
                    "(RFC 7636 Section 4.2); this looks like standard or padded base64, and S256 uses unpadded "
                    "base64url"),
            Finding("error", "challenge-mismatch", "pair",
                    'S256: code_challenge is base64url with "=" padding; S256 has no padding (RFC 7636 Section 3)'),
        ])
        self.assertEqual(run("short", "plain", "short"), [
            Finding("warning", "plain-method", "code_challenge_method", run(VERIFIER, "plain", VERIFIER)[0].message),
            Finding("error", "challenge-syntax", "code_challenge",
                    "code_challenge is 5 characters; RFC 7636 Section 4.2 needs 43 to 128"),
            Finding("error", "verifier-syntax", "code_verifier",
                    "code_verifier is 5 characters; RFC 7636 Section 4.1 needs 43 to 128"),
        ])
        self.assertEqual(run(CHALLENGE, "S256", VERIFIER + "!"), [
            Finding("error", "verifier-syntax", "code_verifier",
                    'code_verifier character "!" at offset 43 is not unreserved (A-Z a-z 0-9 - . _ ~) '
                    "(RFC 7636 Section 4.1)"),
        ])
        self.assertEqual(codes(run("a b" + "A" * 50, "S256", VERIFIER)),
                         [("error", "challenge-syntax", "code_challenge"), ("error", "challenge-mismatch", "pair")])
        self.assertNotIn("standard or padded", run("a b" + "A" * 50, "S256", VERIFIER)[0].message)
        self.assertIn("standard or padded", run("+" + "A" * 50, "plain", VERIFIER)[1].message)

    def test_s256_shape(self):
        tail = run(CHALLENGE[:-1] + "h", "S256", VERIFIER)
        self.assertEqual(codes(tail), [("error", "s256-noncanonical-tail", "code_challenge"),
                                       ("error", "challenge-mismatch", "pair")])
        self.assertEqual(tail[0].message, 'code_challenge ends in "h"; an S256 challenge can only end in one of '
                                          "AEIMQUYcgkosw048, so it cannot be S256 output")
        hex_ = run(HEX, "S256", VERIFIER)
        self.assertEqual(codes(hex_), [("error", "s256-length", "code_challenge"),
                                       ("error", "challenge-mismatch", "pair")])
        self.assertEqual(hex_[0].message, "code_challenge is 64 characters; an S256 challenge is exactly 43 "
                                          "(a 32-octet SHA-256 digest in unpadded base64url)")
        self.assertEqual(codes(run(CHALLENGE[:-1] + "h", "plain", CHALLENGE[:-1] + "h")),
                         [("warning", "plain-method", "code_challenge_method")])
        self.assertEqual(codes(run(CHALLENGE[:-1] + "h", None, CHALLENGE[:-1] + "h")),
                         [("warning", "method-defaults-to-plain", "code_challenge_method")])
        self.assertEqual(codes(run(CHALLENGE[:-1] + "h", "s256", VERIFIER)),
                         [("error", "unknown-method", "code_challenge_method")])

    def test_binding_table(self):
        self.assertEqual(run(None, None, VERIFIER), [Finding("error", "pkce-downgrade", "pair", DOWNGRADE)])
        self.assertEqual(run(CHALLENGE, "S256", None), [Finding("error", "verifier-missing", "pair", MISSING)])
        self.assertEqual(run(None, None, None), [Finding(
            "warning", "pkce-required", "pair",
            "no code_challenge; public clients MUST use PKCE and it is RECOMMENDED for confidential clients "
            "(RFC 9700 Section 2.1.1); --public-client makes this an error")])
        self.assertEqual(run(None, None, None, public_client=True), [Finding(
            "error", "pkce-required", "pair", "no code_challenge; public clients MUST use PKCE (RFC 9700 Section 2.1.1)")])
        self.assertEqual(codes(run(None, None, "", public_client=True)), [("error", "pkce-required", "pair")])
        self.assertEqual(codes(run("", "", "")), [("warning", "pkce-required", "pair")])
        self.assertEqual(codes(run("", "S256", VERIFIER)),
                         [("warning", "method-without-challenge", "code_challenge_method"),
                          ("error", "pkce-downgrade", "pair")])
        self.assertEqual(run(CHALLENGE, "S256", ""), [Finding("error", "verifier-missing", "pair", MISSING)])
        self.assertEqual(check_pair({}, {}, False), run(None, None, None))

    def test_comparison_table(self):
        table = [
            (HEX, "hex SHA-256 digest"),
            (HEX.upper(), "hex SHA-256 digest"),
            (CHALLENGE + "=", '"=" padding'),
            (STANDARD, "standard base64"),
            (STANDARD.rstrip("="), "standard base64"),
            (VERIFIER, "plain transform"),
            (RFC_CHALLENGE, "does not equal code_challenge"),
        ]
        seen = set()
        for challenge, phrase in table:
            with self.subTest(challenge=challenge[:10]):
                last = run(challenge, "S256", VERIFIER)[-1]
                self.assertEqual(last.code, "challenge-mismatch")
                self.assertIn(phrase, last.message)
                seen.add(last.message)
        self.assertEqual(len(seen), 5)
        self.assertEqual(run(CHALLENGE, None, VERIFIER)[1].message,
                         "plain: code_verifier does not equal code_challenge; the server must answer invalid_grant "
                         "(RFC 7636 Section 4.6); code_challenge is the S256 value, so send code_challenge_method=S256")
        self.assertEqual(run(CHALLENGE, "plain", VERIFIER)[1].message,
                         "plain: code_verifier does not equal code_challenge; the server must answer invalid_grant "
                         "(RFC 7636 Section 4.6)")

    def test_scan_table(self):
        flows = [
            ("a.txt", auth(CHALLENGE)),
            ("b.txt", auth(None, None)),
            ("c.txt", auth("", "S256")),
            ("d.txt", auth(RFC_CHALLENGE)),
            ("e.txt", auth(CHALLENGE, None)),
            ("f.txt", auth(RFC_VERIFIER, "plain")),
            ("g.txt", auth("", "S256")),
            ("h\n.txt", auth(RFC_CHALLENGE)),
        ]
        self.assertEqual(scan(flows), [
            Finding("error", "rfc-example-value", '"d.txt"',
                    "code_challenge is the RFC 7636 Appendix B challenge, a published constant anyone can predict "
                    "(RFC 9700 Section 2.1.1)"),
            Finding("error", "reused-challenge", '"e.txt"',
                    'code_challenge is the same as in "a.txt"; each authorization request needs a new code_verifier '
                    "(RFC 7636 Section 4.1, RFC 9700 Section 2.1.1)"),
            Finding("error", "rfc-example-value", '"f.txt"',
                    "code_challenge is the RFC 7636 Appendix B code_verifier, a published constant anyone can predict "
                    "(RFC 9700 Section 2.1.1)"),
            Finding("error", "rfc-example-value", '"h\\n.txt"',
                    "code_challenge is the RFC 7636 Appendix B challenge, a published constant anyone can predict "
                    "(RFC 9700 Section 2.1.1)"),
            Finding("error", "reused-challenge", '"h\\n.txt"',
                    'code_challenge is the same as in "d.txt"; each authorization request needs a new code_verifier '
                    "(RFC 7636 Section 4.1, RFC 9700 Section 2.1.1)"),
        ])
        self.assertEqual(scan([]), [])
        self.assertEqual(scan([("a.txt", auth()), ("b.txt", auth(VERIFIER))]), [])

    def test_values_never_printed(self):
        marker = "MARKERverifierVALUE0123456789abcdefghijklmn"
        cases = [
            check_pair(auth(None, None), token(marker), True),
            check_pair(auth(marker, None), token(marker[:-1] + "Z"), True),
            check_pair(auth(marker, "S256"), token(marker), True),
            check_pair(auth(marker + "=", "S256"), token(marker + "!"), True),
            check_pair(auth(marker[:-1] + "h", "S256"), token(None), True),
            scan([("a.txt", auth(marker)), ("b.txt", auth(marker))]),
        ]
        for findings in cases:
            self.assertTrue(findings)
            for finding in findings:
                self.assertNotIn("MARKER", finding.message)
                self.assertNotIn("MARKER", finding.where)

    def test_finding_order(self):
        findings = check_pair({"code_challenge": "+" + "A" * 49, "code_challenge_method": "plain"},
                              {"code_verifier": "A" * 50}, False)
        self.assertEqual(codes(findings), [("warning", "plain-method", "code_challenge_method"),
                                           ("error", "challenge-syntax", "code_challenge"),
                                           ("error", "challenge-mismatch", "pair")])
        findings = check_pair({"code_challenge": "A" * 44, "code_challenge_method": "S256"},
                              {"code_verifier": "A" * 42}, True)
        self.assertEqual(codes(findings), [("error", "s256-length", "code_challenge"),
                                           ("error", "verifier-syntax", "code_verifier")])
        for finding in findings:
            self.assertEqual(finding.message, finding.message.strip())
            self.assertNotIn("\n", finding.message)


if __name__ == "__main__":
    unittest.main()
