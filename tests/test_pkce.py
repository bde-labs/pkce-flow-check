import hashlib
import unittest

from pkce_flow_check import pkce
from tests.helpers import CHALLENGE, HEX, RFC_CHALLENGE, RFC_VERIFIER, STANDARD, VERIFIER

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


class PkceTests(unittest.TestCase):
    def test_rfc_appendix_b(self):
        self.assertEqual(pkce.RFC_VERIFIER, RFC_VERIFIER)
        self.assertEqual(pkce.RFC_CHALLENGE, RFC_CHALLENGE)
        self.assertEqual(pkce.s256(RFC_VERIFIER), RFC_CHALLENGE)
        self.assertEqual(pkce.s256(VERIFIER), CHALLENGE)
        self.assertIsNone(pkce.s256_mismatch(RFC_VERIFIER, RFC_CHALLENGE))
        self.assertIsNone(pkce.s256_shape_problem(RFC_CHALLENGE))

    def test_s256_tail_set(self):
        self.assertEqual(pkce.S256_TAILS, "".join(ALPHABET[i] for i in range(0, 64, 4)))
        seen = set()
        for number in range(4000):
            challenge = pkce.s256("verifier-%05d-padding-to-reach-forty-three-chars" % number)
            self.assertEqual(len(challenge), 43)
            seen.add(challenge[-1])
        self.assertEqual(seen, set(pkce.S256_TAILS))
        self.assertEqual(
            pkce.s256_shape_problem(CHALLENGE[:-1] + "B"),
            ("s256-noncanonical-tail",
             'ends in "B"; an S256 challenge can only end in one of AEIMQUYcgkosw048, so it cannot be S256 output'))
        self.assertEqual(
            pkce.s256_shape_problem(HEX),
            ("s256-length",
             "is 64 characters; an S256 challenge is exactly 43 (a 32-octet SHA-256 digest in unpadded base64url)"))

    def test_syntax_table(self):
        table = [
            (VERIFIER, "4.1", None),
            ("A" * 43, "4.1", None),
            ("~._-" * 32, "4.2", None),
            ("A" * 42, "4.1", "is 42 characters; RFC 7636 Section 4.1 needs 43 to 128"),
            ("A" * 129, "4.2", "is 129 characters; RFC 7636 Section 4.2 needs 43 to 128"),
            ("", "4.1", "is 0 characters; RFC 7636 Section 4.1 needs 43 to 128"),
            (CHALLENGE + "=", "4.2",
             'character "=" at offset 43 is not unreserved (A-Z a-z 0-9 - . _ ~) (RFC 7636 Section 4.2)'),
            ("ab cd", "4.1",
             'character " " at offset 2 is not unreserved (A-Z a-z 0-9 - . _ ~) (RFC 7636 Section 4.1)'),
            ("a\nb" + "A" * 50, "4.1",
             'character "\\n" at offset 1 is not unreserved (A-Z a-z 0-9 - . _ ~) (RFC 7636 Section 4.1)'),
            ("\u00e9" + "A" * 50, "4.2",
             'character "\\u00e9" at offset 0 is not unreserved (A-Z a-z 0-9 - . _ ~) (RFC 7636 Section 4.2)'),
        ]
        for value, section, expected in table:
            with self.subTest(value=value[:12]):
                self.assertEqual(pkce.syntax_problem(value, section), expected)
        self.assertEqual(pkce.first_bad_char("ab+c/"), "+")
        self.assertIsNone(pkce.first_bad_char(VERIFIER))

    def test_mismatch_messages(self):
        generic = ("S256: BASE64URL(SHA256(code_verifier)) does not equal code_challenge; "
                   "the server must answer invalid_grant (RFC 7636 Section 4.6)")
        table = [
            (CHALLENGE, None),
            (HEX, "S256: code_challenge is the hex SHA-256 digest of code_verifier; "
                  "S256 needs unpadded base64url (RFC 7636 Section 4.2)"),
            (HEX.upper(), "S256: code_challenge is the hex SHA-256 digest of code_verifier; "
                          "S256 needs unpadded base64url (RFC 7636 Section 4.2)"),
            (CHALLENGE + "=", 'S256: code_challenge is base64url with "=" padding; S256 has no padding '
                              "(RFC 7636 Section 3)"),
            (STANDARD, 'S256: code_challenge uses standard base64 ("+", "/"); S256 needs base64url ("-", "_") '
                       "(RFC 7636 Section 3)"),
            (STANDARD.rstrip("="), 'S256: code_challenge uses standard base64 ("+", "/"); S256 needs base64url '
                                   '("-", "_") (RFC 7636 Section 3)'),
            (VERIFIER, "S256: code_challenge equals code_verifier, which is the plain transform, "
                       "but the method is S256"),
            (RFC_CHALLENGE, generic),
        ]
        for challenge, expected in table:
            with self.subTest(challenge=challenge[:12]):
                self.assertEqual(pkce.s256_mismatch(VERIFIER, challenge), expected)
        self.assertEqual(hashlib.sha256(VERIFIER.encode("ascii")).hexdigest(), HEX)
        changed = "x" + RFC_VERIFIER[1:]
        self.assertEqual(pkce.s256_mismatch(changed, RFC_CHALLENGE), generic)
        plain = ("plain: code_verifier does not equal code_challenge; "
                 "the server must answer invalid_grant (RFC 7636 Section 4.6)")
        self.assertIsNone(pkce.plain_mismatch(VERIFIER, VERIFIER, True))
        self.assertEqual(pkce.plain_mismatch(VERIFIER, CHALLENGE, False), plain)
        self.assertEqual(pkce.plain_mismatch(VERIFIER, CHALLENGE, True),
                         plain + "; code_challenge is the S256 value, so send code_challenge_method=S256")
        self.assertEqual(pkce.plain_mismatch(VERIFIER, RFC_CHALLENGE, True), plain)


if __name__ == "__main__":
    unittest.main()
