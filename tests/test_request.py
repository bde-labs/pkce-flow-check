import os
import unittest

from pkce_flow_check.request import InputError, parse_form, query_of, read_authorization, read_token

SAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")


class RequestTests(unittest.TestCase):
    def test_query_of_table(self):
        table = [
            ("https://as.example/authorize?a=1&b=2", "a=1&b=2"),
            ("https://as.example/authorize?a=1#frag", "a=1"),
            ("https://as.example/authorize?a=1?b=2", "a=1?b=2"),
            ("https://as.example/authorize", ""),
            ("https://as.example/authorize?", ""),
            ("HTTP://as.example/x?a=1", "a=1"),
            ("myapp+x.y-z://cb?a=1", "a=1"),
            ("/authorize?a=1#f", "a=1"),
            ("/authorize", ""),
            ("a=1&b=2", "a=1&b=2"),
            ("a=1#b", "a=1#b"),
            ("redirect_uri=https://app.example/cb&a=1", "redirect_uri=https://app.example/cb&a=1"),
            ("redirect_uri=https://app.example/cb?x=1&a=1", "redirect_uri=https://app.example/cb?x=1&a=1"),
            ("1http://as.example/?a=1", "1http://as.example/?a=1"),
        ]
        for text, expected in table:
            with self.subTest(text=text):
                self.assertEqual(query_of(text), expected)

    def test_parse_form(self):
        self.assertEqual(parse_form("", "token request"), {})
        self.assertEqual(parse_form("a=1&b=&c=x+y&d=%2B%3D%2F&e=%C3%A9", "token request"),
                         {"a": "1", "b": "", "c": "x y", "d": "+=/", "e": "\u00e9"})
        self.assertEqual(parse_form("code_verifier=a=b", "token request"), {"code_verifier": "a=b"})
        self.assertEqual(parse_form("x=%zz", "token request"), {"x": "%zz"})
        self.assertEqual(read_authorization(b"  https://as.example/a?code_challenge=abc&x=1#f\r\n"),
                         {"code_challenge": "abc", "x": "1"})
        self.assertEqual(read_authorization(b"https://as.example/authorize\n"), {})
        self.assertEqual(read_authorization(b"client_id=c&redirect_uri=https://app.example/cb&code_challenge=x"),
                         {"client_id": "c", "redirect_uri": "https://app.example/cb", "code_challenge": "x"})
        self.assertEqual(read_token(b"\tcode_verifier=abc\n\n"), {"code_verifier": "abc"})

    def test_input_errors_table(self):
        auth = "the authorization request"
        table = [
            (read_authorization, b"", auth + " is empty"),
            (read_authorization, b" \r\n\t", auth + " is empty"),
            (read_token, b"\n", "the token request is empty"),
            (read_authorization, b"  a=1 b=2",
             auth + " has byte 0x20 at offset 5; only printable ASCII without spaces is allowed "
                    "(percent-encode the rest)"),
            (read_token, b"a=1\nb=2",
             "the token request has byte 0x0a at offset 3; only printable ASCII without spaces is allowed "
             "(percent-encode the rest)"),
            (read_token, b"a=\xc3\xa9",
             "the token request has byte 0xc3 at offset 2; only printable ASCII without spaces is allowed "
             "(percent-encode the rest)"),
            (read_token, b"a=1\x7f",
             "the token request has byte 0x7f at offset 3; only printable ASCII without spaces is allowed "
             "(percent-encode the rest)"),
            (read_authorization, b"https://as.example/a?a=1&b", auth + ' parameter 2 has no "="'),
            (read_token, b"a=1&&b=2", 'the token request parameter 2 has no "="'),
            (read_token, b"=1", "the token request parameter 1 has an empty name"),
            (read_token, b"a=%ff", "the token request parameter 1 is not valid UTF-8 after percent-decoding"),
            (read_token, b"%c3=1", "the token request parameter 1 is not valid UTF-8 after percent-decoding"),
            (read_authorization, b"code_challenge=a&code_challenge=a",
             auth + ' repeats parameter "code_challenge"; parameters must not repeat (RFC 6749 Sections 3.1 and 3.2)'),
            (read_token, b"code_verifier=a&code%5Fverifier=b",
             'the token request repeats parameter "code_verifier"; parameters must not repeat '
             "(RFC 6749 Sections 3.1 and 3.2)"),
            (read_token, b"&".join(b"p%d=1" % i for i in range(101)),
             "the token request has more than 100 parameters"),
        ]
        for reader, data, reason in table:
            with self.subTest(data=data[:24]):
                with self.assertRaises(InputError) as caught:
                    reader(data)
                self.assertEqual(caught.exception.reason, reason)
        self.assertFalse(issubclass(InputError, ValueError))
        self.assertEqual(len(read_token(b"&".join(b"p%d=1" % i for i in range(100)))), 100)

    def test_reads_every_sample(self):
        names = sorted(os.listdir(SAMPLES))
        self.assertEqual(len(names), 9)
        for name in names:
            with open(os.path.join(SAMPLES, name), "rb") as handle:
                data = handle.read()
            reader = read_authorization if name.endswith(".auth.txt") else read_token
            params = reader(data)
            key = "code_verifier" if reader is read_token else "client_id"
            self.assertIn(key, params, name)


if __name__ == "__main__":
    unittest.main()
