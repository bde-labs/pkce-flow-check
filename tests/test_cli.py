import io
import json
import os
import subprocess
import sys
import unittest

from pkce_flow_check.cli import main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = "samples/%s.%s.txt"
DOWNGRADE = ("error: pkce-downgrade: pair: the token request has code_verifier but the authorization request had "
             "no code_challenge; the server MUST reject this token request (RFC 9700 Section 4.8.2)\n")
MISSING_METHOD = (
    "warning: method-defaults-to-plain: code_challenge_method: code_challenge_method is absent, so the server uses "
    "plain (RFC 7636 Section 4.3); send S256 (RFC 9700 Section 2.1.1)\n"
    "error: challenge-mismatch: pair: plain: code_verifier does not equal code_challenge; the server must answer "
    "invalid_grant (RFC 7636 Section 4.6); code_challenge is the S256 value, so send code_challenge_method=S256\n"
    "check: FAIL (1 errors, 1 warnings)\n")
SCAN = (
    'error: rfc-example-value: "samples/rfc-example.auth.txt": code_challenge is the RFC 7636 Appendix B challenge, '
    "a published constant anyone can predict (RFC 9700 Section 2.1.1)\n"
    'error: reused-challenge: "samples/second-login.auth.txt": code_challenge is the same as in '
    '"samples/clean.auth.txt"; each authorization request needs a new code_verifier '
    "(RFC 7636 Section 4.1, RFC 9700 Section 2.1.1)\n"
    "scan: 5 files: FAIL (2 errors, 0 warnings)\n")
AUTH_FILES = ["samples/clean.auth.txt", "samples/downgrade.auth.txt", "samples/missing-method.auth.txt",
              "samples/rfc-example.auth.txt", "samples/second-login.auth.txt"]


def pair(name):
    return ["check", "--auth", SAMPLE % (name, "auth"), "--token", SAMPLE % (name, "token")]


class MemoryOpener:
    def __init__(self, files):
        self.files = files

    def __call__(self, path, mode):
        if mode != "rb":
            raise AssertionError(mode)
        if "\x00" in path:
            raise ValueError("embedded null byte")
        if path not in self.files:
            raise FileNotFoundError(path)
        return io.BytesIO(self.files[path])


class CliTests(unittest.TestCase):
    def call(self, argv, opener=None):
        out, err = io.StringIO(), io.StringIO()
        cwd = os.getcwd()
        os.chdir(ROOT)
        try:
            code = main(argv, out, err) if opener is None else main(argv, out, err, opener)
        finally:
            os.chdir(cwd)
        return code, out.getvalue(), err.getvalue()

    def test_sample_outputs(self):
        table = [
            (pair("clean"), 0, "check: PASS (0 errors, 0 warnings)\n"),
            (pair("rfc-example"), 0, "check: PASS (0 errors, 0 warnings)\n"),
            (pair("rfc-example") + ["--public-client"], 0, "check: PASS (0 errors, 0 warnings)\n"),
            (pair("downgrade"), 1, DOWNGRADE + "check: FAIL (1 errors, 0 warnings)\n"),
            (pair("missing-method"), 1, MISSING_METHOD),
            (["scan"] + AUTH_FILES, 1, SCAN),
            (["scan", "samples/clean.auth.txt", "samples/downgrade.auth.txt"], 0,
             "scan: 2 files: PASS (0 errors, 0 warnings)\n"),
        ]
        for argv, code, expected in table:
            with self.subTest(argv=argv):
                self.assertEqual(self.call(argv), (code, expected, ""))
        code, out, err = self.call(["check", "--auth", "samples/downgrade.auth.txt",
                                    "--token", "samples/clean.token.txt"])
        self.assertEqual((code, out), (1, DOWNGRADE + "check: FAIL (1 errors, 0 warnings)\n"))
        code, out, err = self.call(["check", "--auth", "samples/clean.auth.txt",
                                    "--token", "samples/downgrade.token.txt"])
        self.assertEqual(code, 1)
        self.assertIn("error: challenge-mismatch: pair: S256: BASE64URL(SHA256(code_verifier)) does not equal", out)

    def test_json_report(self):
        code, out, err = self.call(pair("missing-method") + ["--json"])
        self.assertEqual((code, err), (1, ""))
        self.assertTrue(out.endswith("}\n"))
        report = json.loads(out)
        self.assertEqual(sorted(report), ["command", "errors", "files", "findings", "result", "warnings"])
        self.assertEqual(report["command"], "check")
        self.assertEqual(report["files"], ["samples/missing-method.auth.txt", "samples/missing-method.token.txt"])
        self.assertEqual((report["errors"], report["warnings"], report["result"]), (1, 1, "FAIL"))
        self.assertEqual([sorted(f) for f in report["findings"]], [["code", "message", "severity", "where"]] * 2)
        self.assertEqual([f["code"] for f in report["findings"]], ["method-defaults-to-plain", "challenge-mismatch"])
        self.assertEqual(out, json.dumps(report, sort_keys=True, ensure_ascii=True, indent=2) + "\n")
        code, out, err = self.call(["scan", "--json"] + AUTH_FILES)
        report = json.loads(out)
        self.assertEqual((code, report["command"], report["files"], report["errors"]), (1, "scan", AUTH_FILES, 2))
        self.assertEqual([f["where"] for f in report["findings"]],
                         ['"samples/rfc-example.auth.txt"', '"samples/second-login.auth.txt"'])
        code, out, err = self.call(pair("clean") + ["--json"])
        self.assertEqual((code, json.loads(out)["result"], json.loads(out)["findings"]), (0, "PASS", []))
        marker = b"MARKERverifierVALUE0123456789abcdefghijklmn"
        long_a, long_b = "d/" + "x" * 80 + "/a", "d/" + "x" * 80 + "/b"
        files = {"a": b"code_challenge=" + marker, "t": b"code_verifier=" + marker + b"!",
                 long_a: b"code_challenge=" + marker, long_b: b"code_challenge=" + marker}
        for argv in (["check", "--auth", "a", "--token", "t"], ["check", "--auth", "a", "--token", "t", "--json"],
                     ["scan", long_a, long_b], ["scan", "--json", long_a, long_b]):
            code, out, err = self.call(argv, MemoryOpener(files))
            self.assertEqual((code, err), (1, ""))
            self.assertNotIn("MARKER", out)
        self.assertEqual(json.loads(out)["findings"][0]["where"], json.dumps(long_b))

    def test_input_errors(self):
        good = b"code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256\n"
        files = {
            "a": good,
            "t": b"code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk\n",
            "big": b"a=" + b"b" * 65535,
            "max": b"a=" + b"b" * 65534,
            "bad": b"a=1&a=2",
            "sp ace\n": b"x y",
        }
        opener = MemoryOpener(files)
        table = [
            (["check", "--auth", "a", "--token", "t"], 0, "check: PASS (0 errors, 0 warnings)\n", ""),
            (["check", "--auth", "missing", "--token", "t"], 2, "",
             'pkce-flow-check: error: cannot read the authorization request file "missing"\n'),
            (["check", "--auth", "a", "--token", "missing"], 2, "",
             'pkce-flow-check: error: cannot read the token request file "missing"\n'),
            (["check", "--auth", "big", "--token", "t"], 2, "",
             'pkce-flow-check: error: the authorization request file "big" is larger than 65536 bytes\n'),
            (["check", "--auth", "a", "--token", "max"], 1, None, ""),
            (["check", "--auth", "bad", "--token", "t"], 2, "",
             'pkce-flow-check: error: "bad": the authorization request repeats parameter "a"; parameters must not '
             "repeat (RFC 6749 Sections 3.1 and 3.2)\n"),
            (["check", "--auth", "a", "--token", "sp ace\n"], 2, "",
             'pkce-flow-check: error: "sp ace\\n": the token request has byte 0x20 at offset 1; only printable '
             "ASCII without spaces is allowed (percent-encode the rest)\n"),
            (["scan", "a", "bad"], 2, "",
             'pkce-flow-check: error: "bad": the authorization request repeats parameter "a"; parameters must not '
             "repeat (RFC 6749 Sections 3.1 and 3.2)\n"),
            (["scan", "a", "a"], 2, "", "pkce-flow-check: error: the same file is listed twice\n"),
            (["scan", "a", "./a"], 2, "", "pkce-flow-check: error: the same file is listed twice\n"),
            (["check", "--auth", "a\x00", "--token", "t"], 2, "",
             "pkce-flow-check: error: cannot read the authorization request file %s\n" % json.dumps("a\x00")),
            (["scan", "a", "nope"], 2, "", 'pkce-flow-check: error: cannot read the authorization request file "nope"\n'),
        ]
        for argv, code, out, err in table:
            with self.subTest(argv=argv):
                got = self.call(argv, opener)
                self.assertEqual(got[0], code)
                if out is not None:
                    self.assertEqual(got[1], out)
                self.assertEqual(got[2], err)
        many = {"f%d" % i: good for i in range(1001)}
        self.assertEqual(self.call(["scan"] + sorted(many), MemoryOpener(many)),
                         (2, "", "pkce-flow-check: error: scan takes at most 1000 files\n"))

    def test_usage_errors(self):
        table = [
            [],
            ["check"],
            ["check", "--auth", "a"],
            ["check", "--token", "t"],
            ["check", "--au", "a", "--token", "t"],
            ["check", "--auth", "a", "--token", "t", "--public"],
            ["check", "--auth", "a", "--token", "t", "extra"],
            ["scan"],
            ["scan", "--public-client", "a"],
            ["chec", "--auth", "a", "--token", "t"],
            ["--json"],
        ]
        for argv in table:
            with self.subTest(argv=argv):
                code, out, err = self.call(argv, MemoryOpener({}))
                self.assertEqual((code, out), (2, ""))
                self.assertIn("usage: pkce-flow-check", err)
        for argv in (["--help"], ["check", "--help"], ["scan", "-h"]):
            code, out, err = self.call(argv)
            self.assertEqual((code, err), (0, ""))
            self.assertIn("usage: pkce-flow-check", out)

    def test_readme_quickstart(self):
        with open(os.path.join(ROOT, "README.md"), encoding="ascii") as handle:
            readme = handle.read()
        args = " check --auth samples/missing-method.auth.txt --token samples/missing-method.token.txt\n"
        lines = [
            "uvx --from git+https://github.com/bde-labs/pkce-flow-check pkce-flow-check" + args,
            "pipx install git+https://github.com/bde-labs/pkce-flow-check\n",
            "python3 -B -m pkce_flow_check" + args,
        ]
        self.assertIn("```sh\n" + "".join(lines) + "```\n", readme)
        for text in ("It checks saved requests, not a live sign-in.",
                     "It never fetches anything or talks to a server.",
                     "A clean result does not mean the server enforces PKCE.",
                     "\n## Quickstart\n", "\n## Input format\n", "\n## What it checks\n",
                     "\n## Scope and non-goals\n", "\n## Contributing\n"):
            self.assertIn(text, readme)
        self.assertFalse(readme.startswith(("Run ", "Note", "Disclaimer")))
        self.assertIn("```text\n" + MISSING_METHOD + "```\n", readme)
        self.assertIn("```text\n" + SCAN + "```\n", readme)
        self.assertEqual(self.call(pair("missing-method"))[1], MISSING_METHOD)

    def test_subprocess_module_entry(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for module in ("pkce_flow_check", "pkce_flow_check.cli"):
            with self.subTest(module=module):
                done = subprocess.run([sys.executable, "-B", "-m", module] + pair("missing-method"),
                                      cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      universal_newlines=True, check=False)
                self.assertEqual((done.returncode, done.stdout, done.stderr), (1, MISSING_METHOD, ""))
        done = subprocess.run([sys.executable, "-B", "-m", "pkce_flow_check", "scan"], cwd=ROOT, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, check=False)
        self.assertEqual((done.returncode, done.stdout), (2, ""))


if __name__ == "__main__":
    unittest.main()
