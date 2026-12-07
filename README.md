# pkce-flow-check

Check one saved OAuth sign-in request and its token request offline, and find the PKCE mistakes that RFC 7636 and RFC 9700 forbid: a missing method, a wrong S256 value, a verifier sent without a challenge, and reused or copied challenges.

[![Checks](https://github.com/bde-labs/pkce-flow-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/pkce-flow-check/actions/workflows/checks.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/pkce-flow-check pkce-flow-check check --auth samples/missing-method.auth.txt --token samples/missing-method.token.txt
pipx install git+https://github.com/bde-labs/pkce-flow-check
python3 -B -m pkce_flow_check check --auth samples/missing-method.auth.txt --token samples/missing-method.token.txt
```

```text
warning: method-defaults-to-plain: code_challenge_method: code_challenge_method is absent, so the server uses plain (RFC 7636 Section 4.3); send S256 (RFC 9700 Section 2.1.1)
error: challenge-mismatch: pair: plain: code_verifier does not equal code_challenge; the server must answer invalid_grant (RFC 7636 Section 4.6); code_challenge is the S256 value, so send code_challenge_method=S256
check: FAIL (1 errors, 1 warnings)
```

The client computed an S256 challenge but did not send `code_challenge_method`, so the server falls back to `plain` and the token request fails.

`pkce-flow-check scan samples/*.auth.txt` looks across many saved sign-in requests:

```text
error: rfc-example-value: "samples/rfc-example.auth.txt": code_challenge is the RFC 7636 Appendix B challenge, a published constant anyone can predict (RFC 9700 Section 2.1.1)
error: reused-challenge: "samples/second-login.auth.txt": code_challenge is the same as in "samples/clean.auth.txt"; each authorization request needs a new code_verifier (RFC 7636 Section 4.1, RFC 9700 Section 2.1.1)
scan: 5 files: FAIL (2 errors, 0 warnings)
```

It checks saved requests, not a live sign-in. It never fetches anything or talks to a server. A clean result does not mean the server enforces PKCE.

## Input format

- `--auth FILE`: the authorization request, as a full URL (`https://...?...`, `myapp://...?...` or `/authorize?...`) or a bare query string (`response_type=code&...`).
- `--token FILE`: the token request body (`application/x-www-form-urlencoded`), without the HTTP headers.

Each file is one line of printable ASCII. Outer spaces and line breaks are ignored. A space or a raw non-ASCII byte inside the line is an input error: percent-encode it. Parameters must not repeat, and a parameter sent with an empty value counts as not sent (RFC 6749 Sections 3.1 and 3.2). Files are limited to 65,536 bytes and 100 parameters. `scan` takes up to 1,000 files.

The tool never prints a verifier or a challenge. Messages show lengths, the method name, file names, and at most one offending character with its 0-based offset in the percent-decoded value.

## What it checks

| Code | Severity | Rule |
| --- | --- | --- |
| `method-without-challenge` | warning | `code_challenge_method` without `code_challenge` |
| `method-defaults-to-plain` | warning | challenge without a method: the server uses `plain` (RFC 7636 Section 4.3) |
| `plain-method` | warning | `plain` exposes the verifier; use S256 (RFC 7636 Section 4.2, RFC 9700 Section 2.1.1) |
| `unknown-method` | error | any method other than exact `plain` or `S256`, for example `s256` (RFC 7636 Section 4.4.1) |
| `challenge-syntax` | error | challenge is not 43 to 128 of `A-Z a-z 0-9 - . _ ~` (RFC 7636 Section 4.2) |
| `s256-length` | error | an S256 challenge is not exactly 43 characters |
| `s256-noncanonical-tail` | error | an S256 challenge ends in a character outside `AEIMQUYcgkosw048` |
| `verifier-syntax` | error | verifier is not 43 to 128 unreserved characters (RFC 7636 Section 4.1) |
| `verifier-missing` | error | challenge sent, but no `code_verifier` in the token request (RFC 7636 Section 4.5) |
| `pkce-downgrade` | error | `code_verifier` sent, but the sign-in request had no challenge (RFC 9700 Section 4.8.2) |
| `pkce-required` | warning, or error with `--public-client` | no PKCE at all (RFC 9700 Section 2.1.1) |
| `challenge-mismatch` | error | the recomputed challenge differs; the message names a hex digest, padding, standard base64 or a plain value (RFC 7636 Section 4.6) |
| `rfc-example-value` | error (`scan`) | the RFC 7636 Appendix B challenge or verifier is used as a challenge |
| `reused-challenge` | error (`scan`) | the same challenge appears in more than one file |

Why the tail rule works: SHA-256 gives 32 bytes, which is 256 bits. Unpadded base64url needs 43 characters, which hold 258 bits, so the last 2 bits are always zero and only 16 of the 64 characters can end a real S256 challenge.

`--json` prints a report with the keys `command`, `errors`, `files`, `findings`, `result` and `warnings`. Exit codes: `0` no errors, `1` at least one error, `2` usage error or unreadable input.

## Scope and non-goals

- No redirect URI matching, `state`, `nonce`, `grant_type`, DPoP, token responses or server metadata.
- No judgment of verifier entropy (RFC 7636 Section 7).
- No claims about how a specific OAuth library or server behaves.
- All bundled samples use made-up values or the public RFC 7636 Appendix B example.

## Contributing

Report bugs at https://github.com/bde-labs/pkce-flow-check/issues. Ask questions and share ideas at https://github.com/bde-labs/pkce-flow-check/discussions.

Issues, new synthetic fixtures and pull requests are welcome. Please keep fixtures made-up, never real codes, tokens or client IDs. Run `bash check` before you open a pull request; it needs only Python 3.9+ and no network.
