import json
from typing import NamedTuple

from . import pkce


class Finding(NamedTuple):
    severity: str
    code: str
    where: str
    message: str


def value(params, name):
    return params.get(name) or None


def check_pair(auth, token, public_client=False):
    challenge = value(auth, "code_challenge")
    method = value(auth, "code_challenge_method")
    verifier = value(token, "code_verifier")
    findings = []
    def add(severity, code, where, message):
        findings.append(Finding(severity, code, where, message))

    comparison = None
    if not challenge and method:
        add("warning", "method-without-challenge", "code_challenge_method", "code_challenge_method is sent without code_challenge, so it binds nothing")
    elif challenge:
        if method is None:
            comparison = "plain"
            add("warning", "method-defaults-to-plain", "code_challenge_method", "code_challenge_method is absent, so the server uses plain (RFC 7636 Section 4.3); send S256 (RFC 9700 Section 2.1.1)")
        elif method == "plain":
            comparison = "plain"
            add("warning", "plain-method", "code_challenge_method", "plain sends the verifier itself in the authorization request; a client that can use S256 must use it (RFC 7636 Section 4.2, RFC 9700 Section 2.1.1)")
        elif method == "S256":
            comparison = "S256"
        else:
            add("error", "unknown-method", "code_challenge_method", pkce.quote(method) + " is not plain or S256 (method names are case-sensitive); the server must answer invalid_request (RFC 7636 Section 4.4.1)")
    if challenge:
        problem = pkce.syntax_problem(challenge, "4.2")
        if problem:
            message = "code_challenge " + problem
            if pkce.first_bad_char(challenge) in ("=", "+", "/"):
                message += "; this looks like standard or padded base64, and S256 uses unpadded base64url"
            add("error", "challenge-syntax", "code_challenge", message)
        elif method == "S256":
            shape = pkce.s256_shape_problem(challenge)
            if shape:
                add("error", shape[0], "code_challenge", "code_challenge " + shape[1])
    verifier_problem = pkce.syntax_problem(verifier, "4.1") if verifier else None
    if verifier_problem:
        add("error", "verifier-syntax", "code_verifier", "code_verifier " + verifier_problem)
    if challenge and not verifier:
        add("error", "verifier-missing", "pair", "the authorization request has code_challenge but the token request has no code_verifier, which is REQUIRED (RFC 7636 Section 4.5)")
    elif verifier and not challenge:
        add("error", "pkce-downgrade", "pair", "the token request has code_verifier but the authorization request had no code_challenge; the server MUST reject this token request (RFC 9700 Section 4.8.2)")
    elif not challenge and not verifier:
        if public_client:
            add("error", "pkce-required", "pair", "no code_challenge; public clients MUST use PKCE (RFC 9700 Section 2.1.1)")
        else:
            add("warning", "pkce-required", "pair", "no code_challenge; public clients MUST use PKCE and it is RECOMMENDED for confidential clients (RFC 9700 Section 2.1.1); --public-client makes this an error")
    if comparison and challenge and verifier and not verifier_problem:
        if comparison == "S256":
            mismatch = pkce.s256_mismatch(verifier, challenge)
        else:
            mismatch = pkce.plain_mismatch(verifier, challenge, method is None)
        if mismatch:
            add("error", "challenge-mismatch", "pair", mismatch)
    return findings


def scan(flows):
    seen = {}
    findings = []
    for path, params in flows:
        challenge = value(params, "code_challenge")
        if not challenge:
            continue
        where = json.dumps(path)
        if challenge in (pkce.RFC_CHALLENGE, pkce.RFC_VERIFIER):
            name = "challenge" if challenge == pkce.RFC_CHALLENGE else "code_verifier"
            findings.append(Finding("error", "rfc-example-value", where, "code_challenge is the RFC 7636 Appendix B %s, a published constant anyone can predict (RFC 9700 Section 2.1.1)" % name))
        if challenge in seen:
            findings.append(Finding("error", "reused-challenge", where, "code_challenge is the same as in %s; each authorization request needs a new code_verifier (RFC 7636 Section 4.1, RFC 9700 Section 2.1.1)" % json.dumps(seen[challenge])))
        else:
            seen[challenge] = path
    return findings
