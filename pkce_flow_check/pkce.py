import base64
import hashlib
import json

UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
S256_TAILS = "AEIMQUYcgkosw048"
RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def quote(text):
    return json.dumps(text[:64])


def first_bad_char(value):
    return next ( (c for c in value if c not in UNRESERVED), None)


def syntax_problem(value, section):
    for i, char in enumerate(value):
        if char not in UNRESERVED:
            return "character %s at offset %d is not unreserved (A-Z a-z 0-9 - . _ ~) (RFC 7636 Section %s)" % (json.dumps(char), i, section)
    if not 43 <= len(value) <= 128:
        return "is %d characters; RFC 7636 Section %s needs 43 to 128" % (len(value), section)
    return None


def s256(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")


def s256_shape_problem(challenge):
    if len(challenge) != 43:
        return ("s256-length", "is %d characters; an S256 challenge is exactly 43 (a 32-octet SHA-256 digest in unpadded base64url)" % len(challenge))
    if challenge[-1] not in S256_TAILS:
        return ("s256-noncanonical-tail", "ends in %s; an S256 challenge can only end in one of AEIMQUYcgkosw048, so it cannot be S256 output" % json.dumps(challenge[-1]))
    return None


def s256_mismatch(verifier, challenge):
    digest = hashlib.sha256(verifier.encode("ascii"))
    expected = s256(verifier)
    standard = base64.b64encode(digest.digest()).decode("ascii")
    if challenge == expected:
        return None
    if challenge.lower() == digest.hexdigest():
        return "S256: code_challenge is the hex SHA-256 digest of code_verifier; S256 needs unpadded base64url (RFC 7636 Section 4.2)"
    if challenge == expected + "=":
        return 'S256: code_challenge is base64url with "=" padding; S256 has no padding (RFC 7636 Section 3)'
    if challenge in (standard, standard.rstrip("=")):
        return 'S256: code_challenge uses standard base64 ("+", "/"); S256 needs base64url ("-", "_") (RFC 7636 Section 3)'
    if challenge == verifier:
        return "S256: code_challenge equals code_verifier, which is the plain transform, but the method is S256"
    return "S256: BASE64URL(SHA256(code_verifier)) does not equal code_challenge; the server must answer invalid_grant (RFC 7636 Section 4.6)"


def plain_mismatch(verifier, challenge, method_absent):
    if verifier == challenge:
        return None
    message = "plain: code_verifier does not equal code_challenge; the server must answer invalid_grant (RFC 7636 Section 4.6)"
    if method_absent and challenge == s256(verifier):
        message += "; code_challenge is the S256 value, so send code_challenge_method=S256"
    return message
