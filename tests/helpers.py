from pkce_flow_check.rules import check_pair

RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
VERIFIER = "rH1Q-0UqbSNOIF5ZmmvKjl260yL6oN_JJdIxIgwjK2o"
CHALLENGE = "mWjKX2aAaPQ9-wrHqOkuvXPY7eH7_1G8LHPbzR_JWDg"
HEX = "9968ca5f668068f43dfb0ac7a8e92ebd73d8ede1fbff51bc2c73dbcd1fc95838"
STANDARD = "mWjKX2aAaPQ9+wrHqOkuvXPY7eH7/1G8LHPbzR/JWDg="


def auth(challenge=CHALLENGE, method="S256"):
    params = {"response_type": "code", "client_id": "demo-client-7f3a"}
    if challenge is not None:
        params["code_challenge"] = challenge
    if method is not None:
        params["code_challenge_method"] = method
    return params


def token(verifier=VERIFIER):
    params = {"grant_type": "authorization_code", "client_id": "demo-client-7f3a"}
    if verifier is not None:
        params["code_verifier"] = verifier
    return params


def codes(findings):
    return [(f.severity, f.code, f.where) for f in findings]


def run(challenge=CHALLENGE, method="S256", verifier=VERIFIER, public_client=False):
    return check_pair(auth(challenge, method), token(verifier), public_client)
