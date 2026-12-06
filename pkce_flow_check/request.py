import json
import re
from urllib.parse import unquote_plus

MAX_BYTES = 65536
MAX_PARAMS = 100


class InputError(Exception):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def clean_text(data, label):
    stripped = data.strip(b" \t\r\n")
    if not stripped:
        raise InputError("the %s is empty" % label)
    start = len(data) - len(data.lstrip(b" \t\r\n"))
    for i, byte in enumerate(stripped, start):
        if not 0x21 <= byte <= 0x7e:
            raise InputError("the %s has byte 0x%02x at offset %d; only printable ASCII without spaces is allowed (percent-encode the rest)" % (label, byte, i))
    return stripped.decode("ascii")


def query_of(text):
    if re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", text) or text.startswith("/"):
        return text.split("?", 1)[1].split("#", 1)[0] if "?" in text else ""
    return text


def parse_form(text, label):
    if not text:
        return {}
    parts = text.split("&")
    if len(parts) > MAX_PARAMS:
        raise InputError("the %s has more than 100 parameters" % label)
    params = {}
    for i, part in enumerate(parts, 1):
        if "=" not in part:
            raise InputError('the %s parameter %d has no "="' % (label, i))
        name, value = part.split("=", 1)
        try:
            name = unquote_plus(name, errors="strict")
            value = unquote_plus(value, errors="strict")
        except UnicodeDecodeError:
            raise InputError("the %s parameter %d is not valid UTF-8 after percent-decoding" % (label, i))
        if not name:
            raise InputError("the %s parameter %d has an empty name" % (label, i))
        if name in params:
            raise InputError("the %s repeats parameter %s; parameters must not repeat (RFC 6749 Sections 3.1 and 3.2)" % (label, json.dumps(name[:64])))
        params[name] = value
    return params


def read_authorization(data):
    label = "authorization request"
    return parse_form(query_of(clean_text(data, label)), label)


def read_token(data):
    label = "token request"
    return parse_form(clean_text(data, label), label)
