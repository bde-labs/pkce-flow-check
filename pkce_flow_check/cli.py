import argparse
import contextlib
import json
import os
import sys

from .request import InputError, MAX_BYTES, read_authorization, read_token
from .rules import check_pair, scan


def main(argv=None, stdout=None, stderr=None, opener=open):
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    parser = argparse.ArgumentParser(prog="pkce-flow-check", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", allow_abbrev=False)
    check.add_argument("--auth", required=True, metavar="FILE")
    check.add_argument("--token", required=True, metavar="FILE")
    check.add_argument("--public-client", action="store_true")
    check.add_argument("--json", action="store_true")
    scan_parser = commands.add_parser("scan", allow_abbrev=False)
    scan_parser.add_argument("--json", action="store_true")
    scan_parser.add_argument("files", nargs="+", metavar="FILE")
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2

    def read(path, label, reader):
        try:
            with opener(path, "rb") as handle:
                data = handle.read(MAX_BYTES + 1)
        except (OSError, ValueError):
            raise InputError("cannot read the %s file %s" % (label, json.dumps(path)))
        if len(data) > MAX_BYTES:
            raise InputError("the %s file %s is larger than 65536 bytes" % (label, json.dumps(path)))
        try:
            return reader(data)
        except InputError as exc:
            raise InputError("%s: %s" % (json.dumps(path), exc.reason))

    try:
        if args.command == "check":
            files = [args.auth, args.token]
            auth = read(args.auth, "authorization request", read_authorization)
            token = read(args.token, "token request", read_token)
            findings = check_pair(auth, token, args.public_client)
        else:
            files = args.files
            if len(files) > 1000:
                raise InputError("scan takes at most 1000 files")
            if len(set(map(os.path.normpath, files))) != len(files):
                raise InputError("the same file is listed twice")
            flows = [(path, read(path, "authorization request", read_authorization)) for path in files]
            findings = scan(flows)
    except InputError as exc:
        stderr.write("pkce-flow-check: error: %s\n" % exc.reason)
        return 2
    errors = sum(f.severity == "error" for f in findings)
    warnings = sum(f.severity == "warning" for f in findings)
    result = "FAIL" if errors else "PASS"
    if args.json:
        report = {"command": args.command, "errors": errors, "warnings": warnings, "result": result,
                  "files": files, "findings": [f._asdict() for f in findings]}
        stdout.write(json.dumps(report, sort_keys=True, ensure_ascii=True, indent=2) + "\n")
    else:
        for finding in findings:
            stdout.write("%s: %s: %s: %s\n" % finding)
        prefix = "check" if args.command == "check" else "scan: %d files" % len(files)
        stdout.write("%s: %s (%d errors, %d warnings)\n" % (prefix, result, errors, warnings))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
