#!/usr/bin/env python3
"""Verify an InboxCNX seal proof without InboxCNX code. Standard library only.

    python3 verify.py proof.json raw.eml [--chain roots.json] [--tokens DIR]
    python3 verify.py proof.json [--chain roots.json] [--tokens DIR]

proof.json  the body of GET /v1/messages/{id}/seal, or of
            GET /v1/lock-events/{id}/seal, which takes no raw.eml
raw.eml     the raw source of the mail, GET /v1/raw/{id}
roots.json  the roots of GET /seal/roots, as one JSON list or pages ({"data": [...]})
DIR         writes <authority>.der per time stamp for `openssl ts -verify`

Exit status 0 when every check holds, 1 otherwise.
"""

import argparse
import base64
import hashlib
import json
import re
import sys
from pathlib import Path


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def unique(pairs: list) -> dict:
    """Of a name given twice, two readers could see different values."""
    body = dict(pairs)
    if len(body) != len(pairs):
        raise ValueError("a name is given twice")
    return body


def no_constant(name: str):
    """NaN and Infinity, which Python reads and JSON does not know."""
    raise ValueError(f"{name} is not JSON")


def parse(text: str):
    return json.loads(text, object_pairs_hook=unique, parse_constant=no_constant)


def node(value: str) -> bytes:
    """A hash: 32 bytes in lowercase hex, never any other length."""
    if not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("a hash is not 32 bytes in lowercase hex")
    return bytes.fromhex(value)


def audit_path(value) -> list:
    """An audit path: a list, its hashes checked one by one on the way up."""
    if not isinstance(value, list):
        raise ValueError("a path is not a list")
    return value


def integer(value) -> int:
    """An index or a size: a JSON integer, never a float or a boolean."""
    if type(value) is not int:
        raise ValueError("an index or a size is not a whole number")
    return value


def read_leaf(text: str) -> dict:
    leaf = parse(text)
    if not isinstance(leaf, dict):
        raise ValueError("the leaf is not a JSON object")
    return leaf


def root_from_path(index: int, size: int, leaf_hash: bytes, path: list):
    """RFC 9162 section 2.1.3.2: the root an RFC 6962 audit path leads to."""
    if not 0 <= index < size:
        return None
    fn, sn, r = index, size - 1, leaf_hash
    for hex_node in path:
        p = node(hex_node)
        if sn == 0:
            return None
        if fn % 2 == 1 or fn == sn:
            r = sha256(b"\x01", p, r)
            while fn % 2 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = sha256(b"\x01", r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def follow(step: dict, data: bytes):
    """The root of one tree for the leaf `data`, None if it is not the stated one."""
    path = audit_path(step["path"])
    root = root_from_path(integer(step["index"]), integer(step["size"]), sha256(b"\x00", data), path)
    return root if root == node(step["root"]) else None


def check_proof(proof: dict, raw) -> list:
    errors = []
    # The only name of the leaf that is read here. Its hash covers all of it.
    leaf = read_leaf(proof["leaf"])
    if "contentHash" not in leaf:
        if raw is not None:
            errors.append("the leaf names no contentHash, so it takes no file")
    elif raw is None:
        errors.append("the leaf names a contentHash: the raw mail is needed")
    elif sha256(raw) != node(leaf["contentHash"]):
        errors.append("the raw mail does not match contentHash")
    subtree = follow(proof["subtree"], proof["leaf"].encode("utf-8"))
    if subtree is None:
        errors.append("the leaf does not lead to the subtree root")
        return errors
    tree = follow(proof["tree"], subtree)
    if tree is None:
        errors.append("the subtree root does not lead to the tree root")
        return errors
    root = proof["root"]
    if sha256(node(root["previousRoot"]), tree) != node(root["root"]):
        errors.append("the tree root and previousRoot do not give the root")
    return errors


def check_chain(roots: list, proof_root: dict) -> list:
    errors = []
    previous = None
    for r in sorted(roots, key=lambda r: integer(r["index"])):
        if sha256(node(r["previousRoot"]), node(r["treeRoot"])) != node(r["root"]):
            errors.append(f"root {r['index']} is not SHA-256(previousRoot ‖ treeRoot)")
        if previous is not None and previous["index"] + 1 != r["index"]:
            errors.append(f"the chain has no root between {previous['index']} and {r['index']}")
        elif previous is not None and r["previousRoot"] != previous["root"]:
            errors.append(f"root {r['index']} does not link to root {previous['index']}")
        if r["index"] == 0 and r["previousRoot"] != "00" * 32:
            errors.append("root 0 does not start from 32 zero bytes")
        previous = r
    if not any(r["index"] == proof_root["index"] and r["root"] == proof_root["root"] for r in roots):
        errors.append(f"the chain does not hold root {integer(proof_root['index'])} of the proof")
    return errors


def load_roots(path: str) -> list:
    data = parse(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data["data"]
    return [r for page in data for r in (page["data"] if isinstance(page, dict) and "data" in page else [page])]


def tokens_of(proof: dict) -> dict:
    """The token of each authority. A proof saved in the older form names them in `tokens`."""
    if "timestamps" not in proof:
        tokens = proof["tokens"]
    else:
        tokens = unique([(t["authority"], t["token"]) for t in proof["timestamps"]])
    for authority in tokens:
        # It comes from the file under test and becomes a file name.
        if not re.fullmatch("[a-z0-9-]+", authority):
            raise ValueError("the name of a time stamp authority is not plain")
    return tokens


def write_tokens(proof: dict, directory: Path) -> None:
    files = {a: base64.b64decode(t, validate=True) for a, t in tokens_of(proof).items() if t}
    directory.mkdir(parents=True, exist_ok=True)
    for authority, token in files.items():
        (directory / f"{authority}.der").write_bytes(token)


def printable(text: str) -> str:
    """The text with everything but plain ASCII as JSON escapes."""
    return "".join(c if " " <= c <= "~" else json.dumps(c)[1:-1] for c in text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("proof")
    parser.add_argument("raw", nargs="?")
    parser.add_argument("--chain")
    parser.add_argument("--tokens")
    args = parser.parse_args()

    roots = []
    try:
        proof = parse(Path(args.proof).read_text(encoding="utf-8"))
        errors = check_proof(proof, Path(args.raw).read_bytes() if args.raw else None)
        index = integer(proof["root"]["index"])
        if args.chain:
            roots = load_roots(args.chain)
            errors += check_chain(roots, proof["root"])
        if args.tokens:
            write_tokens(proof, Path(args.tokens))
    except (OSError, ValueError, LookupError, TypeError, AttributeError, RecursionError) as e:
        errors = [f"the input cannot be checked: {e!r}"]

    for e in errors:
        print(f"FAIL: {e}", file=sys.stderr)
    if errors:
        return 1
    print(f"OK: this text is in root {index}")
    print(printable(proof["leaf"]))
    print(f"root {proof['root']['root']}")
    if roots:
        latest = max(roots, key=lambda r: r["index"])
        print(f"latest root {latest['index']} {latest['root']}: compare with roots.txt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
