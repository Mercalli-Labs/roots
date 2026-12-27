# SPDX-License-Identifier: Apache-2.0
# /// script
# requires-python = ">=3.12"
# dependencies = ["cryptography>=44", "rfc8785>=0.1.4"]
# ///
"""Check one Mercalli ledger record using only public data.

This file stands alone: it imports nothing else from the Mercalli code, so you
can read all of it and trust only what you have read. Run it with

    uv run verify_record.py record-proof.json

where record-proof.json is the output of `mercalli-node verify --record` (or a
record proof published by Mercalli Labs). It checks, in order:

  record_hash  the record's SHA-256 over its RFC 8785 canonical JSON
  statement    the day's anchor statement, fetched from the public roots
               repository or its mirror, is canonical and is the one named
  signature    the host's Ed25519 signature over the statement
  public_key   the signing key is the one you pinned with --public-key
  coverage     the statement covers this record's chain and seq
  inclusion    the RFC 6962 inclusion proof leads to the statement's root
  tsr          the RFC 3161 token signs the statement file (checked with
               `openssl ts -verify` against the authority's root certificate)
  ots          the OpenTimestamps proof commits the statement file to a
               Bitcoin block (block headers come from --bitcoin-api, or check
               them against your own node with --offline)

A check prints PASS, FAIL or NOT CHECKED. Anything not checked is said so; the
exit status is non-zero if any check fails.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROOF_FORMAT = "mercalli-record-proof/1"
STATEMENT_FORMAT = "mercalli-anchor/1"
UNHASHED = {"record_hash", "signature", "public_key", "signed_at"}
STATEMENT_KEYS = {
    "version", "chain_id", "day", "kind", "first_seq", "last_seq",
    "record_count", "root", "last_hash", "previous_root", "key_fingerprint",
    "tree",
}  # fmt: skip
CHAIN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
CREATED_AT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")
_HERE = Path(__file__).resolve().parent
# In the package and the repository the certificate is in trust/; in the roots
# repository it sits beside this file.
DEFAULT_TSA_CA = next(
    (
        path
        for path in (
            _HERE / "trust" / "freetsa-root-ca.crt",
            _HERE / "freetsa-root-ca.crt",
        )
        if path.exists()
    ),
    _HERE / "trust" / "freetsa-root-ca.crt",
)
DEFAULT_BITCOIN_API = "https://mempool.space/api"
MAXIMUM_TARGET = 2**192  # at least as much work as a 2014 mainnet block
MAX_DOWNLOAD = 2 * 1024 * 1024

Result = tuple[str, bool | None, str]


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def is_hex(value: object, size: int = 64) -> bool:
    return (
        isinstance(value, str)
        and len(value) == size
        and all(c in "0123456789abcdef" for c in value)
    )


# -- RFC 6962 ------------------------------------------------------------------


def node(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def root_from_path(leaf: bytes, index: int, size: int, path: list[bytes]) -> bytes:
    """RFC 9162 section 2.1.3.2."""
    if not 0 <= index < size:
        raise ValueError("leaf index outside the tree")
    fn, sn, result = index, size - 1, leaf
    for sibling in path:
        if sn == 0:
            raise ValueError("proof too long")
        if fn & 1 or fn == sn:
            result = node(sibling, result)
            while fn and not fn & 1:
                fn, sn = fn >> 1, sn >> 1
        else:
            result = node(result, sibling)
        fn, sn = fn >> 1, sn >> 1
    if sn != 0:
        raise ValueError("proof too short")
    return result


# -- the statement ---------------------------------------------------------------


def read_statement(data: bytes) -> dict[str, Any]:
    envelope = json.loads(data)
    if not isinstance(envelope, dict) or envelope.get("format") != STATEMENT_FORMAT:
        raise ValueError(f"not a {STATEMENT_FORMAT} statement")
    if rfc8785.dumps(envelope) != data:
        raise ValueError("statement file is not in canonical form")
    if set(envelope) != {"format", "public_key", "signature", "statement"}:
        raise ValueError("statement file has unexpected fields")
    statement = envelope["statement"]
    if not isinstance(statement, dict):
        raise ValueError("statement is not an object")
    expected = set(STATEMENT_KEYS)
    if statement.get("kind") == "snap":
        expected |= {"created_at", "reason"}
    elif statement.get("kind") != "daily":
        raise ValueError("statement kind is neither daily nor snap")
    if set(statement) != expected:
        raise ValueError("statement has unexpected or missing fields")

    def integer(key: str, minimum: int) -> int:
        value = statement[key]
        if type(value) is not int or value < minimum:
            raise ValueError(f"{key} is not an integer of at least {minimum}")
        return value

    first, last = integer("first_seq", 1), integer("last_seq", 0)
    if integer("record_count", 0) != last - first + 1:
        raise ValueError("record_count does not match first_seq and last_seq")
    if (statement["record_count"] == 0) != (statement["last_hash"] is None):
        raise ValueError("last_hash does not match record_count")
    if integer("version", 1) != 1 or statement["tree"] != "rfc6962-sha256":
        raise ValueError("unsupported statement version or tree")
    chain_id, day = statement["chain_id"], statement["day"]
    if not isinstance(chain_id, str) or not CHAIN_ID.fullmatch(chain_id):
        raise ValueError("chain_id is malformed")
    if not isinstance(day, str) or not DAY.fullmatch(day):
        raise ValueError("day is malformed")
    date.fromisoformat(day)
    for key in ("root", "key_fingerprint"):
        if not is_hex(statement[key]):
            raise ValueError(f"{key} is not a SHA-256 hash")
    for key in ("last_hash", "previous_root"):
        if statement[key] is not None and not is_hex(statement[key]):
            raise ValueError(f"{key} is not a SHA-256 hash")
    if statement["kind"] == "snap":
        created_at, reason = statement["created_at"], statement["reason"]
        if not isinstance(created_at, str) or not CREATED_AT.fullmatch(created_at):
            raise ValueError("created_at is malformed")
        if created_at[:10] != day:
            raise ValueError("a snap anchor is made on its own day")
        if not isinstance(reason, str) or not 1 <= len(reason) <= 500:
            raise ValueError("reason is missing or too long")
    if not is_hex(envelope["public_key"]) or not is_hex(envelope["signature"], 128):
        raise ValueError("public_key or signature is malformed")
    return envelope


def statement_path(statement: dict[str, Any]) -> str:
    year, month, day = statement["day"].split("-")
    base = f"{statement['chain_id']}/{year}/{month}/{day}"
    if statement["kind"] == "daily":
        return f"{base}.json"
    moment = datetime.fromisoformat(statement["created_at"])
    return f"{base}-snap-{moment:%H%M%S}.json"


# -- RFC 3161 ------------------------------------------------------------------


def der(data: bytes, at: int = 0) -> tuple[int, bytes, int]:
    tag, first = data[at], data[at + 1]
    at += 2
    if first & 0x80:
        count = first & 0x7F
        size = int.from_bytes(data[at : at + count], "big")
        at += count
    else:
        size = first
    if at + size > len(data):
        raise ValueError("truncated DER")
    return tag, data[at : at + size], at + size


def der_items(data: bytes) -> list[tuple[int, bytes]]:
    items, at = [], 0
    while at < len(data):
        tag, value, at = der(data, at)
        items.append((tag, value))
    return items


def token_imprint(reply: bytes) -> tuple[int, bytes | None, str | None]:
    """(status, hashed message, time) from a TimeStampResp."""
    response = der_items(der(reply)[1])
    status = int.from_bytes(der_items(response[0][1])[0][1], "big")
    if len(response) < 2:
        return status, None, None
    content_info = der_items(response[1][1])
    signed_data = der_items(der(content_info[1][1])[1])
    encapsulated = der_items(signed_data[2][1])
    octets = der(encapsulated[1][1])[1]
    info = der_items(der(octets)[1])
    imprint = der_items(info[2][1])
    algorithm = der_items(imprint[0][1])[0][1]
    if algorithm != bytes.fromhex("608648016503040201"):  # SHA-256
        raise ValueError("token does not use SHA-256")
    when = info[4][1].decode("ascii")  # GeneralizedTime: YYYYMMDDHHMMSS[.f]Z
    if len(when) >= 15 and when.endswith("Z"):
        when = (
            f"{when[0:4]}-{when[4:6]}-{when[6:8]}T{when[8:10]}:{when[10:12]}:"
            f"{when[12:-1]}Z"
        )
    return status, imprint[1][1], when


def check_tsr(
    reply: bytes | None, digest: bytes, ca: Path | None, openssl: str
) -> Result:
    if reply is None:
        return "tsr", False, "no RFC 3161 token"
    try:
        status, message, when = token_imprint(reply)
    except (ValueError, IndexError, UnicodeDecodeError) as exc:
        return "tsr", False, f"token is malformed: {exc}"
    if status not in (0, 1) or message != digest:
        return "tsr", False, "token is not for this statement"
    if ca is None:
        return (
            "tsr",
            None,
            f"token names this statement ({when}); pass --tsa-ca to check it",
        )
    with tempfile.NamedTemporaryFile(suffix=".tsr") as stream:
        stream.write(reply)
        stream.flush()
        command = [openssl, "ts", "-verify", "-digest", digest.hex(),
                   "-in", stream.name, "-CAfile", str(ca)]  # fmt: skip
        try:
            done = subprocess.run(command, capture_output=True, text=True, timeout=30)
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            return "tsr", None, f"could not run openssl: {exc}"
    if done.returncode == 0 and "Verification: OK" in done.stdout:
        return "tsr", True, f"signed at {when}, verified by openssl against {ca}"
    return (
        "tsr",
        False,
        f"openssl rejected the token: {(done.stdout + done.stderr).strip()}",
    )


# -- OpenTimestamps ------------------------------------------------------------

OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
PENDING_TAG = bytes.fromhex("83dfe30d2ef90c8e")
BITCOIN_TAG = bytes.fromhex("0588960d73d71901")
LITECOIN_TAG = bytes.fromhex("06869a0d73d71b45")


URI_CHARACTERS = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._/:"
)
MAX_MESSAGE = 4096
UNARY = {
    0x02,
    0x03,
    0x08,
    0x67,
    0xF2,
    0xF3,
}  # sha1 ripemd160 sha256 keccak reverse hexlify
BINARY = {0xF0, 0xF1}  # append prepend


class OtsReader:
    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, count: int) -> bytes:
        if self.at + count > len(self.data):
            raise ValueError("proof is truncated")
        chunk = self.data[self.at : self.at + count]
        self.at += count
        return chunk

    def uint(self) -> int:
        value = shift = 0
        while True:
            byte = self.take(1)[0]
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7
            if shift > 63:
                raise ValueError("varuint is too long")

    def blob(self, maximum: int, minimum: int = 0) -> bytes:
        size = self.uint()
        if not minimum <= size <= maximum:
            raise ValueError(f"field length {size} is out of range")
        return self.take(size)

    def done(self) -> bool:
        return self.at == len(self.data)


def apply_op(tag: int, argument: bytes, message: bytes) -> bytes:
    if len(message) > MAX_MESSAGE:
        raise ValueError("message is too long")
    if tag == 0xF0:
        result = message + argument
    elif tag == 0xF1:
        result = argument + message
    elif tag == 0x08:
        result = sha256(message)
    elif tag == 0x02:
        result = hashlib.sha1(message, usedforsecurity=False).digest()
    elif tag == 0x03:
        result = hashlib.new("ripemd160", message).digest()  # ValueError if absent
    elif tag == 0xF2:
        result = message[::-1]
    elif tag == 0xF3:
        result = message.hex().encode()
    else:  # Keccak-256 is not SHA3-256, and hashlib has no Keccak
        raise ValueError(f"unsupported operation 0x{tag:02x}")
    if len(result) > MAX_MESSAGE:
        raise ValueError("operation result is too long")
    return result


def attestation(reader: OtsReader, message: bytes) -> tuple[bytes, Any, bytes]:
    """(kind, calendar URI or block height or raw payload, attested message)."""
    kind, payload = reader.take(8), reader.blob(8192)
    if kind not in (PENDING_TAG, BITCOIN_TAG, LITECOIN_TAG):
        return kind, payload, message
    inner = OtsReader(payload)
    if kind == PENDING_TAG:
        uri = inner.blob(1000)
        if not uri or not set(uri) <= URI_CHARACTERS:
            raise ValueError("calendar URI contains characters that are not allowed")
        value: Any = uri.decode()
    else:
        value = inner.uint()
    if not inner.done():
        raise ValueError("attestation has trailing bytes")
    return kind, value, message


def walk(
    reader: OtsReader, message: bytes, depth: int = 0
) -> Iterator[tuple[bytes, Any, bytes]]:
    """Yield every attestation in the subtree."""
    if depth > 256:
        raise ValueError("proof is nested too deeply")
    seen: set[tuple[int, bytes]] = set()

    def element(tag: int) -> Iterator[tuple[bytes, Any, bytes]]:
        if tag == 0x00:
            yield attestation(reader, message)
            return
        if tag in BINARY:
            argument = reader.blob(MAX_MESSAGE, 1)
        elif tag in UNARY:
            argument = b""
        else:
            raise ValueError(f"unknown operation 0x{tag:02x}")
        if (tag, argument) in seen:
            raise ValueError("operation appears twice at one node")
        seen.add((tag, argument))
        yield from walk(reader, apply_op(tag, argument, message), depth + 1)

    tag = reader.take(1)[0]
    while tag == 0xFF:
        yield from element(reader.take(1)[0])
        tag = reader.take(1)[0]
    yield from element(tag)


def read_ots(data: bytes) -> tuple[int, bytes, list[tuple[bytes, Any, bytes]]]:
    """(file hash operation, digest, attestations) of an .ots file."""
    reader = OtsReader(data)
    if reader.take(len(OTS_MAGIC)) != OTS_MAGIC:
        raise ValueError("not an OpenTimestamps proof")
    if reader.uint() != 1:
        raise ValueError("unsupported proof version")
    hash_op = reader.take(1)[0]
    sizes = {0x02: 20, 0x03: 20, 0x08: 32, 0x67: 32}
    if hash_op not in sizes:
        raise ValueError(f"unknown file hash 0x{hash_op:02x}")
    digest = reader.take(sizes[hash_op])
    found = list(walk(reader, digest))
    if not reader.done():
        raise ValueError("proof has trailing bytes")
    return hash_op, digest, found


def esplora_header(api: str) -> Callable[[int], bytes]:
    def get(url: str) -> bytes:
        request = urllib.request.Request(
            url, headers={"User-Agent": "verify_record.py"}
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            return bytes(response.read(4096))

    def header(height: int) -> bytes:
        block = get(f"{api.rstrip('/')}/block-height/{height}").decode().strip()
        raw = bytes.fromhex(
            get(f"{api.rstrip('/')}/block/{block}/header").decode().strip()
        )
        if len(raw) != 80 or sha256(sha256(raw))[::-1].hex() != block:
            raise ValueError(f"header for block {height} does not hash to {block}")
        bits = int.from_bytes(raw[72:76], "little")
        exponent, mantissa = bits >> 24, bits & 0x007FFFFF
        target = (
            mantissa << (8 * (exponent - 3))
            if exponent > 3
            else mantissa >> (8 * (3 - exponent))
        )
        if not 0 < target <= MAXIMUM_TARGET or int(block, 16) > target:
            raise ValueError(f"header for block {height} lacks proof of work")
        return raw

    return header


def check_ots(
    proof: bytes | None, digest: bytes, header: Callable[[int], bytes] | None
) -> Result:
    if proof is None:
        return "ots", False, "no OpenTimestamps proof"
    try:
        hash_op, committed, found = read_ots(proof)
    except (ValueError, IndexError) as exc:
        return "ots", False, f"proof is malformed: {exc}"
    if hash_op != 0x08 or committed != digest:
        return "ots", False, "proof is for another file"
    blocks = sorted(
        {(value, message) for tag, value, message in found if tag == BITCOIN_TAG}
    )
    calendars = sorted({value for tag, value, _ in found if tag == PENDING_TAG})
    if not blocks:
        if calendars:
            return (
                "ots",
                None,
                "waiting for Bitcoin confirmation at " + ", ".join(calendars),
            )
        return "ots", False, "proof has no attestation"
    heights = ", ".join(str(h) for h in sorted({h for h, _ in blocks}))
    if header is None:
        return (
            "ots",
            None,
            f"attests Bitcoin block {heights}; compare its Merkle root with your "
            "own node",
        )
    problems = []
    for height, message in blocks:
        try:
            raw = header(height)
        except (OSError, ValueError, urllib.error.URLError) as exc:
            problems.append(f"block {height}: {exc}")
            continue
        if raw[36:68] != message:
            problems.append(f"block {height} does not commit to this proof")
            continue
        when = datetime.fromtimestamp(int.from_bytes(raw[68:72], "little"), UTC)
        return "ots", True, f"in Bitcoin block {height} ({when.isoformat()})"
    return "ots", False, "; ".join(problems)


# -- putting it together -------------------------------------------------------


def check(
    proof: dict[str, Any],
    statement_file: bytes,
    ots_file: bytes | None,
    tsr_file: bytes | None,
    *,
    tsa_ca: Path | None = None,
    public_key: str | None = None,
    header: Callable[[int], bytes] | None = None,
    openssl: str = "openssl",
) -> list[Result]:
    results: list[Result] = []
    record, inclusion, anchor = (
        proof.get(k) for k in ("record", "inclusion", "anchor")
    )
    if proof.get("format") != PROOF_FORMAT or not all(
        isinstance(part, dict) for part in (record, inclusion, anchor)
    ):
        return [("format", False, f"not a {PROOF_FORMAT} file")]
    assert (
        isinstance(record, dict)
        and isinstance(inclusion, dict)
        and isinstance(anchor, dict)
    )
    claimed = record.get("record_hash")
    computed = hashlib.sha256(
        rfc8785.dumps({k: v for k, v in record.items() if k not in UNHASHED})
    ).hexdigest()
    results.append(("record_hash", computed == claimed, f"record hashes to {computed}"))

    try:
        envelope = read_statement(statement_file)
    except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
        return [*results, ("statement", False, str(exc))]
    statement = envelope["statement"]
    file_hash = hashlib.sha256(statement_file).hexdigest()
    path = statement_path(statement)
    results.append(
        (
            "statement",
            file_hash == anchor.get("statement_sha256")
            and path == anchor.get("path")
            and statement["root"] == anchor.get("root"),
            f"{path}, SHA-256 {file_hash}",
        )
    )
    key = bytes.fromhex(envelope["public_key"])
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(
            bytes.fromhex(envelope["signature"]), rfc8785.dumps(statement)
        )
        signed = hashlib.sha256(key).hexdigest() == statement["key_fingerprint"]
    except (InvalidSignature, ValueError):
        signed = False
    results.append(("signature", signed, f"Ed25519 signature by key {key.hex()}"))
    if public_key is None:
        results.append(
            (
                "public_key",
                None,
                f"not pinned: compare {key.hex()} with the host's published key",
            )
        )
    else:
        pinned = key.hex() == public_key.lower()
        results.append(
            (
                "public_key",
                pinned,
                "matches the pinned key"
                if pinned
                else f"is not the pinned key {public_key}",
            )
        )

    seq, index, size = (
        record.get("seq"),
        inclusion.get("leaf_index"),
        inclusion.get("tree_size"),
    )
    first, last = statement["first_seq"], statement["last_seq"]
    covered = (
        record.get("chain_id") == statement["chain_id"]
        and isinstance(seq, int)
        and first <= seq <= last
        and index == seq - first
        and size == statement["record_count"]
    )
    results.append(
        (
            "coverage",
            covered,
            f"statement covers {statement['chain_id']} records {first}-{last}",
        )
    )
    try:
        audit = [bytes.fromhex(str(item)) for item in inclusion.get("audit_path", [])]
        if not (isinstance(index, int) and isinstance(size, int) and is_hex(claimed)):
            raise ValueError("inclusion fields are malformed")
        assert isinstance(claimed, str)
        leaf = sha256(b"\x00" + bytes.fromhex(claimed))
        included = root_from_path(leaf, index, size, audit).hex() == statement["root"]
    except (TypeError, ValueError):
        included = False
    results.append(
        (
            "inclusion",
            included,
            f"the inclusion proof leads to root {statement['root']}",
        )
    )

    digest = sha256(statement_file)
    results.append(check_tsr(tsr_file, digest, tsa_ca, openssl))
    results.append(check_ots(ots_file, digest, header))
    return results


def fetch(bases: list[str], relative: str) -> bytes | None:
    for base in bases:
        if not base.startswith(("https://", "http://")):
            candidate = Path(base) / relative
            if candidate.is_file():
                return candidate.read_bytes()
            continue
        url = f"{base.rstrip('/')}/{relative}"
        request = urllib.request.Request(
            url, headers={"User-Agent": "verify_record.py"}
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return bytes(response.read(MAX_DOWNLOAD))
        except (OSError, urllib.error.URLError) as exc:
            print(f"could not fetch {url}: {exc}", file=sys.stderr)
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("proof", type=Path, help="record proof JSON")
    parser.add_argument(
        "--from",
        dest="sources",
        action="append",
        help="base URL or local clone of the roots repository (repeatable; "
        "default: the locations named in the proof)",
    )
    parser.add_argument("--public-key", help="the host's published Ed25519 key (hex)")
    parser.add_argument(
        "--tsa-ca",
        type=Path,
        default=DEFAULT_TSA_CA if DEFAULT_TSA_CA.exists() else None,
        help="time-stamp authority root certificate "
        "(default: trust/ or beside this file)",
    )
    parser.add_argument(
        "--bitcoin-api",
        default=DEFAULT_BITCOIN_API,
        help="Esplora API for block headers",
    )
    parser.add_argument(
        "--offline", action="store_true", help="do not fetch Bitcoin block headers"
    )
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args(argv)

    proof = json.loads(args.proof.read_text(encoding="utf-8"))
    anchor = proof.get("anchor") if isinstance(proof, dict) else None
    if not isinstance(anchor, dict) or not isinstance(anchor.get("path"), str):
        print(f"{args.proof} is not a {PROOF_FORMAT} file", file=sys.stderr)
        return 2
    sources = args.sources or [str(item) for item in proof.get("locations", [])]
    if not sources:
        print("no public location: pass --from URL or --from PATH", file=sys.stderr)
        return 2
    path = anchor["path"]
    statement = fetch(sources, path)
    if statement is None:
        print(f"could not fetch {path} from any location", file=sys.stderr)
        return 2
    base = path[: -len(".json")]
    results = check(
        proof,
        statement,
        fetch(sources, base + ".ots"),
        fetch(sources, base + ".tsr"),
        tsa_ca=args.tsa_ca,
        public_key=args.public_key,
        header=None if args.offline else esplora_header(args.bitcoin_api),
        openssl=args.openssl,
    )
    labels = {True: "PASS", False: "FAIL", None: "NOT CHECKED"}
    for name, ok, detail in results:
        print(f"{labels[ok]:<12}{name:<12}{detail}")
    failed = [name for name, ok, _ in results if ok is False]
    print(
        "Record verified."
        if not failed
        else "Record NOT verified: " + ", ".join(failed)
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
