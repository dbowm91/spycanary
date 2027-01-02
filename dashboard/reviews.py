"""Validate an explicitly selected, owner-reviewed presentation sidecar."""
import hashlib
import json

from build import date, require, sha

LEVELS = ("low", "moderate", "high", "very_high")
KINDS = {"static", "decompilation", "syscall", "packet", "file_effect", "disclosure"}


def text(value, limit):
    require(type(value) is str and 0 < len(value) <= limit and value.isprintable(),
            "invalid reviewed text")


def read_reviews(path, records, synthetic):
    if path is None:
        return {}
    require(path.is_file() and not path.is_symlink(), "review sidecar must be a regular file")
    with path.open("rb") as source:
        raw = source.read(64 * 1024 + 1)
    require(len(raw) <= 64 * 1024, "review sidecar limit")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate reviewed field")
            result[key] = value
        return result
    doc = json.loads(raw, object_pairs_hook=unique)
    require(type(doc) is dict and set(doc) == {"schema_version", "synthetic", "reviews"}
            and type(doc["schema_version"]) is int and doc["schema_version"] == 1
            and type(doc["synthetic"]) is bool and doc["synthetic"] == synthetic
            and type(doc["reviews"]) is list and len(doc["reviews"]) <= 64,
            "invalid review sidecar")
    known = {hashlib.sha256(blob).hexdigest(): row for row, blob in records.values()}
    reviews = {}
    for review in doc["reviews"]:
        require(type(review) is dict and set(review) == {
            "record_sha256", "reviewed_at", "approved", "model", "likelihood",
            "trust_boundary", "rationale", "evidence"
        }, "invalid review")
        identity = sha(review["record_sha256"])
        require(identity in known and identity not in reviews and review["approved"] is True
                and date(review["reviewed_at"]) >= known[identity]["scanned_at"]
                and review["likelihood"] in LEVELS, "unapproved, stale or mismatched review")
        text(review["model"], 128)
        text(review["rationale"], 1200)
        boundary = review["trust_boundary"]
        require(type(boundary) is dict and set(boundary) == {"status", "summary"}
                and boundary["status"] in ("consistent", "unclear", "appears_exceeded"),
                "invalid trust boundary")
        text(boundary["summary"], 400)
        evidence = review["evidence"]
        require(type(evidence) is list and 1 <= len(evidence) <= 8, "invalid evidence")
        classes, receipts = set(), set()
        for signal in evidence:
            require(type(signal) is dict and set(signal) == {"kind", "receipt_sha256", "summary"}
                    and signal["kind"] in KINDS, "invalid evidence signal")
            receipt = sha(signal["receipt_sha256"])
            require(receipt not in receipts, "duplicate evidence receipt")
            receipts.add(receipt)
            classes.add(signal["kind"])
            text(signal["summary"], 400)
        if review["likelihood"] in ("high", "very_high"):
            minimum = 3 if review["likelihood"] == "very_high" else 2
            require(len(classes) >= minimum and classes & {"syscall", "packet", "file_effect"}
                    and boundary["status"] == "appears_exceeded",
                    "strong assessment needs distinct signals and apparent trust-boundary breach")
        reviews[identity] = review
    return reviews
