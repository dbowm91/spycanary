#!/usr/bin/env python3
"""Deterministic, read-only queue projection from reviewed immutable public records."""
import argparse
import hashlib
import json
from pathlib import Path

from discover_npm import canonical, VERSION
from public_audit import load_data, validate_record
from build import require, token, sha

POLICY_ID = "metadata-only-v1"
JOB_FIELDS = ("artifact_id", "version", "package", "os", "cpu", "source_url",
              "archive_sha256", "registry_integrity", "report_sha256",
              "scanner_version", "ruleset_version", "limits_sha256", "scope")
MAX_JOBS = 500
MAX_QUEUE_BYTES = 2 * 1024 * 1024


def exact_fields(value, fields):
    require(isinstance(value, dict) and set(value) == set(fields), "unexpected queue fields")


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def job_identity(body):
    return hashlib.sha256(b"spycanary-review-job-v1\0" + compact(body)).hexdigest()


def build_job(row, raw_record, profile):
    validate_record(row)
    require(raw_record == canonical(row), "noncanonical record")
    token(profile)
    require(row["scope"] == "verified-tgz-all-regular-members"
            and row["coverage"]["complete"] and row["coverage"]["scanned_files"] > 0,
            "review job requires complete full package")
    body = {k: row[k] for k in JOB_FIELDS}
    body.update(record_sha256=hashlib.sha256(raw_record).hexdigest(),
                review_profile_id=profile, requested_at=row["scanned_at"],
                review_policy_id=POLICY_ID)
    return {"job_id": job_identity(body), **body}


def encode_queue(jobs):
    require(len(jobs) <= MAX_JOBS, "review queue job limit")
    require(len({job["job_id"] for job in jobs}) == len(jobs), "duplicate review job")
    raw = canonical({"schema_version": 1, "policy_id": POLICY_ID,
                     "jobs": sorted(jobs, key=lambda j: j["job_id"])})
    require(len(raw) <= MAX_QUEUE_BYTES, "review queue byte limit")
    return raw


def compile_queue(records_dir, policy):
    exact_fields(policy, ("schema_version", "enabled", "review_profile_id", "artifact_ids", "records"))
    require(policy["schema_version"] == 1 and type(policy["enabled"]) is bool, "invalid queue policy")
    token(policy["review_profile_id"])
    ids = policy["artifact_ids"]
    require(isinstance(ids, list) and len(ids) <= 20 and all(isinstance(x,str) for x in ids)
            and len(set(ids)) == len(ids), "invalid queue artifact allowlist")
    for artifact in ids:
        token(artifact)
    records, _ = load_data(records_dir)
    known = {row["artifact_id"] for row, _ in records.values() if row["scope"] == "verified-tgz-all-regular-members"}
    require(set(ids).issubset(known), "policy includes unknown full-package artifact")
    selected = policy["records"]
    require(isinstance(selected,list) and len(selected)<=MAX_JOBS, "invalid reviewed record selection")
    require(not policy["enabled"] or bool(selected), "enabled review policy must select exact records")
    chosen = set()
    jobs = []
    for selection in selected:
        exact_fields(selection, ("artifact_id","version","record_sha256"))
        artifact = token(selection["artifact_id"])
        version = selection["version"]
        require(artifact in ids and isinstance(version,str) and VERSION.fullmatch(version)
                and len(version)<=96, "review selection outside artifact allowlist or invalid version")
        digest = sha(selection["record_sha256"])
        name = artifact+"--"+version+".json"
        require(name not in chosen and name in records, "duplicate or missing selected record")
        chosen.add(name)
        row, raw = records[name]
        require(hashlib.sha256(raw).hexdigest()==digest, "selected record SHA256 mismatch")
        job=build_job(row,raw,policy["review_profile_id"])
        if policy["enabled"]:
            jobs.append(job)
    result=encode_queue(jobs)
    validate_queue(result,records_dir,{policy["review_profile_id"]},set(ids))
    return result


def validate_queue(raw, records_dir, profiles, artifacts=None):
    require(len(raw) <= MAX_QUEUE_BYTES, "review queue byte limit")
    value = json.loads(raw)
    exact_fields(value, ("schema_version", "policy_id", "jobs"))
    require(value["schema_version"] == 1 and value["policy_id"] == POLICY_ID, "unsupported queue")
    jobs = value["jobs"]
    require(isinstance(jobs, list) and len(jobs) <= MAX_JOBS, "review queue job limit")
    records, _ = load_data(records_dir)
    for job in jobs:
        exact_fields(job, (*JOB_FIELDS, "record_sha256", "review_profile_id", "requested_at", "review_policy_id", "job_id"))
        require(job["review_profile_id"] in profiles, "unapproved local review profile")
        require(artifacts is None or job["artifact_id"] in artifacts, "unapproved local artifact")
        name = job["artifact_id"]+"--"+job["version"]+".json"
        require(name in records, "queue references unknown public record")
        row, original = records[name]
        require(job == build_job(row, original, job["review_profile_id"]), "job or immutable provenance mismatch")
    require(raw == encode_queue(jobs), "queue is not canonical or sorted")
    return jobs


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("records", type=Path)
    p.add_argument("policy", type=Path)
    p.add_argument("--only-job",help="emit exactly one existing policy-selected job for offline fixture")
    a = p.parse_args()
    with a.policy.open("rb") as f:
        raw = f.read(64*1024+1)
    require(len(raw)<=64*1024, "policy byte limit")
    result=compile_queue(a.records,json.loads(raw))
    if a.only_job is not None:
        matches=[job for job in json.loads(result)["jobs"] if job["job_id"]==a.only_job]
        require(len(matches)==1,"unknown policy-selected job")
        result=encode_queue(matches)
    print(result.decode(),end="")
