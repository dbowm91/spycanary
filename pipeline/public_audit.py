#!/usr/bin/env python3
"""Validated, immutable public projections of static audits; never publish raw reports."""
import argparse
import base64
import datetime
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import subprocess
import tempfile
import time
from urllib.parse import quote
from urllib.request import Request, build_opener

from discover_npm import (REGISTRY, PACKAGE, VERSION, NoRedirect, canonical,
                          candidate, discover, metadata, record, variant, utc_now)
from build import parse_report, render, require, token, sha, date, public_url

MAX_RECORDS = 5000
MAX_RECORD_BYTES = 64 * 1024
MAX_PACKUMENT = 32 * 1024 * 1024
RULES = {
    "case.umber-finch.literal": ("case_indicator", "static_indicator", "low"),
    "case.umber-finch.payload-sha256": ("case_indicator", "static_indicator", "low"),
    "case.glistening-summit.literal": ("case_indicator", "static_indicator", "low"),
    "capability.antianalysis.api": ("anti_analysis", "static_indicator", "info"),
    "capability.environment.analysis": ("anti_analysis", "static_indicator", "info"),
    "capability.telemetry.api": ("telemetry", "static_indicator", "info"),
    "capability.performance.api": ("performance", "static_indicator", "info"),
    "capability.fingerprint.api": ("fingerprint", "static_indicator", "info"),
    "marker.unicode.invisible": ("unicode", "static_indicator", "low"),
    "heuristic.analysis-fingerprint-telemetry-cluster": ("cooccurrence", "heuristic", "low"),
    "heuristic.opaque.high-entropy": ("opaque", "heuristic", "low"),
    "heuristic.opaque.encoded-run": ("opaque", "heuristic", "low"),
}
SEVERITIES = {key: value[2] for key, value in RULES.items()}
SCOPES = {"verified-tgz-all-regular-members", "selected-main-native-binary-only"}
RECORD_FIELDS = {"schema_version", "artifact_id", "version", "package", "os", "cpu",
                 "source_url", "archive_sha256", "artifact_sha256", "report_sha256",
                 "registry_integrity", "scope", "scanner_version", "ruleset_version",
                 "limits_sha256", "released_at", "release_source_url", "scanned_at", "coverage", "observations"}
STATUS_FIELDS = {"schema_version", "artifact_id", "state", "changed_at", "last_good_version", "last_good_scanned_at", "last_checked_on", "last_successful_check_on"}


def read_json(path, maximum=MAX_RECORD_BYTES):
    require(path.is_file() and not path.is_symlink(), "invalid data file")
    with path.open("rb") as f:
        data = f.read(maximum + 1)
    require(len(data) <= maximum, "data file size limit")
    return json.loads(data), data


def positive(value):
    require(type(value) is int and value >= 0, "invalid count")
    return value


def keys(value, expected):
    require(isinstance(value, dict) and set(value) == expected, "unexpected public record fields")


def identity(row):
    for key in ("artifact_id", "os", "cpu"):
        token(row[key])
    require(PACKAGE.fullmatch(row["package"]), "invalid package")
    require(VERSION.fullmatch(row["version"]) and len(row["version"]) <= 96, "invalid version")
    return row["artifact_id"] + "--" + row["version"] + ".json"


def validate_record(row):
    keys(row, RECORD_FIELDS)
    require(row["schema_version"] == 1 and row["scope"] in SCOPES, "unsupported public record")
    name = identity(row)
    expected = REGISTRY + row["package"] + "/-/" + row["package"].split("/")[-1] + "-" + row["version"] + ".tgz"
    require(row["source_url"] == expected, "unexpected source URL")
    for key in ("archive_sha256", "artifact_sha256", "report_sha256", "limits_sha256"):
        sha(row[key])
    require(row["scope"] != "verified-tgz-all-regular-members" or row["artifact_sha256"] == row["archive_sha256"], "archive artifact digest mismatch")
    integrity=row["registry_integrity"]
    require(re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==",integrity),"invalid registry integrity")
    decoded=base64.b64decode(integrity[7:],validate=True)
    require(len(decoded)==64 and "sha512-"+base64.b64encode(decoded).decode()==integrity,"noncanonical registry integrity")
    for key in ("scanner_version", "ruleset_version"):
        token(row[key])
    date(row["scanned_at"])
    require((row["released_at"] is None) == (row["release_source_url"] is None), "release provenance mismatch")
    if row["released_at"] is not None:
        date(row["released_at"])
        require(row["released_at"]<=row["scanned_at"],"release date after scan")
        require(row["release_source_url"] == REGISTRY + quote(row["package"], safe="@"), "unexpected release metadata URL")
    cov = row["coverage"]
    keys(cov, {"complete", "scanned_files", "scanned_bytes", "skipped_count"})
    require(type(cov["complete"]) is bool, "invalid coverage")
    for key in ("scanned_files", "scanned_bytes", "skipped_count"):
        positive(cov[key])
    require(cov["scanned_files"] <= 20000 and cov["scanned_bytes"] <= 1024*1024*1024, "coverage outside scanner limits")
    require(not cov["complete"] or cov["skipped_count"] == 0, "coverage mismatch")
    require(row["scope"] != "selected-main-native-binary-only" or cov["scanned_files"] == 1, "scope mismatch")
    require(isinstance(row["observations"], list) and len(row["observations"]) <= len(RULES), "invalid observations")
    previous = ""
    for finding in row["observations"]:
        keys(finding, {"rule_id", "category", "kind", "files_with_rule"})
        rule = finding["rule_id"]
        require(rule in RULES and rule > previous and (finding["category"], finding["kind"]) == RULES[rule][:2], "invalid normalized rule")
        require(0 < positive(finding["files_with_rule"]) <= cov["scanned_files"], "invalid file count")
        previous = rule
    return name


def utc_day(value):
    require(isinstance(value,str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",value),"invalid UTC date")
    require(datetime.date.fromisoformat(value).isoformat()==value,"invalid UTC date")
    return value


def validate_status(row):
    keys(row, STATUS_FIELDS)
    require(row["schema_version"] == 1 and row["state"] in {"healthy", "stale_error", "untested_error"}, "invalid status")
    token(row["artifact_id"])
    date(row["changed_at"])
    checked=utc_day(row["last_checked_on"])
    success=row["last_successful_check_on"]
    require(row["changed_at"][:10]<=checked,"status transition after latest check")
    if success is not None:
        require(utc_day(success)<=checked,"successful check after latest check")
    if row["last_good_version"] is None:
        require(row["last_good_scanned_at"] is None and row["state"] == "untested_error" and success is None, "invalid last good")
    else:
        require(VERSION.fullmatch(row["last_good_version"]) and row["state"] != "untested_error", "invalid last good version")
        date(row["last_good_scanned_at"])
        require(success is not None and row["last_good_scanned_at"][:10]<=success,"successful check before last good audit")
    require(row["state"]!="healthy" or success==checked,"healthy state requires successful latest check")
    return row["artifact_id"] + ".json"


def project(report_path, manifest_entry, package, os_name, cpu, integrity):
    require(manifest_entry["report"]==report_path.name,"manifest report mismatch")
    parsed = parse_report(manifest_entry, report_path.parent, SEVERITIES)
    report, _ = read_json(report_path, 64 * 1024 * 1024)
    counts = {}
    for file in report["files"]:
        unique = set()
        for finding in file["findings"]:
            rule = finding["rule_id"]
            require(rule in RULES and (finding["category"], finding["kind"]) == RULES[rule][:2], "unapproved rule/category")
            require(rule not in unique, "duplicate rule in file")
            unique.add(rule)
            counts[rule] = counts.get(rule, 0) + 1
    cov = report["coverage"]
    row = {"schema_version":1, "artifact_id":parsed["artifact"], "version":parsed["version"],
           "package":package, "os":os_name, "cpu":cpu, "source_url":parsed["source"],
           "archive_sha256":parsed["archive"], "artifact_sha256":parsed["archive"] if parsed["scope"] == "verified-tgz-all-regular-members" else report["files"][0]["sha256"],
           "report_sha256":parsed["digest"], "registry_integrity":integrity, "scope":parsed["scope"],
           "scanner_version":parsed["scanner"], "ruleset_version":parsed["ruleset"], "limits_sha256":parsed["limit_profile"],
           "released_at":parsed["release"], "release_source_url":parsed["release_source"], "scanned_at":parsed["date"],
           "coverage":{"complete":cov["complete"],"scanned_files":cov["scanned_files"],"scanned_bytes":cov["scanned_bytes"],"skipped_count":len(cov["skipped"])},
           "observations":[{"rule_id":r,"category":RULES[r][0],"kind":RULES[r][1],"files_with_rule":counts[r]} for r in sorted(counts)]}
    validate_record(row)
    return row


def load_data(root):
    records = {}; statuses = {}
    require(root.is_dir() and not root.is_symlink(), "invalid data directory")
    require({p.name for p in root.iterdir()} == {"records", "status"}, "unexpected data layout")
    for sub, result, verify in (("records",records,validate_record),("status",statuses,validate_status)):
        folder=root/sub
        require(folder.is_dir() and not folder.is_symlink(), "invalid data subdirectory")
        for i,p in enumerate(sorted(folder.iterdir())):
            require(i<MAX_RECORDS, "public history record limit")
            row,raw=read_json(p)
            require(verify(row)==p.name and raw==canonical(row), "noncanonical or mismatched public record")
            result[p.name]=(row,raw)
    for status,_ in statuses.values():
        if status["last_good_version"] is not None:
            lookup=status["artifact_id"]+"--"+status["last_good_version"]+".json"
            require(lookup in records and records[lookup][0]["coverage"]["complete"] and records[lookup][0]["scanned_at"]==status["last_good_scanned_at"], "status refers to nonexistent or incomplete audit")
    return records,statuses


def write_data(root, records, statuses):
    require(not root.exists(), "output data directory must be new")
    for sub, rows in (("records",records),("status",statuses)):
        (root/sub).mkdir(parents=True)
        for name,(_,raw) in sorted(rows.items()):
            (root/sub/name).write_bytes(raw)


def variant_row(row):
    common = {k:v for k,v in row.items() if k != "alias"}
    variant(common)
    if "alias" in row:
        alias=row["alias"];keys(alias,{"parent_package","dependency"})
        require(PACKAGE.fullmatch(alias["parent_package"]) and PACKAGE.fullmatch(alias["dependency"]), "invalid alias identity")
    return common


def resolve(row):
    common=variant_row(row)
    if "alias" not in row:
        return discover(common)
    alias=row["alias"]; parent=alias["parent_package"]
    a=metadata(parent,"latest")
    require(isinstance(a,dict),"malformed alias parent metadata")
    require(a.get("name")==parent and VERSION.fullmatch(a["version"]), "invalid alias parent")
    b=metadata(parent,a["version"])
    require(isinstance(b,dict),"malformed alias parent exact metadata")
    require(b.get("name")==parent and b.get("version")==a["version"], "alias parent exact mismatch")
    require(isinstance(a.get("optionalDependencies"),dict) and isinstance(b.get("optionalDependencies"),dict),"malformed alias dependencies")
    value=a["optionalDependencies"][alias["dependency"]]
    require(value==b["optionalDependencies"][alias["dependency"]], "alias dependency exact mismatch")
    prefix="npm:"+common["package"]+"@"
    require(isinstance(value,str) and value.startswith(prefix) and VERSION.fullmatch(value[len(prefix):]), "unreviewed alias target")
    version=value[len(prefix):]
    c=candidate(common,metadata(common["package"],version))
    require(c["version"]==version, "exact alias version mismatch")
    return c


def release_time(c):
    url=REGISTRY+quote(c["package"],safe="@")
    with build_opener(NoRedirect()).open(Request(url,headers={"User-Agent":"spycanary-static-audit","Accept":"application/json"}),timeout=30) as src:
        data=bytearray();deadline=time.monotonic()+90
        while chunk:=src.read(65536):
            require(time.monotonic()<=deadline,"release metadata deadline")
            data.extend(chunk)
            require(len(data)<=MAX_PACKUMENT,"release metadata size limit")
    pack=json.loads(data)
    require(pack["name"]==c["package"],"release metadata identity mismatch")
    meta=pack["versions"][c["version"]]
    require(candidate({k:c[k] for k in ("artifact_id","package","os","cpu")},meta)==c,"release metadata version mismatch")
    t=datetime.datetime.fromisoformat(pack["time"][c["version"]].replace("Z","+00:00"))
    require(t.tzinfo is not None,"release time missing timezone")
    return t.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),url


def latest(records, artifact):
    rows=[v[0] for v in records.values() if v[0]["artifact_id"]==artifact and v[0]["coverage"]["complete"]]
    return max(rows,key=lambda r:(r["released_at"] or r["scanned_at"],r["version"])) if rows else None


def set_status(statuses, artifact, state, last, checked_at=None):
    name=artifact+".json"
    checked_at=checked_at or utc_now()
    date(checked_at)
    today=utc_day(checked_at[:10])
    old=statuses.get(name)
    previous=old[0] if old else None
    require(previous is None or (today>=previous["last_checked_on"] and checked_at>=previous["changed_at"]),"monitor clock regressed")
    transition={"state":state,"last_good_version":last["version"] if last else None,
                "last_good_scanned_at":last["scanned_at"] if last else None}
    changed=previous is None or any(transition[k]!=previous[k] for k in transition)
    last_success=today if state=="healthy" else previous["last_successful_check_on"] if previous else last["scanned_at"][:10] if last else None
    row={"schema_version":1,"artifact_id":artifact,**transition,
         "changed_at":checked_at if changed else previous["changed_at"],
         "last_checked_on":today,"last_successful_check_on":last_success}
    validate_status(row)
    if previous==row:
        return
    statuses[name]=(row,canonical(row))


def audit(existing, output, allowlist, scanner):
    records,statuses=load_data(existing)
    config,_=read_json(allowlist)
    keys(config,{"schema_version","variants"})
    require(config["schema_version"]==1 and 0<len(config["variants"])<=20,"invalid reviewed variants")
    require(len({variant_row(r)["artifact_id"] for r in config["variants"]})==len(config["variants"]),"duplicate variant")
    log=[]
    for row in config["variants"]:
        artifact=row["artifact_id"]
        last=latest(records,artifact)
        stage="registry_resolution"
        try:
            c=resolve(row);name=identity(c)
            stage="version_identity"
            if name in records:
                old=records[name][0]
                require(all(old[k]==c[k] for k in ("package","os","cpu","version","source_url","registry_integrity","scope")),"immutable version metadata changed")
                require(last is None or old["version"]==last["version"],"registry latest points to older recorded version")
                state="unchanged"
            else:
                stage="release_time"
                released,source=release_time(c)
                require(last is None or last["released_at"] is None or released>=last["released_at"],"registry latest release date regressed")
                stage="private_static_audit"
                with tempfile.TemporaryDirectory(prefix="spycanary-private-") as tmp:
                    root=Path(tmp)
                    receipt=record(c,root,scanner.resolve(),[])
                    p=root/artifact/c["version"]/"report.json"
                    manifest={"report":p.name,"report_sha256":receipt["report_sha256"],"artifact_id":artifact,"version":c["version"],"scanned_at":receipt["scanned_at"],"source_url":c["source_url"],"archive_sha256":receipt["archive_sha256"],"scope":c["scope"],"released_at":released,"release_source_url":source}
                    stage="public_projection"
                    public=project(p,manifest,c["package"],c["os"],c["cpu"],c["registry_integrity"])
                    require(public["coverage"]["complete"] and public["coverage"]["scanned_files"]>0,"incomplete public projection")
                    records[name]=(public,canonical(public))
                state="audited"
            set_status(statuses,artifact,"healthy",latest(records,artifact))
        except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as ex:
            # Error messages can contain remote or local content. Emit class only.
            state="stale_error" if last else "untested_error"
            set_status(statuses,artifact,state,last)
            log.append({"artifact_id":artifact,"state":state,"stage":stage,"error_class":type(ex).__name__})
            continue
        log.append({"artifact_id":artifact,"state":state})
    write_data(output,records,statuses)
    print(canonical({"schema_version":1,"results":log}).decode(),end="")


def render_public(data, output, review_sidecar=None, synthetic=False):
    records,statuses=load_data(data)
    from reviews import read_reviews
    reviews=read_reviews(review_sidecar,records,synthetic)
    entries=[]
    for row,raw in records.values():
        cov=row["coverage"]
        entries.append({"artifact":row["artifact_id"],"version":row["version"],"date":row["scanned_at"],"release":row["released_at"],"release_source":row["release_source_url"],"source":row["source_url"],"archive":row["archive_sha256"],"digest":row["report_sha256"],"scanner":row["scanner_version"],"ruleset":row["ruleset_version"],"scope":row["scope"],"limit_profile":row["limits_sha256"],"complete":cov["complete"],"scanned_files":cov["scanned_files"],"scanned_bytes":cov["scanned_bytes"],"skipped":cov["skipped_count"],"findings":{(f["rule_id"],f["kind"]):f["files_with_rule"] for f in row["observations"]},"review":reviews.get(hashlib.sha256(raw).hexdigest())})
    from html import escape
    h=render(entries,SEVERITIES,synthetic)
    status_html="<section><h2>Release monitoring</h2><p>UTC check dates; healthy means monitoring is current. Errors retain the last good record.</p><ul>"
    for status,_ in sorted(statuses.values(),key=lambda x:x[0]["artifact_id"]):
        status_html+="<li>"+escape(status["artifact_id"])+" — "+escape(status["state"])+" · checked "+escape(status["last_checked_on"])+" · last successful "+escape(status["last_successful_check_on"] or "none")+" · state since "+escape(status["changed_at"])+" · last good "+escape(status["last_good_version"] or "none")+"</li>"
    h=h.replace("<main>","<main>"+status_html+"</ul></section>",1)
    require(not output.exists() or (output.is_dir() and not any(output.iterdir())),"output must be empty")
    output.mkdir(parents=True,exist_ok=True)
    (output/"index.html").write_text(h,encoding="utf-8")
    assets=Path(__file__).resolve().parents[1]/"dashboard/assets"
    for name in ("style.css","filter.js","methodology.html"):
        shutil.copyfile(assets/name,output/name)


def verify_extension(old,new,allowlist):
    a,ast=load_data(old); b,bst=load_data(new)
    require(all(name in b and raw==b[name][1] for name,(_,raw) in a.items()),"existing public records are not immutable")
    config,_=read_json(allowlist)
    keys(config,{"schema_version","variants"})
    require(config["schema_version"]==1 and 0<len(config["variants"])<=20,"invalid reviewed variants")
    variants={variant_row(row)["artifact_id"]:variant_row(row) for row in config["variants"]}
    require(len(variants)==len(config["variants"]),"duplicate variant")
    require(set(ast).issubset(bst),"existing monitoring status removed")
    require(set(bst)=={key+".json" for key in variants},"unexpected monitoring status")
    for name,(row,_) in b.items():
        if name not in a:
            expected=variants.get(row["artifact_id"])
            require(expected is not None and all(row[k]==v for k,v in expected.items()),"unreviewed new artifact")
            require(row["scope"]=="verified-tgz-all-regular-members" and row["coverage"]["complete"],"incomplete new public record")



if __name__=="__main__":
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("audit");a.add_argument("existing",type=Path);a.add_argument("output",type=Path);a.add_argument("allowlist",type=Path);a.add_argument("scanner",type=Path)
    r=sub.add_parser("render");r.add_argument("data",type=Path);r.add_argument("output",type=Path);r.add_argument("--reviews",type=Path);r.add_argument("--synthetic-preview",action="store_true")
    v=sub.add_parser("verify-extension");v.add_argument("old",type=Path);v.add_argument("new",type=Path);v.add_argument("allowlist",type=Path)
    args=p.parse_args()
    if args.command=="audit":audit(args.existing,args.output,args.allowlist,args.scanner)
    elif args.command=="render":render_public(args.data,args.output,args.reviews,args.synthetic_preview)
    else:verify_extension(args.old,args.new,args.allowlist)
