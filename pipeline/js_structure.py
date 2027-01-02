"""Optional ast-grep structural JavaScript evidence; never evaluates input."""
import hashlib
import json
from pathlib import Path
import tempfile

from capa_scan import Incomplete, MAX_TOOL, run_tool, snapshot

VERSION = "0.51.4"
MAX_BYTES = 64 * 1024
TIMEOUT = 10
MAX_MATCHES = 64
PATTERNS = {
    "environment_property_under_fetch_body": "process.env.$KEY",
    "file_read_expression_under_fetch_body": "fs.readFileSync($PATH, $$$ARGS)",
}


def rule(name, expression):
    return {"id": name, "language": "JavaScript", "rule": {"all": [
        {"pattern": {"context": "const _ = {body: " + expression + "}", "selector": "pair"}},
        {"inside": {"pattern": "fetch($URL, $OPTIONS)", "stopBy": "end"}}
    ]}}


def prepare_tool(path, expected, work):
    tool = work / "ast-grep"
    digest = snapshot(path, tool, MAX_TOOL, 0o500)
    if digest != expected:
        raise Incomplete("tool_digest_mismatch")
    code, stdout, stderr = run_tool([str(tool), "--version"], work, TIMEOUT)
    if code or stderr.strip() or stdout.strip() != f"ast-grep {VERSION}".encode():
        raise Incomplete("tool_version_mismatch")
    return tool, digest


def bounded_matches(tool, arguments, work, no_match_code=False):
    code, raw, stderr = run_tool([str(tool), *arguments, "--json=compact", "sample.js"], work, TIMEOUT)
    if stderr.strip() or (code != 0 and not (no_match_code and code == 1)):
        raise Incomplete("tool_failure")
    matches = json.loads(raw)
    if type(matches) is not list or len(matches) > MAX_MATCHES or (code == 1 and matches):
        raise Incomplete("match_limit_or_invalid_output")
    return matches


def exact_span(item, raw):
    span = item["range"]["byteOffset"]
    start, end = span["start"], span["end"]
    if (type(start) is not int or type(end) is not int or not 0 <= start < end <= len(raw)
        or raw[start:end] != item["text"].encode()):
        raise Incomplete("range_mismatch")
    return {"offset": start, "length": end - start}


def scan(path, tool, directory, tool_digest):
    rules = [rule(name, expression) for name, expression in PATTERNS.items()]
    result = {"artifact_sha256": None, "tool_sha256": tool_digest, "version": VERSION,
              "scope": "direct_js_syntactic_patterns_only",
              "rules_sha256": hashlib.sha256(json.dumps(rules, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
              "status": "incomplete", "findings": None,
              "whole_artifact_coverage": "not_established", "runtime_behavior": "untested",
              "data_flow": "not_established", "data_transfer": "not_established"}
    with tempfile.TemporaryDirectory(dir=directory, prefix="javascript-") as scratch:
        work = Path(scratch)
        source = work / "sample.js"
        config = work / "sgconfig.yml"
        config.write_text("ruleDirs: []\n")
        try:
            result["artifact_sha256"] = snapshot(path, source, MAX_BYTES, 0o400)
            raw = source.read_bytes()
            raw.decode("utf-8", errors="strict")
            common = ["--config", "sgconfig.yml", "--custom-languages", "ignore"]
            errors = bounded_matches(tool, ["run", *common, "--lang", "javascript", "--kind", "ERROR"],
                                     work, no_match_code=True)
            if errors:
                raise Incomplete("parse_error_nodes")
            findings = []
            for item in rules:
                name = item["id"]
                matches = bounded_matches(tool, ["scan", *common, "--inline-rules",
                                                 json.dumps(item, sort_keys=True, separators=(",", ":"))], work)
                for match in matches:
                    if (match["ruleId"] != name or match["file"] != "sample.js" or
                        match["language"] != "JavaScript"):
                        raise Incomplete("report_identity_mismatch")
                    position = exact_span(match, raw)
                    secondary = match["metaVariables"]["multi"]["secondary"]
                    if len(secondary) != 1:
                        raise Incomplete("ambiguous_context")
                    context = exact_span(secondary[0], raw)
                    if not (context["offset"] <= position["offset"] and
                            position["offset"] + position["length"] <= context["offset"] + context["length"]):
                        raise Incomplete("range_mismatch")
                    findings.append({"class": name, "body_property": position, "fetch_context": context})
                    if len(findings) > MAX_MATCHES:
                        raise Incomplete("match_limit")
            with source.open("rb") as handle:
                after = handle.read(MAX_BYTES + 1)
            if len(after) > MAX_BYTES or hashlib.sha256(after).hexdigest() != result["artifact_sha256"]:
                raise Incomplete("sample_changed")
            result.update(status="structural_pattern_scan_completed", findings=findings)
        except Incomplete as exc:
            result["reason"] = str(exc)
        except (ValueError, OSError, TypeError, KeyError, AttributeError, RecursionError):
            result["reason"] = "input_or_report_error"
    return result
