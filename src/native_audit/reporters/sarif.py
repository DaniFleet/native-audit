"""SARIF 2.1.0 report: the same findings, for a CI consumer.

GitHub code scanning and most CI scanners read SARIF. This is a translation of
findings already on disk, not a second opinion: every field comes from a
``Finding`` or from the route that implements its endpoint. Output is
deterministic (no timestamp, no absolute path), so a repeat run over the same
ledger writes the same bytes.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import tempfile
from pathlib import Path
from typing import Protocol, Sequence
from urllib.parse import quote_from_bytes

from ..ledger import Finding, Severity

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

# SARIF has three levels. ``none`` means "reported, not a problem", which is
# the honest mapping for an informational finding.
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "none",
}

# Least severe last, so the first entry is the worst.
_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class Located(Protocol):
    """The parts of ``orchestrator.Route`` a SARIF location needs."""

    label: str
    file: str
    line: int


def _rule_id(bug_class: str) -> str:
    """A stable identifier: SARIF ids are slugs, bug classes are prose."""
    slug = "".join(char if char.isalnum() else "-" for char in bug_class.lower())
    return "-".join(part for part in slug.split("-") if part) or "finding"


def _rules(findings: Sequence[Finding]) -> tuple[list[dict[str, object]], dict[str, int]]:
    """One rule per rule id, in id order, with the worst level it produced.

    Grouping is by id, not by class text: ``auth bypass`` and ``Auth-Bypass``
    are the same rule once slugged, and two rules with one id would make
    ``ruleId`` ambiguous. The label is the smallest text in the group, so the
    output does not depend on finding order.
    """
    worst: dict[str, Severity] = {}
    label: dict[str, str] = {}
    for finding in findings:
        rule_id = _rule_id(finding.bug_class)
        seen = worst.get(rule_id)
        if seen is None or _RANK[finding.severity] < _RANK[seen]:
            worst[rule_id] = finding.severity
        current = label.get(rule_id)
        if current is None or finding.bug_class < current:
            label[rule_id] = finding.bug_class

    ordered = sorted(worst)
    rules: list[dict[str, object]] = []
    index: dict[str, int] = {}
    for position, rule_id in enumerate(ordered):
        rules.append(
            {
                "id": rule_id,
                "name": label[rule_id],
                "shortDescription": {"text": label[rule_id]},
                "defaultConfiguration": {"level": _LEVEL[worst[rule_id]]},
            }
        )
        index[rule_id] = position
    return rules, index


_WINDOWS_ABSOLUTE = re.compile(r"^[A-Za-z]:[\\/]|^\\\\")


def _encode(piece: str) -> str:
    """Percent-encode a path as UTF-8, keeping ``/`` as the separator.

    ``surrogateescape`` is deliberate: a POSIX filename is a byte string, and
    a name that is not valid UTF-8 arrives here as surrogates. Encoding the
    bytes we were given keeps the location usable instead of aborting the
    whole export with ``UnicodeEncodeError``.
    """
    return quote_from_bytes(piece.encode("utf-8", "surrogateescape"), safe="/")


def _last_part(path: str) -> str:
    return re.split(r"[\\/]+", path.rstrip("\\/"))[-1]


def _route_uri(path: str) -> str:
    """A route's file is already repo-relative on this host; encode it as-is.

    The extractor builds it with ``path.relative_to(root)``, so the only
    adjustment is the separator: on Windows a route reads ``pkg\\app.py`` and
    SARIF wants ``pkg/app.py``. On POSIX every character, backslash and colon
    included, is part of a legal filename; rewriting one would point CI at a
    different file, so nothing else is touched.
    """
    if os.sep == "\\":
        path = path.replace("\\", "/")
    return _encode(path)


def _file_uri(path: str) -> str:
    """A finding's own ``file`` is free text from the ledger, not a route.

    It may have been written on another host or by hand, so an absolute path
    here would carry a machine's directory layout into CI. Such a path keeps
    only its last part. A relative one is left exactly as written, which keeps
    a POSIX name like ``C:src\\auth.py`` recoverable.
    """
    if os.path.isabs(path) or _WINDOWS_ABSOLUTE.match(path):
        base = _last_part(path)
        if base:
            return _encode(base)
    # ``..`` cannot be part of a filename, so a normalised path that still
    # climbs out of the repository came from a hand edit, not the extractor.
    walk = path.replace("\\", "/") if os.sep == "\\" else path
    if (normalised := posixpath.normpath(walk)) == ".." or normalised.startswith("../"):
        return _encode(_last_part(path))
    return _encode(path)


def _location(finding: Finding, routes: dict[str, Located]) -> dict[str, object]:
    """The code location when a route owns this endpoint, else a logical one.

    ``uri`` is repo-relative because the route files are, and CI resolves it
    from the repository root. An endpoint with no route in this run (a resumed
    finding, a route the extractor no longer sees) still gets a result: a
    logical location keeps it visible instead of dropping evidence.
    """
    route = routes.get(finding.endpoint) if finding.endpoint is not None else None
    if route is not None and route.file:
        return {
            "physicalLocation": {
                "artifactLocation": {"uri": _route_uri(route.file)},
                "region": {"startLine": max(1, route.line)},
            }
        }
    if finding.file is not None:
        return {"physicalLocation": {"artifactLocation": {"uri": _file_uri(finding.file)}}}
    return {
        "logicalLocations": [
            {"fullyQualifiedName": finding.endpoint, "kind": "function"}
        ]
    }


def _result(
    finding: Finding, routes: dict[str, Located], index: dict[str, int]
) -> dict[str, object]:
    properties: dict[str, object] = {
        "bugClass": finding.bug_class,
        "confidence": finding.confidence,
        "evidence": finding.evidence,
        "fix": finding.fix,
        "severity": finding.severity.value,
    }
    if finding.endpoint is not None:
        properties["endpoint"] = finding.endpoint
    if finding.live is not None:
        properties["live"] = finding.live
    return {
        "ruleId": _rule_id(finding.bug_class),
        "ruleIndex": index[_rule_id(finding.bug_class)],
        "level": _LEVEL[finding.severity],
        "message": {"text": f"{finding.root_cause} Fix: {finding.fix}"},
        "locations": [_location(finding, routes)],
        "partialFingerprints": {"nativeAuditFindingId/v1": finding.id},
        "properties": properties,
    }


def render_sarif(
    *,
    target: str,
    routes: Sequence[Located],
    findings: Sequence[Finding],
    tool_version: str,
) -> str:
    """Render one SARIF run. ``findings`` order does not matter."""
    # A duplicated label is a malformed route table, not a finding; resolve it
    # to the same route whatever order the extractor emitted, so output stays
    # deterministic.
    by_label: dict[str, Located] = {}
    for route in routes:
        current = by_label.get(route.label)
        if current is None or (route.file, route.line) < (current.file, current.line):
            by_label[route.label] = route
    rules, index = _rules(findings)
    ordered = sorted(findings, key=lambda item: (_RANK[item.severity], item.id))
    document = {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "native-audit",
                        "version": tool_version,
                        "rules": rules,
                    }
                },
                "results": [_result(item, by_label, index) for item in ordered],
                "properties": {"target": target},
            }
        ],
    }
    # ``ensure_ascii`` keeps a lone surrogate in finding prose (a filename
    # decoded with ``surrogateescape``) representable: it becomes a JSON
    # escape instead of a write that dies half-way.
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def write_sarif(path: str | os.PathLike[str], **kwargs: object) -> Path:
    """Write the document atomically, with a temp file no other writer shares.

    ``mkstemp`` creates the name exclusively in the destination directory, so
    two writers never fight over one temporary and a pre-existing file (or
    hard link) cannot be written through. A failed write removes its own temp
    and leaves the previous artifact alone.
    """
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    text = render_sarif(**kwargs)  # type: ignore[arg-type]
    handle, temporary = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
    )
    try:
        try:
            stream = os.fdopen(handle, "w", encoding="utf-8")
        except BaseException:
            # ``fdopen`` did not take ownership, so nothing would close the
            # descriptor. Close it here, then fall through to the cleanup.
            os.close(handle)
            raise
        with stream:
            stream.write(text)
        os.replace(temporary, destination)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return destination
