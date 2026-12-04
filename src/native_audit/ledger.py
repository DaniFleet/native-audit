"""Resumable audit memory in ``.audit/``: strict models, atomic deterministic JSON.

``scope.json``, ``coverage.json`` and ``findings.json`` are written with sorted
keys and sorted collections through a temporary file plus ``os.replace``, so the
same state always produces the same bytes and a crash never leaves half a file.

Provider config lives here without secrets: only provider, base URL and model.
An unknown field is refused, so a stray API key cannot be persisted by accident.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Callable, Iterable
from enum import Enum
from pathlib import Path

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)

SCOPE_FILE = "scope.json"
COVERAGE_FILE = "coverage.json"
FINDINGS_FILE = "findings.json"

_STRICT = ConfigDict(strict=True, extra="forbid")


class LedgerError(RuntimeError):
    """Unreadable or inconsistent ``.audit`` state."""


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


def _sorted_unique(values: Iterable[str]) -> list[str]:
    seen: list[str] = []
    for value in values:
        if value not in seen:
            seen.append(value)
    return sorted(seen)


def _text(value: str) -> str:
    if not value.strip():
        raise ValueError("value must not be blank")
    return value


class ProviderConfig(BaseModel):
    """LLM endpoint shape. No key, token or header field exists here."""

    model_config = ConfigDict(**_STRICT, frozen=True)

    provider: str = Field(min_length=1)
    base_url: str | None = None
    model: str | None = None

    _provider_text = field_validator("provider")(_text)


class Scope(BaseModel):
    """What the run may touch: typed targets, detected tools, provider shape.

    ``auth`` records only where a session came from (``har`` or ``env:VAR``),
    never a token or a header value, so scope.json cannot carry a secret. A
    resumed run compares it with the session it was given and refuses to mix
    authenticated and anonymous evidence in one audit directory.
    """

    model_config = ConfigDict(**_STRICT, validate_assignment=True)

    targets: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    provider: ProviderConfig | None = None
    url: str | None = None
    repo: str | None = None
    auth: str | None = None

    @field_validator("targets", "tools")
    @classmethod
    def _sorted(cls, values: list[str]) -> list[str]:
        for value in values:
            _text(value)
        return _sorted_unique(values)

    @field_validator("auth")
    @classmethod
    def _source_only(cls, value: str | None) -> str | None:
        """Accept a source name only: a token is not a source and is refused."""
        if value is None:
            return None
        if value == "har" or (value.startswith("env:") and len(value) > 4):
            return value
        raise ValueError("auth must be 'har' or 'env:VAR'")


class Coverage(BaseModel):
    """Checked, pending and dropped endpoints. ``dropped`` carries the reason."""

    model_config = ConfigDict(**_STRICT, validate_assignment=True)

    checked: list[str] = Field(default_factory=list)
    pending: list[str] = Field(default_factory=list)
    dropped: list[str] = Field(default_factory=list)

    @field_validator("checked", "pending", "dropped")
    @classmethod
    def _sorted(cls, values: list[str]) -> list[str]:
        for value in values:
            _text(value)
        return _sorted_unique(values)


class Finding(BaseModel):
    """One evidence-backed finding. ``endpoint`` xor ``file`` names the location.

    ``bug_class`` is part of the identity: a resumed run re-verifies a route
    whose finding was written before a crash, and the same location with the
    same class is the same finding.

    ``live`` is the one-line probe observation that stood beside the verdict
    (status, elapsed, kept headers), or the probe's note for a route it did not
    send. It is optional so a finding from a run without ``--probe`` still
    loads and writes exactly as before.
    """

    model_config = ConfigDict(**_STRICT, frozen=True)

    id: str = Field(min_length=1)
    severity: Severity
    bug_class: str = Field(min_length=1)
    endpoint: str | None = None
    file: str | None = None
    evidence: str = Field(min_length=1)
    root_cause: str = Field(min_length=1)
    fix: str = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)
    live: str | None = None

    _id_text = field_validator("id")(_text)
    _bug_class_text = field_validator("bug_class")(_text)
    _evidence_text = field_validator("evidence")(_text)
    _root_cause_text = field_validator("root_cause")(_text)
    _fix_text = field_validator("fix")(_text)

    @field_validator("endpoint", "file", "live")
    @classmethod
    def _location_text(cls, value: str | None) -> str | None:
        return None if value is None else _text(value)

    @model_validator(mode="after")
    def _exactly_one_location(self) -> Finding:
        if (self.endpoint is None) == (self.file is None):
            raise ValueError("exactly one of endpoint or file is required")
        return self


_FINDINGS = TypeAdapter(list[Finding])


def _dump(payload: object) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


class Ledger:
    """Loads or creates ``.audit/`` and persists every change atomically."""

    def __init__(self, directory: Path) -> None:
        self.dir = directory
        self._scope = Scope()
        self._has_scope = False
        self.coverage = Coverage()
        self._findings: list[Finding] = []

    @classmethod
    def open(cls, directory: str | os.PathLike[str] = ".audit") -> Ledger:
        path = Path(directory)
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise LedgerError(f"cannot create {path}: {exc}") from exc

        ledger = cls(path)
        scope_text = ledger._read(SCOPE_FILE)
        coverage_text = ledger._read(COVERAGE_FILE)
        findings_text = ledger._read(FINDINGS_FILE)

        # Parse everything before writing anything: a damaged file must not
        # leave a half-created audit directory behind a refusal.
        ledger._scope, ledger._has_scope = _parse_scope(scope_text)
        coverage = _parse_coverage(coverage_text)
        findings = _parse_findings(findings_text)

        if scope_text is None:
            ledger._atomic_write(SCOPE_FILE, ledger._scope.model_dump(mode="json"))
        if coverage_text is None:
            ledger._atomic_write(COVERAGE_FILE, coverage.model_dump(mode="json"))
        if findings_text is None:
            ledger._atomic_write(FINDINGS_FILE, [])

        ledger.coverage = coverage
        ledger._findings = findings
        return ledger

    @staticmethod
    def peek_scope(directory: str | os.PathLike[str] = ".audit") -> Scope | None:
        """Read ``scope.json`` without creating, repairing or writing anything.

        The CLI has to refuse a mismatched target or session *before* it resolves
        a provider, and it must not leave an ``.audit`` behind when it refuses.
        """
        path = Path(directory) / SCOPE_FILE
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except UnicodeDecodeError:
            raise LedgerError(f"{SCOPE_FILE} is not UTF-8 text") from None
        except OSError as exc:
            raise LedgerError(f"cannot read {SCOPE_FILE}: {exc.strerror}") from None
        try:
            return Scope.model_validate_json(text)
        except ValidationError:
            raise LedgerError(
                f"invalid {SCOPE_FILE}; fix or remove it (the file is not echoed)"
            ) from None

    @property
    def scope(self) -> Scope | None:
        """The stored scope, or ``None`` when no ``scope.json`` was there at open."""
        return self._scope if self._has_scope else None

    @scope.setter
    def scope(self, value: Scope) -> None:
        self._scope = value
        self._has_scope = True

    @property
    def findings(self) -> tuple[Finding, ...]:
        return tuple(self._findings)

    def pending(self) -> list[str]:
        return list(self.coverage.pending)

    def next_id(self) -> int:
        """One above the highest numeric ``F-NNN`` id already in the ledger.

        Monotonic, not ``len(findings) + 1``: a resumed ledger may have a gap
        (a pruned or hand-edited finding), and a reused id would either be a
        duplicate or an id an earlier finding already used.
        """
        highest = 0
        for finding in self._findings:
            digits = finding.id.removeprefix("F-")
            if digits.isdigit():
                highest = max(highest, int(digits))
        return highest + 1

    # -- mutations ---------------------------------------------------------

    def set_scope(self, scope: Scope) -> None:
        if not isinstance(scope, Scope):
            raise TypeError("scope must be a Scope")
        self.scope = scope
        self.save()

    def mark_checked(self, item: str) -> None:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("checked item must be a non-empty string")
        checked = [*self.coverage.checked, item]
        pending = [value for value in self.coverage.pending if value != item]
        self.coverage = Coverage(checked=checked, pending=pending, dropped=self.coverage.dropped)
        self.save()

    def record_drop(self, reason: str) -> None:
        """Keep a rejected or unparseable candidate and why it was dropped."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("drop reason must be a non-empty string")
        dropped = [*self.coverage.dropped, reason]
        self.coverage = Coverage(
            checked=self.coverage.checked,
            pending=self.coverage.pending,
            dropped=dropped,
        )
        self.save()

    def add_finding(self, finding: Finding) -> str:
        """Add a finding and return its id, or return the id already stored.

        A crashed run can leave a finding on disk whose route is still pending,
        because ``mark_checked`` runs after the write. Resuming re-verifies that
        route, so the same location (``endpoint`` xor ``file``) and the same
        ``bug_class`` must not add a second finding: the existing id comes back.
        A different ``bug_class`` at the same location is a new finding. A
        re-verification that disagrees about severity, evidence or fix keeps the
        stored finding, because it is already reported, and records the
        difference as a drop note so nothing is lost silently. A reused id with
        different content at a different location raises.
        """
        if not isinstance(finding, Finding):
            raise TypeError("finding must be a Finding")
        for existing in self._findings:
            if (
                existing.endpoint == finding.endpoint
                and existing.file == finding.file
                and existing.bug_class == finding.bug_class
            ):
                before = existing.model_dump(exclude={"id"}, mode="json", warnings=False)
                after = finding.model_dump(exclude={"id"}, mode="json", warnings=False)
                changed = sorted(name for name in before if before[name] != after[name])
                if changed:
                    place = existing.endpoint or existing.file or "?"
                    self.record_drop(
                        f"{place} [{existing.bug_class}]: superseded verdict ignored "
                        f"(differs: {', '.join(changed)})"
                    )
                return existing.id
        if any(existing.id == finding.id for existing in self._findings):
            raise LedgerError(f"duplicate finding id: {finding.id}")
        self._findings = sorted([*self._findings, finding], key=lambda item: item.id)
        self.save()
        return finding.id

    # -- persistence -------------------------------------------------------

    def save(self) -> None:
        """Validate every payload, then write. A bad payload touches no file."""
        scope_text = self._render(
            SCOPE_FILE,
            self._scope.model_dump(mode="json", warnings=False),
            Scope.model_validate_json,
        )
        coverage_text = self._render(
            COVERAGE_FILE,
            self.coverage.model_dump(mode="json", warnings=False),
            Coverage.model_validate_json,
        )
        findings_text = self._render(
            FINDINGS_FILE,
            [finding.model_dump(mode="json", warnings=False) for finding in self._findings],
            _FINDINGS.validate_json,
        )
        self._write_text(SCOPE_FILE, scope_text)
        self._write_text(COVERAGE_FILE, coverage_text)
        self._write_text(FINDINGS_FILE, findings_text)

    def _render(
        self,
        name: str,
        payload: object,
        validate: Callable[[str], object],
    ) -> str:
        try:
            text = _dump(payload)
            validate(text)
        except (AttributeError, TypeError, ValueError) as exc:
            raise LedgerError(f"refusing to write {name}: state does not round-trip: {exc}") from exc
        return text

    def _atomic_write(self, name: str, payload: object) -> None:
        self._write_text(name, _dump(payload))

    def _write_text(self, name: str, data: str) -> None:
        target = self.dir / name
        temporary: str | None = None
        try:
            descriptor, temporary = tempfile.mkstemp(
                dir=str(self.dir), prefix=f".{name}.", suffix=".tmp"
            )
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, target)
        except OSError as exc:
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
            raise LedgerError(f"cannot write {target}: {exc}") from exc

    # -- loading (missing files adopt defaults) ----------------------------

    def _read(self, name: str) -> str | None:
        path = self.dir / name
        if not path.exists():
            return None
        try:
            return path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise LedgerError(f"{name} is not UTF-8 text") from None
        except OSError as exc:
            raise LedgerError(f"cannot read {name}: {exc.strerror}") from None



def _parse_scope(text: str | None) -> tuple[Scope, bool]:
    """The stored scope and whether ``scope.json`` existed before this open."""
    if text is None:
        return Scope(), False
    try:
        return Scope.model_validate_json(text), True
    except ValidationError:
        # Pydantic echoes the rejected input, and this file may hold a token
        # that an older version wrote or a hand edit put there. Never print it.
        raise LedgerError(
            f"invalid {SCOPE_FILE}; fix or remove it (the file is not echoed)"
        ) from None


def _parse_coverage(text: str | None) -> Coverage:
    if text is None:
        return Coverage()
    try:
        return Coverage.model_validate_json(text)
    except ValidationError:
        raise LedgerError(
            f"invalid {COVERAGE_FILE}; fix or remove it (the file is not echoed)"
        ) from None


def _parse_findings(text: str | None) -> list[Finding]:
    if text is None:
        return []
    try:
        return list(_FINDINGS.validate_json(text))
    except ValidationError:
        raise LedgerError(
            f"invalid {FINDINGS_FILE}; fix or remove it (the file is not echoed)"
        ) from None
