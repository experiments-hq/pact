"""Load and validate a YAML policy file into a PolicySpec."""

from __future__ import annotations

import hashlib
from pathlib import Path

import yaml
from pydantic import ValidationError

from .schema import PolicySpec


class PolicyParseError(Exception):
    """Raised when a policy file cannot be parsed or validated."""

    def __init__(self, message: str, source: str | None = None):
        self.source = source
        super().__init__(message)


def load_policy(path: str | Path) -> tuple[PolicySpec, str]:
    """Parse a YAML policy file.

    Returns:
        (PolicySpec, sha256_hex) — the validated spec and the SHA-256 hash of the
        raw YAML content (used for audit records and policy pinning).

    Raises:
        PolicyParseError: if the file is missing, invalid YAML, or fails schema validation.
    """
    path = Path(path)
    if not path.exists():
        raise PolicyParseError(f"Policy file not found: {path}", source=str(path))

    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyParseError(f"Cannot read policy file: {exc}", source=str(path)) from exc

    policy_hash = hashlib.sha256(raw.encode()).hexdigest()

    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise PolicyParseError(
            f"Invalid YAML in {path.name}: {exc}", source=str(path)
        ) from exc

    if not isinstance(data, dict):
        raise PolicyParseError(
            f"Policy file must be a YAML mapping, got {type(data).__name__}",
            source=str(path),
        )

    try:
        spec = PolicySpec.model_validate(data)
    except ValidationError as exc:
        # Format validation errors with field paths
        errors = []
        for err in exc.errors():
            loc = " -> ".join(str(p) for p in err["loc"])
            errors.append(f"  {loc}: {err['msg']}")
        detail = "\n".join(errors)
        raise PolicyParseError(
            f"Schema validation failed for {path.name}:\n{detail}", source=str(path)
        ) from exc

    return spec, policy_hash
