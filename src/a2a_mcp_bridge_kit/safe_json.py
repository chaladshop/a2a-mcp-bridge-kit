"""Fail-closed JSON parser and safe bounded local file reader (Python >=3.11 stdlib)."""

from __future__ import annotations

import json
import math
import os
import stat
from pathlib import Path
from typing import Any

from .limits import (
    MAX_INT_DIGITS,
    MAX_JSON_DEPTH,
    MAX_JSON_NODES,
    MAX_PAYLOAD_BYTES,
)


class SafeJsonError(ValueError):
    """Structured fail-closed JSON safety error mapped to A2M001 or A2M005."""

    def __init__(self, message: str, rule_id: str = "A2M001") -> None:
        super().__init__(message)
        self.rule_id = rule_id


def is_strict_int(value: Any) -> bool:
    """Return True iff value is an int and NOT a bool."""
    return type(value) is int


def is_strict_number(value: Any) -> bool:
    """Return True iff value is a finite int or float and NOT a bool."""
    if type(value) is int:
        return True
    if type(value) is float:
        return math.isfinite(value)
    return False


def _reject_constant(token: str) -> Any:
    raise SafeJsonError(f"Non-RFC-8259 JSON constant rejected: {token}", rule_id="A2M001")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise SafeJsonError(f"Duplicate JSON object key rejected: {k!r}", rule_id="A2M001")
        out[k] = v
    return out


def _prescan_json_text(text: str, max_depth: int, max_int_digits: int) -> None:
    """Linear O(n) pre-parse guard against recursion bombs and oversized integer tokens."""
    depth = 0
    in_string = False
    escaped = False
    digit_run = 0
    in_number_token = False

    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
            digit_run = 0
            in_number_token = False
            continue

        if ch in "{[":
            depth += 1
            if depth > max_depth:
                raise SafeJsonError(
                    f"JSON nesting depth exceeds maximum allowed limit ({max_depth})",
                    rule_id="A2M005",
                )
            digit_run = 0
            in_number_token = False
            continue

        if ch in "}]":
            if depth > 0:
                depth -= 1
            digit_run = 0
            in_number_token = False
            continue

        if "0" <= ch <= "9":
            if not in_number_token:
                in_number_token = True
                digit_run = 1
            else:
                digit_run += 1
                if digit_run > max_int_digits:
                    raise SafeJsonError(
                        f"Numeric literal exceeds maximum allowed digits ({max_int_digits})",
                        rule_id="A2M005",
                    )
        elif ch in ".-+eE":
            if in_number_token:
                digit_run = 0
        else:
            digit_run = 0
            in_number_token = False


def check_ast_limits(obj: Any, max_depth: int = MAX_JSON_DEPTH, max_nodes: int = MAX_JSON_NODES) -> None:
    """Iteratively validate nesting depth and total AST node count without recursion."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise SafeJsonError(
                f"JSON structure exceeds maximum allowed nodes ({max_nodes})",
                rule_id="A2M005",
            )
        if depth > max_depth:
            raise SafeJsonError(
                f"JSON nesting depth exceeds maximum allowed limit ({max_depth})",
                rule_id="A2M005",
            )
        if isinstance(current, dict):
            for k, v in current.items():
                if not isinstance(k, str):
                    raise SafeJsonError("JSON object keys must be strings", rule_id="A2M001")
                stack.append((v, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))
        elif isinstance(current, float) and not math.isfinite(current):
            raise SafeJsonError("Non-finite float value rejected", rule_id="A2M001")


def loads_safe_json(
    raw: str | bytes,
    *,
    max_bytes: int = MAX_PAYLOAD_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_int_digits: int = MAX_INT_DIGITS,
) -> Any:
    """Strictly parse raw JSON text/bytes with size, depth, node, duplicate-key, and NaN guards."""
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise SafeJsonError(
                f"Payload size {len(raw)} bytes exceeds {max_bytes} byte limit",
                rule_id="A2M005",
            )
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SafeJsonError(f"Invalid UTF-8 payload: {exc}", rule_id="A2M001") from exc
    elif isinstance(raw, str):
        raw_len = len(raw.encode("utf-8"))
        if raw_len > max_bytes:
            raise SafeJsonError(
                f"Payload size {raw_len} bytes exceeds {max_bytes} byte limit",
                rule_id="A2M005",
            )
        text = raw
    else:
        raise SafeJsonError("JSON input must be str or bytes", rule_id="A2M001")

    _prescan_json_text(text, max_depth=max_depth, max_int_digits=max_int_digits)

    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except SafeJsonError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise SafeJsonError(f"Invalid JSON syntax: {exc}", rule_id="A2M001") from exc

    check_ast_limits(parsed, max_depth=max_depth, max_nodes=max_nodes)
    return parsed


def read_safe_json_file(
    file_path: str | Path,
    *,
    base_dir: Path | None = None,
    max_bytes: int = MAX_PAYLOAD_BYTES,
    reject_symlinks: bool = True,
) -> Any:
    """CLI-only bounded local JSON file reader that rejects FIFOs, devices, traversal, and oversized files."""
    raw_path = Path(file_path)
    if base_dir is not None:
        resolved_base = base_dir.resolve()
        candidate = (resolved_base / raw_path).resolve() if not raw_path.is_absolute() else raw_path.resolve()
        if candidate != resolved_base and resolved_base not in candidate.parents:
            raise SafeJsonError("Path traversal outside allowed base directory rejected", rule_id="A2M001")
    else:
        candidate = raw_path

    try:
        lst = os.lstat(candidate)
    except OSError as exc:
        raise SafeJsonError(f"Unable to stat input file: {exc.strerror or exc}", rule_id="A2M001") from exc

    if reject_symlinks and stat.S_ISLNK(lst.st_mode):
        raise SafeJsonError("Symlink input rejected by fail-closed file guard", rule_id="A2M001")

    if not stat.S_ISREG(lst.st_mode):
        raise SafeJsonError("Non-regular file (FIFO/device/directory) rejected", rule_id="A2M001")

    if lst.st_size > max_bytes:
        raise SafeJsonError(
            f"File size {lst.st_size} bytes exceeds {max_bytes} byte limit",
            rule_id="A2M005",
        )

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW") and reject_symlinks:
        flags |= os.O_NOFOLLOW

    try:
        fd = os.open(str(candidate), flags)
    except OSError as exc:
        raise SafeJsonError(f"Unable to open input file safely: {exc.strerror or exc}", rule_id="A2M001") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise SafeJsonError("Opened descriptor is not a regular file", rule_id="A2M001")
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except SafeJsonError:
        raise
    except OSError as exc:
        try:
            os.close(fd)
        except OSError as close_exc:
            raise SafeJsonError(f"Failed closing descriptor after read error: {close_exc.strerror or close_exc}", rule_id="A2M001") from exc
        raise SafeJsonError(f"Failed reading input file: {exc.strerror or exc}", rule_id="A2M001") from exc

    if len(data) > max_bytes:
        raise SafeJsonError(f"File content exceeds {max_bytes} byte limit", rule_id="A2M005")

    return loads_safe_json(data, max_bytes=max_bytes)
