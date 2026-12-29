"""Shared zero-dependency standard library (`std/*`) for Flow v0.5."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import time
from typing import Any, Callable
import urllib.error
import urllib.request

from flow.capabilities import CapabilityPolicy
from flow.errors import FlowError, SourceSpan

# Namespaced stdlib modules available via `import "std/<module>"`
STD_MODULES: dict[str, tuple[str, ...]] = {
    "std/fs": ("read_file", "write_file"),
    "std/json": ("json_valid", "json_get_str", "json_get_int", "json_get_float", "json_get_bool"),
    "std/str": (
        "split",
        "join",
        "trim",
        "starts_with",
        "contains",
        "to_int",
        "to_float",
        "replace",
        "to_upper",
        "to_lower",
    ),
    "std/math": (
        "abs_int",
        "abs_float",
        "min_int",
        "max_int",
        "sqrt",
        "pow",
        "floor",
        "ceil",
        "round",
    ),
    "std/list": (
        "sort_int",
        "sort_str",
        "reverse",
        "take",
        "drop",
        "unique_int",
        "unique_str",
        "any",
        "all",
    ),
    "std/regex": ("regex_match", "regex_find_all", "regex_replace"),
    "std/hash": ("sha256",),
    "std/time": ("unix_time_ms",),
    "std/csv": ("csv_parse",),
    "std/env": ("env_get",),
    "std/http": ("http_get", "http_post"),
}

# Kept globally available for v0.3/v0.4 backwards compatibility without requiring import
LEGACY_GLOBAL_STDLIB = (
    "read_file",
    "write_file",
    "split",
    "join",
    "trim",
    "starts_with",
    "contains",
    "to_int",
    "to_float",
    "json_valid",
    "json_get_str",
    "json_get_int",
    "json_get_float",
    "json_get_bool",
)

STDLIB_NAMES: tuple[str, ...] = tuple(
    dict.fromkeys(
        name
        for mod_names in STD_MODULES.values()
        for name in mod_names
    )
)


def make_stdlib_builtins(
    unit: Any,
    result_cls: type[Any],
    policy: CapabilityPolicy | None = None,
    call_fn: Callable[[Any, list[Any], SourceSpan], Any] | None = None,
) -> dict[str, Callable[[list[Any], SourceSpan], Any]]:
    """Create stdlib builtin callables shared identically by both VM and Evaluator."""
    active_policy = policy or CapabilityPolicy.allow_all()

    def _ok(val: Any) -> Any:
        return result_cls(True, val)

    def _err(msg: str) -> Any:
        return result_cls(False, msg)

    # ---- File I/O ----
    def b_read_file(args: list[Any], span: SourceSpan) -> Any:
        denied = active_policy.check_read(args[0])
        if denied is not None:
            return _err(denied)
        try:
            return _ok(Path(args[0]).read_text(encoding="utf-8"))
        except OSError as exc:
            return _err(str(exc))

    def b_write_file(args: list[Any], span: SourceSpan) -> Any:
        denied = active_policy.check_write(args[0])
        if denied is not None:
            return _err(denied)
        path = Path(args[0])
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(args[1], encoding="utf-8")
            return _ok(unit)
        except OSError as exc:
            return _err(str(exc))

    # ---- Strings ----
    def b_split(args: list[Any], span: SourceSpan) -> list[str]:
        s, sep = args
        return list(s) if sep == "" else s.split(sep)

    def b_join(args: list[Any], span: SourceSpan) -> str:
        parts, sep = args
        return sep.join(parts)

    def b_trim(args: list[Any], span: SourceSpan) -> str:
        return args[0].strip()

    def b_starts_with(args: list[Any], span: SourceSpan) -> bool:
        return args[0].startswith(args[1])

    def b_contains(args: list[Any], span: SourceSpan) -> bool:
        return args[1] in args[0]

    def b_replace(args: list[Any], span: SourceSpan) -> str:
        return args[0].replace(args[1], args[2])

    def b_to_upper(args: list[Any], span: SourceSpan) -> str:
        return args[0].upper()

    def b_to_lower(args: list[Any], span: SourceSpan) -> str:
        return args[0].lower()

    def b_to_int(args: list[Any], span: SourceSpan) -> Any:
        try:
            return _ok(int(args[0].strip()))
        except ValueError:
            return _err(f"Invalid Int: {args[0]!r}")

    def b_to_float(args: list[Any], span: SourceSpan) -> Any:
        try:
            return _ok(float(args[0].strip()))
        except ValueError:
            return _err(f"Invalid Float: {args[0]!r}")

    # ---- Typed JSON ----
    def _parse_json_obj(text: str) -> tuple[dict[str, Any] | None, str | None]:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            return None, f"Invalid JSON: {exc.msg}"
        if not isinstance(data, dict):
            return None, "Expected JSON object"
        return data, None

    def b_json_valid(args: list[Any], span: SourceSpan) -> bool:
        try:
            json.loads(args[0])
            return True
        except json.JSONDecodeError:
            return False

    def b_json_get_str(args: list[Any], span: SourceSpan) -> Any:
        obj, err = _parse_json_obj(args[0])
        if err is not None or obj is None:
            return _err(err or "Invalid JSON")
        key = args[1]
        if key not in obj:
            return _err(f"Missing JSON key: {key!r}")
        val = obj[key]
        if type(val) is not str:
            return _err(f"JSON key {key!r} is not a String")
        return _ok(val)

    def b_json_get_int(args: list[Any], span: SourceSpan) -> Any:
        obj, err = _parse_json_obj(args[0])
        if err is not None or obj is None:
            return _err(err or "Invalid JSON")
        key = args[1]
        if key not in obj:
            return _err(f"Missing JSON key: {key!r}")
        val = obj[key]
        if type(val) is not int:
            return _err(f"JSON key {key!r} is not an Int")
        return _ok(val)

    def b_json_get_float(args: list[Any], span: SourceSpan) -> Any:
        obj, err = _parse_json_obj(args[0])
        if err is not None or obj is None:
            return _err(err or "Invalid JSON")
        key = args[1]
        if key not in obj:
            return _err(f"Missing JSON key: {key!r}")
        val = obj[key]
        if type(val) is bool or type(val) not in (int, float):
            return _err(f"JSON key {key!r} is not a Float")
        return _ok(float(val))

    def b_json_get_bool(args: list[Any], span: SourceSpan) -> Any:
        obj, err = _parse_json_obj(args[0])
        if err is not None or obj is None:
            return _err(err or "Invalid JSON")
        key = args[1]
        if key not in obj:
            return _err(f"Missing JSON key: {key!r}")
        val = obj[key]
        if type(val) is not bool:
            return _err(f"JSON key {key!r} is not a Bool")
        return _ok(val)

    # ---- Math ----
    def b_abs_int(args: list[Any], span: SourceSpan) -> int:
        return abs(args[0])

    def b_abs_float(args: list[Any], span: SourceSpan) -> float:
        return abs(float(args[0]))

    def b_min_int(args: list[Any], span: SourceSpan) -> int:
        return min(args[0], args[1])

    def b_max_int(args: list[Any], span: SourceSpan) -> int:
        return max(args[0], args[1])

    def b_sqrt(args: list[Any], span: SourceSpan) -> Any:
        if args[0] < 0.0:
            return _err("sqrt requires non-negative Float")
        return _ok(math.sqrt(args[0]))

    def b_pow(args: list[Any], span: SourceSpan) -> float:
        return float(math.pow(args[0], args[1]))

    def b_floor(args: list[Any], span: SourceSpan) -> int:
        return math.floor(args[0])

    def b_ceil(args: list[Any], span: SourceSpan) -> int:
        return math.ceil(args[0])

    def b_round(args: list[Any], span: SourceSpan) -> int:
        return round(args[0])

    # ---- Collections ----
    def b_sort_int(args: list[Any], span: SourceSpan) -> list[int]:
        return sorted(args[0])

    def b_sort_str(args: list[Any], span: SourceSpan) -> list[str]:
        return sorted(args[0])

    def b_reverse(args: list[Any], span: SourceSpan) -> list[Any]:
        return list(reversed(args[0]))

    def b_take(args: list[Any], span: SourceSpan) -> list[Any]:
        xs, n = args
        return xs[: max(0, n)]

    def b_drop(args: list[Any], span: SourceSpan) -> list[Any]:
        xs, n = args
        return xs[max(0, n) :]

    def b_unique_int(args: list[Any], span: SourceSpan) -> list[int]:
        return list(dict.fromkeys(args[0]))

    def b_unique_str(args: list[Any], span: SourceSpan) -> list[str]:
        return list(dict.fromkeys(args[0]))

    def b_any(args: list[Any], span: SourceSpan) -> bool:
        if call_fn is None:
            raise FlowError("RuntimeError", "R999", "Host callback runner unavailable for 'any'", span)
        xs, pred = args
        return any(call_fn(pred, [item], span) for item in xs)

    def b_all(args: list[Any], span: SourceSpan) -> bool:
        if call_fn is None:
            raise FlowError("RuntimeError", "R999", "Host callback runner unavailable for 'all'", span)
        xs, pred = args
        return all(call_fn(pred, [item], span) for item in xs)

    # ---- Regex ----
    def b_regex_match(args: list[Any], span: SourceSpan) -> bool:
        return re.search(args[0], args[1]) is not None

    def b_regex_find_all(args: list[Any], span: SourceSpan) -> list[str]:
        return [m.group(0) for m in re.finditer(args[0], args[1])]

    def b_regex_replace(args: list[Any], span: SourceSpan) -> str:
        return re.sub(args[0], args[1], args[2])

    # ---- Hash & Time ----
    def b_sha256(args: list[Any], span: SourceSpan) -> str:
        return hashlib.sha256(args[0].encode("utf-8")).hexdigest()

    def b_unix_time_ms(args: list[Any], span: SourceSpan) -> int:
        return int(time.time() * 1000)

    # ---- CSV ----
    def b_csv_parse(args: list[Any], span: SourceSpan) -> Any:
        try:
            reader = csv.reader(io.StringIO(args[0]))
            return _ok([row for row in reader])
        except csv.Error as exc:
            return _err(f"Invalid CSV: {exc}")

    # ---- Env (capability-gated) ----
    def b_env_get(args: list[Any], span: SourceSpan) -> Any:
        key = args[0]
        denied = active_policy.check_env(key)
        if denied is not None:
            return _err(denied)
        if key not in os.environ:
            return _err(f"Environment variable not set: {key!r}")
        return _ok(os.environ[key])

    # ---- HTTP (capability-gated) ----
    def b_http_get(args: list[Any], span: SourceSpan) -> Any:
        url = args[0]
        denied = active_policy.check_net(url)
        if denied is not None:
            return _err(denied)
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=15) as resp:
                return _ok(resp.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, UnicodeDecodeError) as exc:
            return _err(str(exc))

    def b_http_post(args: list[Any], span: SourceSpan) -> Any:
        url, body, content_type = args
        denied = active_policy.check_net(url)
        if denied is not None:
            return _err(denied)
        try:
            req = urllib.request.Request(
                url,
                data=body.encode("utf-8"),
                headers={"Content-Type": content_type},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                return _ok(resp.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, UnicodeDecodeError) as exc:
            return _err(str(exc))

    return {
        "read_file": b_read_file,
        "write_file": b_write_file,
        "split": b_split,
        "join": b_join,
        "trim": b_trim,
        "starts_with": b_starts_with,
        "contains": b_contains,
        "replace": b_replace,
        "to_upper": b_to_upper,
        "to_lower": b_to_lower,
        "to_int": b_to_int,
        "to_float": b_to_float,
        "json_valid": b_json_valid,
        "json_get_str": b_json_get_str,
        "json_get_int": b_json_get_int,
        "json_get_float": b_json_get_float,
        "json_get_bool": b_json_get_bool,
        "abs_int": b_abs_int,
        "abs_float": b_abs_float,
        "min_int": b_min_int,
        "max_int": b_max_int,
        "sqrt": b_sqrt,
        "pow": b_pow,
        "floor": b_floor,
        "ceil": b_ceil,
        "round": b_round,
        "sort_int": b_sort_int,
        "sort_str": b_sort_str,
        "reverse": b_reverse,
        "take": b_take,
        "drop": b_drop,
        "unique_int": b_unique_int,
        "unique_str": b_unique_str,
        "any": b_any,
        "all": b_all,
        "regex_match": b_regex_match,
        "regex_find_all": b_regex_find_all,
        "regex_replace": b_regex_replace,
        "sha256": b_sha256,
        "unix_time_ms": b_unix_time_ms,
        "csv_parse": b_csv_parse,
        "env_get": b_env_get,
        "http_get": b_http_get,
        "http_post": b_http_post,
    }
