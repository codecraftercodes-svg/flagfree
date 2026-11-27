"""FlagFree conservative Flagsmith source-code scanner.

Scans supported JavaScript/TypeScript source files using Python's standard
library to locate references to verified Flagsmith SDK patterns.

Version 1 supports only:
- ``flagsmith.hasFeature(...)`` (verified against the official Flagsmith
  JavaScript SDK documentation).

Dynamic or non-literal calls are preserved as ``DYNAMIC`` references with
uncertainty intact rather than guessed or coerced into static flag names.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
from typing import Any

PROVISIONAL_SCHEMA_VERSION = "0.1"
DEFAULT_MAX_FILE_SIZE_BYTES = 1_048_576  # 1 MiB

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
)

EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".agents",
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
        "coverage",
    }
)


@dataclass(frozen=True)
class PatternSpec:
    """Conservative SDK pattern definition."""

    pattern_id: str
    object_name: str
    method_name: str
    sdk: str
    verified: bool = True
    notes: str = ""

    @property
    def qualified_method(self) -> str:
        return f"{self.object_name}.{self.method_name}"


# Conservative pattern registry. Only patterns verified against official SDK
# documentation should be marked verified=True and enabled here.
SUPPORTED_PATTERNS: tuple[PatternSpec, ...] = (
    PatternSpec(
        pattern_id="flagsmith_js_has_feature",
        object_name="flagsmith",
        method_name="hasFeature",
        sdk="flagsmith-js",
        verified=True,
        notes="Verified against the official Flagsmith JavaScript SDK documentation.",
    ),
)


class ScanError(Exception):
    """Base exception for FlagFree source scanner errors."""


class ScanRootError(ScanError):
    """Raised when the requested scan root does not exist or is not a directory."""


@dataclass(frozen=True)
class _Token:
    """Lexical token with 1-based line/column and source span offsets."""

    kind: str  # IDENT, STRING, TEMPLATE, NUMBER, PUNCT
    value: str
    raw: str
    line: int
    column: int
    start_offset: int
    end_offset: int


_REGEX_PRECEDING_TOKENS = frozenset(
    {
        "(",
        "[",
        "{",
        ",",
        ";",
        ":",
        "=",
        "!",
        "?",
        "&",
        "|",
        "~",
        "^",
        "+",
        "-",
        "*",
        "%",
        "<",
        ">",
        "/",
    }
)

_REGEX_PRECEDING_KEYWORDS = frozenset(
    {
        "return",
        "typeof",
        "void",
        "delete",
        "throw",
        "case",
        "else",
        "in",
        "of",
        "yield",
        "await",
    }
)


def _unescape_js_string(inner: str) -> str:
    """Decode common single/double-quoted JS string escapes conservatively."""
    escape_map = {
        "\\": "\\",
        "'": "'",
        '"': '"',
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "b": "\b",
        "f": "\f",
        "v": "\v",
        "0": "\0",
    }
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            if nxt in escape_map:
                out.append(escape_map[nxt])
                i += 2
                continue
            if nxt == "\n":
                i += 2
                continue
            if nxt == "\r" and i + 2 < n and inner[i + 2] == "\n":
                i += 3
                continue
            out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _tokenize_js_ts(source: str) -> list[_Token]:
    """Tokenize JS/TS source while stripping comments and preserving positions."""
    tokens: list[_Token] = []
    n = len(source)
    i = 0
    line = 1
    col = 1

    def advance(count: int = 1) -> None:
        nonlocal i, line, col
        for _ in range(count):
            if i >= n:
                return
            if source[i] == "\n":
                line += 1
                col = 1
            else:
                col += 1
            i += 1

    def can_start_regex() -> bool:
        if not tokens:
            return True
        prev = tokens[-1]
        if prev.kind == "PUNCT" and prev.value in _REGEX_PRECEDING_TOKENS:
            return True
        if prev.kind == "IDENT" and prev.value in _REGEX_PRECEDING_KEYWORDS:
            return True
        return False

    while i < n:
        ch = source[i]

        # Whitespace
        if ch.isspace():
            advance()
            continue

        # Single-line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            advance(2)
            while i < n and source[i] != "\n":
                advance()
            continue

        # Multi-line block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            advance(2)
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    advance(2)
                    break
                advance()
            continue

        # Regex literal (to avoid misreading quotes or /* inside /.../)
        if ch == "/" and can_start_regex():
            start_off, start_line, start_col = i, line, col
            advance()
            in_char_class = False
            while i < n:
                cur = source[i]
                if cur == "\\":
                    advance(2 if i + 1 < n else 1)
                    continue
                if cur == "[":
                    in_char_class = True
                    advance()
                    continue
                if cur == "]" and in_char_class:
                    in_char_class = False
                    advance()
                    continue
                if cur == "/" and not in_char_class:
                    advance()
                    while i < n and source[i].isalpha():
                        advance()
                    break
                if cur == "\n":
                    break
                advance()
            tokens.append(
                _Token(
                    kind="REGEX",
                    value=source[start_off:i],
                    raw=source[start_off:i],
                    line=start_line,
                    column=start_col,
                    start_offset=start_off,
                    end_offset=i,
                )
            )
            continue

        # Single or double quoted string literal
        if ch in ("'", '"'):
            quote = ch
            start_off, start_line, start_col = i, line, col
            advance()
            content_start = i
            closed = False
            while i < n:
                cur = source[i]
                if cur == "\\":
                    advance(2 if i + 1 < n else 1)
                    continue
                if cur == quote:
                    content_end = i
                    advance()
                    closed = True
                    break
                if cur == "\n":
                    break
                advance()
            raw = source[start_off:i]
            value = _unescape_js_string(source[content_start:content_end]) if closed else raw
            tokens.append(
                _Token(
                    kind="STRING" if closed else "UNTERMINATED_STRING",
                    value=value,
                    raw=raw,
                    line=start_line,
                    column=start_col,
                    start_offset=start_off,
                    end_offset=i,
                )
            )
            continue

        # Template literal
        if ch == "`":
            start_off, start_line, start_col = i, line, col
            advance()
            brace_depth = 0
            while i < n:
                cur = source[i]
                if cur == "\\":
                    advance(2 if i + 1 < n else 1)
                    continue
                if cur == "$" and i + 1 < n and source[i + 1] == "{":
                    brace_depth += 1
                    advance(2)
                    continue
                if cur == "{" and brace_depth > 0:
                    brace_depth += 1
                    advance()
                    continue
                if cur == "}" and brace_depth > 0:
                    brace_depth -= 1
                    advance()
                    continue
                if cur == "`" and brace_depth == 0:
                    advance()
                    break
                advance()
            raw = source[start_off:i]
            tokens.append(
                _Token(
                    kind="TEMPLATE",
                    value=raw,
                    raw=raw,
                    line=start_line,
                    column=start_col,
                    start_offset=start_off,
                    end_offset=i,
                )
            )
            continue

        # Identifier
        if ch.isalpha() or ch in ("_", "$"):
            start_off, start_line, start_col = i, line, col
            advance()
            while i < n and (source[i].isalnum() or source[i] in ("_", "$")):
                advance()
            ident = source[start_off:i]
            tokens.append(
                _Token(
                    kind="IDENT",
                    value=ident,
                    raw=ident,
                    line=start_line,
                    column=start_col,
                    start_offset=start_off,
                    end_offset=i,
                )
            )
            continue

        # Number
        if ch.isdigit():
            start_off, start_line, start_col = i, line, col
            advance()
            while i < n and (source[i].isalnum() or source[i] in (".", "_")):
                advance()
            num = source[start_off:i]
            tokens.append(
                _Token(
                    kind="NUMBER",
                    value=num,
                    raw=num,
                    line=start_line,
                    column=start_col,
                    start_offset=start_off,
                    end_offset=i,
                )
            )
            continue

        # Punctuation
        start_off, start_line, start_col = i, line, col
        advance()
        tokens.append(
            _Token(
                kind="PUNCT",
                value=ch,
                raw=ch,
                line=start_line,
                column=start_col,
                start_offset=start_off,
                end_offset=i,
            )
        )

    return tokens


def _extract_snippet(source: str, start_offset: int, end_offset: int) -> str:
    """Extract a clean single-line source snippet covering the matched call."""
    line_start = source.rfind("\n", 0, start_offset)
    line_start = 0 if line_start == -1 else line_start + 1
    line_end = source.find("\n", end_offset)
    line_end = len(source) if line_end == -1 else line_end
    raw_segment = source[line_start:line_end]
    collapsed = " ".join(part.strip() for part in raw_segment.splitlines() if part.strip())
    return collapsed


def _extract_call_arguments(
    tokens: Sequence[_Token],
    open_paren_index: int,
) -> tuple[list[_Token], int | None]:
    """Collect tokens between matching '(' and ')', returning closing index or None."""
    depth = 1
    idx = open_paren_index + 1
    collected: list[_Token] = []
    n = len(tokens)

    while idx < n:
        tok = tokens[idx]
        if tok.kind == "PUNCT" and tok.value == "(":
            depth += 1
            collected.append(tok)
        elif tok.kind == "PUNCT" and tok.value == ")":
            depth -= 1
            if depth == 0:
                return collected, idx
            collected.append(tok)
        else:
            collected.append(tok)
        idx += 1

    return collected, None


def _split_top_level_args(arg_tokens: Sequence[_Token]) -> list[list[_Token]]:
    """Split call argument tokens at top-level commas."""
    if not arg_tokens:
        return []
    groups: list[list[_Token]] = [[]]
    paren = bracket = brace = 0
    for tok in arg_tokens:
        if tok.kind == "PUNCT":
            if tok.value == "(":
                paren += 1
            elif tok.value == ")" and paren > 0:
                paren -= 1
            elif tok.value == "[":
                bracket += 1
            elif tok.value == "]" and bracket > 0:
                bracket -= 1
            elif tok.value == "{":
                brace += 1
            elif tok.value == "}" and brace > 0:
                brace -= 1
            elif tok.value == "," and paren == 0 and bracket == 0 and brace == 0:
                groups.append([])
                continue
        groups[-1].append(tok)
    return groups


def scan_file(
    path: str | Path,
    root: str | Path,
    *,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE_BYTES,
    patterns: Sequence[PatternSpec] = SUPPORTED_PATTERNS,
) -> dict[str, Any]:
    """Scan a single source file for conservative Flagsmith SDK references."""
    file_path = Path(path)
    root_path = Path(root)

    try:
        rel_path = file_path.relative_to(root_path).as_posix()
    except ValueError:
        rel_path = file_path.as_posix()

    references: list[dict[str, Any]] = []
    dynamic_references: list[dict[str, Any]] = []
    skipped_files: list[dict[str, Any]] = []
    warnings: list[str] = []

    if file_path.is_symlink():
        skipped_files.append({"path": rel_path, "reason": "symlink_skipped"})
        return {
            "references": references,
            "dynamic_references": dynamic_references,
            "skipped_files": skipped_files,
            "warnings": warnings,
        }

    try:
        size_bytes = file_path.stat().st_size
    except OSError as exc:
        skipped_files.append(
            {"path": rel_path, "reason": "stat_error", "detail": str(exc)}
        )
        warnings.append(f"Skipped {rel_path}: unable to stat file ({exc}).")
        return {
            "references": references,
            "dynamic_references": dynamic_references,
            "skipped_files": skipped_files,
            "warnings": warnings,
        }

    if size_bytes > max_file_size:
        skipped_files.append(
            {
                "path": rel_path,
                "reason": "file_too_large",
                "size_bytes": size_bytes,
                "max_bytes": max_file_size,
            }
        )
        warnings.append(
            f"Skipped oversized file {rel_path} ({size_bytes} bytes > {max_file_size} bytes)."
        )
        return {
            "references": references,
            "dynamic_references": dynamic_references,
            "skipped_files": skipped_files,
            "warnings": warnings,
        }

    try:
        source = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        skipped_files.append(
            {"path": rel_path, "reason": "read_error", "detail": str(exc)}
        )
        warnings.append(f"Skipped {rel_path}: unable to read UTF-8 text ({exc}).")
        return {
            "references": references,
            "dynamic_references": dynamic_references,
            "skipped_files": skipped_files,
            "warnings": warnings,
        }

    verified_patterns = {
        (spec.object_name, spec.method_name): spec
        for spec in patterns
        if spec.verified
    }

    tokens = _tokenize_js_ts(source)
    n = len(tokens)
    aliased_clients: set[str] = set()
    aliased_methods: set[str] = set()
    non_call_prefixes = frozenset(
        {"function", "if", "for", "while", "switch", "catch", "class", "else"}
    )

    def _add_dynamic(
        tok: _Token,
        end_off: int,
        *,
        method: str,
        pattern_id: str,
        reason: str,
        warn: str | None = None,
    ) -> None:
        if warn:
            warnings.append(warn)
        dynamic_references.append(
            {
                "file": rel_path,
                "line": tok.line,
                "column": tok.column,
                "method": method,
                "pattern_id": pattern_id,
                "flag_name": None,
                "reference_type": "DYNAMIC",
                "reason": reason,
                "snippet": _extract_snippet(source, tok.start_offset, end_off),
            }
        )

    i = 0
    while i < n:
        t0 = tokens[i]

        # 1. Detect SDK aliasing / destructuring out of `flagsmith`
        #    - `const { hasFeature } = flagsmith`
        #    - `const f = flagsmith`
        #    - `const fn = flagsmith.hasFeature` (without `(...)`)
        if (
            t0.kind == "PUNCT"
            and t0.value == "="
            and i + 1 < n
            and tokens[i + 1].kind == "IDENT"
            and tokens[i + 1].value == "flagsmith"
        ):
            prev_val = tokens[i - 1].value if i > 0 and tokens[i - 1].kind == "PUNCT" else None
            if prev_val not in ("=", "!", "<", ">", "?"):
                fs_tok = tokens[i + 1]
                after_fs = tokens[i + 2] if i + 2 < n else None
                is_direct_call_rhs = (
                    after_fs is not None
                    and (
                        (
                            after_fs.kind == "PUNCT"
                            and after_fs.value == "."
                            and i + 4 < n
                            and tokens[i + 3].kind == "IDENT"
                            and tokens[i + 4].kind == "PUNCT"
                            and tokens[i + 4].value == "("
                        )
                        or (
                            after_fs.kind == "PUNCT"
                            and after_fs.value == "?"
                            and i + 5 < n
                            and tokens[i + 3].kind == "PUNCT"
                            and tokens[i + 3].value == "."
                            and tokens[i + 4].kind == "IDENT"
                            and tokens[i + 5].kind == "PUNCT"
                            and tokens[i + 5].value == "("
                        )
                    )
                )
                if not is_direct_call_rhs:
                    if prev_val == "}":
                        # Collect destructured identifiers from matching `{ ... }`
                        brace_idx = i - 2
                        while brace_idx >= 0 and not (
                            tokens[brace_idx].kind == "PUNCT"
                            and tokens[brace_idx].value == "{"
                        ):
                            brace_idx -= 1
                        if brace_idx >= 0:
                            j = brace_idx + 1
                            while j < i - 1:
                                if (
                                    tokens[j].kind == "IDENT"
                                    and (
                                        j + 1 >= i - 1
                                        or not (
                                            tokens[j + 1].kind == "PUNCT"
                                            and tokens[j + 1].value == ":"
                                        )
                                    )
                                ):
                                    aliased_methods.add(tokens[j].value)
                                j += 1
                        start_tok = tokens[brace_idx] if brace_idx >= 0 else fs_tok
                        _add_dynamic(
                            start_tok,
                            fs_tok.end_offset,
                            method="flagsmith(destructuring)",
                            pattern_id="flagsmith-sdk-destructuring",
                            reason="sdk_destructuring",
                            warn=(
                                f"Destructured Flagsmith SDK reference at "
                                f"{rel_path}:{start_tok.line}:{start_tok.column}."
                            ),
                        )
                    elif (
                        after_fs is not None
                        and after_fs.kind == "PUNCT"
                        and after_fs.value == "."
                        and i + 3 < n
                        and tokens[i + 3].kind == "IDENT"
                    ):
                        # e.g. `const check = flagsmith.hasFeature;`
                        if i > 0 and tokens[i - 1].kind == "IDENT":
                            aliased_methods.add(tokens[i - 1].value)
                        prop_tok = tokens[i + 3]
                        _add_dynamic(
                            fs_tok,
                            prop_tok.end_offset,
                            method=f"flagsmith.{prop_tok.value}",
                            pattern_id="flagsmith-sdk-alias",
                            reason="sdk_method_alias",
                            warn=(
                                f"Aliased Flagsmith SDK method reference at "
                                f"{rel_path}:{fs_tok.line}:{fs_tok.column}."
                            ),
                        )
                    else:
                        if i > 0 and tokens[i - 1].kind == "IDENT":
                            aliased_clients.add(tokens[i - 1].value)
                        _add_dynamic(
                            fs_tok,
                            fs_tok.end_offset,
                            method="flagsmith(alias)",
                            pattern_id="flagsmith-sdk-alias",
                            reason="sdk_alias",
                            warn=(
                                f"Aliased Flagsmith SDK client reference at "
                                f"{rel_path}:{fs_tok.line}:{fs_tok.column}."
                            ),
                        )
                    i += 2
                    continue

        # 2. Optional chaining member call: `flagsmith?.method(...)` or `<alias>?.method(...)`
        if (
            i + 4 < n
            and t0.kind == "IDENT"
            and (t0.value == "flagsmith" or t0.value in aliased_clients)
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "?"
            and tokens[i + 2].kind == "PUNCT"
            and tokens[i + 2].value == "."
            and tokens[i + 3].kind == "IDENT"
            and tokens[i + 4].kind == "PUNCT"
            and tokens[i + 4].value == "("
        ):
            method_tok = tokens[i + 3]
            _arg_tokens, close_idx = _extract_call_arguments(tokens, i + 4)
            end_offset = tokens[close_idx].end_offset if close_idx is not None else len(source)
            _add_dynamic(
                t0,
                end_offset,
                method=f"{t0.value}?.{method_tok.value}",
                pattern_id="flagsmith-optional-chaining",
                reason="optional_chaining_sdk_call",
                warn=(
                    f"Optional-chaining Flagsmith call at {rel_path}:{t0.line}:{t0.column}."
                ),
            )
            i += 5
            continue

        # 3. Computed / bracket access on `flagsmith[...]`:
        if (
            i + 1 < n
            and t0.kind == "IDENT"
            and (t0.value == "flagsmith" or t0.value in aliased_clients)
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "["
        ):
            _add_dynamic(
                t0,
                tokens[i + 1].end_offset,
                method=f"{t0.value}[...]",
                pattern_id="flagsmith-computed-access",
                reason="computed_sdk_access",
                warn=(
                    f"Computed Flagsmith bracket access at {rel_path}:{t0.line}:{t0.column}."
                ),
            )
            i += 2
            continue

        # 4. Member call: `flagsmith.<method>(...)` or `<alias>.<method>(...)`
        if (
            i + 3 < n
            and t0.kind == "IDENT"
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "."
            and tokens[i + 2].kind == "IDENT"
            and tokens[i + 3].kind == "PUNCT"
            and tokens[i + 3].value == "("
        ):
            arg_tokens, close_idx = _extract_call_arguments(tokens, i + 3)
            end_offset = tokens[close_idx].end_offset if close_idx is not None else len(source)

            if (t0.value, tokens[i + 2].value) in verified_patterns:
                spec = verified_patterns[(t0.value, tokens[i + 2].value)]
                preceded_by_dot = (
                    i > 0 and tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value == "."
                )
                snippet = _extract_snippet(source, t0.start_offset, end_offset)

                if close_idx is None:
                    _add_dynamic(
                        t0,
                        end_offset,
                        method=spec.qualified_method,
                        pattern_id=spec.pattern_id,
                        reason="unterminated_call",
                        warn=f"Unterminated {spec.qualified_method}(...) call at {rel_path}:{t0.line}:{t0.column}.",
                    )
                    i += 4
                    continue

                arg_groups = _split_top_level_args(arg_tokens)
                is_single_static_string = (
                    not preceded_by_dot
                    and len(arg_groups) == 1
                    and len(arg_groups[0]) == 1
                    and arg_groups[0][0].kind == "STRING"
                    and arg_groups[0][0].value != ""
                )

                if is_single_static_string:
                    references.append(
                        {
                            "file": rel_path,
                            "line": t0.line,
                            "column": t0.column,
                            "method": spec.qualified_method,
                            "pattern_id": spec.pattern_id,
                            "flag_name": arg_groups[0][0].value,
                            "reference_type": "STATIC",
                            "snippet": snippet,
                        }
                    )
                else:
                    reason = (
                        "chained_object_access"
                        if preceded_by_dot
                        else "non_literal_or_uncertain_argument"
                    )
                    _add_dynamic(
                        t0,
                        end_offset,
                        method=spec.qualified_method,
                        pattern_id=spec.pattern_id,
                        reason=reason,
                        warn=(
                            f"Uncertain chained call at {rel_path}:{t0.line}:{t0.column}: {snippet}"
                            if preceded_by_dot
                            else None
                        ),
                    )
                i += 4
                continue

            if t0.value == "flagsmith" or t0.value in aliased_clients:
                reason = (
                    "aliased_sdk_call"
                    if t0.value in aliased_clients
                    else "unsupported_sdk_method"
                )
                _add_dynamic(
                    t0,
                    end_offset,
                    method=f"{t0.value}.{tokens[i + 2].value}",
                    pattern_id="flagsmith-unsupported-sdk-call",
                    reason=reason,
                    warn=(
                        f"Unsupported/aliased Flagsmith SDK call '{t0.value}.{tokens[i + 2].value}(...)' "
                        f"at {rel_path}:{t0.line}:{t0.column}."
                    ),
                )
                i += 4
                continue

        # 5. Direct call to aliased/destructured Flagsmith method or wrapper receiving `flagsmith`
        if (
            i + 1 < n
            and t0.kind == "IDENT"
            and t0.value not in non_call_prefixes
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "("
        ):
            prev_ident = tokens[i - 1].value if i > 0 and tokens[i - 1].kind == "IDENT" else None
            is_func_keyword_decl = prev_ident == "function" or (
                i > 1
                and tokens[i - 1].kind == "PUNCT"
                and tokens[i - 1].value == "*"
                and tokens[i - 2].kind == "IDENT"
                and tokens[i - 2].value == "function"
            )
            arg_tokens, close_idx = _extract_call_arguments(tokens, i + 1)
            next_after_close = (
                tokens[close_idx + 1] if close_idx is not None and close_idx + 1 < n else None
            )
            is_method_or_arrow_decl = next_after_close is not None and (
                (next_after_close.kind == "PUNCT" and next_after_close.value == "{")
                or (
                    next_after_close.kind == "PUNCT"
                    and next_after_close.value == "="
                    and close_idx + 2 < n
                    and tokens[close_idx + 2].kind == "PUNCT"
                    and tokens[close_idx + 2].value == ">"
                )
            )
            if not is_func_keyword_decl and not is_method_or_arrow_decl:
                end_offset = tokens[close_idx].end_offset if close_idx is not None else len(source)
                if t0.value in aliased_methods and not (
                    i > 0 and tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value == "."
                ):
                    _add_dynamic(
                        t0,
                        end_offset,
                        method=t0.value,
                        pattern_id="flagsmith-aliased-method-call",
                        reason="aliased_sdk_method_call",
                        warn=(
                            f"Aliased Flagsmith method call '{t0.value}(...)' at "
                            f"{rel_path}:{t0.line}:{t0.column}."
                        ),
                    )
                    i += 2
                    continue

                # Check if bare `flagsmith` is passed as an argument to wrapper call
                passes_flagsmith_arg = False
                for idx_a, a_tok in enumerate(arg_tokens):
                    if a_tok.kind == "IDENT" and a_tok.value == "flagsmith":
                        prev_dot = (
                            idx_a > 0
                            and arg_tokens[idx_a - 1].kind == "PUNCT"
                            and arg_tokens[idx_a - 1].value == "."
                        )
                        next_dot_or_colon = idx_a + 1 < len(arg_tokens) and (
                            (
                                arg_tokens[idx_a + 1].kind == "PUNCT"
                                and arg_tokens[idx_a + 1].value in (".", "?", ":")
                            )
                        )
                        if not prev_dot and not next_dot_or_colon:
                            passes_flagsmith_arg = True
                            break

                if passes_flagsmith_arg:
                    _add_dynamic(
                        t0,
                        end_offset,
                        method=f"{t0.value}(flagsmith,...)",
                        pattern_id="flagsmith-wrapper-call",
                        reason="indirect_wrapper_call",
                        warn=(
                            f"Indirect wrapper call receiving flagsmith at "
                            f"{rel_path}:{t0.line}:{t0.column}."
                        ),
                    )
                    i += 2
                    continue

        i += 1

    return {
        "references": references,
        "dynamic_references": dynamic_references,
        "skipped_files": skipped_files,
        "warnings": warnings,
    }


def scan_directory(
    root: str | Path,
    *,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE_BYTES,
    extensions: frozenset[str] = SUPPORTED_EXTENSIONS,
    excluded_dirs: frozenset[str] = EXCLUDED_DIRS,
    patterns: Sequence[PatternSpec] = SUPPORTED_PATTERNS,
) -> dict[str, Any]:
    """Recursively scan supported source files under ``root`` safely."""
    root_path = Path(root)
    if not root_path.exists():
        raise ScanRootError(f"Scan root does not exist: {root_path}")
    if not root_path.is_dir():
        raise ScanRootError(f"Scan root is not a directory: {root_path}")

    references: list[dict[str, Any]] = []
    dynamic_references: list[dict[str, Any]] = []
    skipped_files: list[dict[str, Any]] = []
    warnings: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root_path, topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            candidate_dir = current_dir / dirname
            if dirname in excluded_dirs:
                continue
            if candidate_dir.is_symlink():
                rel_dir = candidate_dir.relative_to(root_path).as_posix()
                skipped_files.append({"path": rel_dir, "reason": "symlink_dir_skipped"})
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = current_dir / filename
            if file_path.suffix.lower() not in extensions:
                continue
            result = scan_file(
                file_path,
                root_path,
                max_file_size=max_file_size,
                patterns=patterns,
            )
            references.extend(result["references"])
            dynamic_references.extend(result["dynamic_references"])
            skipped_files.extend(result["skipped_files"])
            warnings.extend(result["warnings"])

    return {
        "references": references,
        "dynamic_references": dynamic_references,
        "skipped_files": skipped_files,
        "warnings": warnings,
    }


def build_scan_report(
    root: str | Path,
    *,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE_BYTES,
) -> dict[str, Any]:
    """Scan ``root`` and assemble the provisional FlagFree scan report."""
    root_path = Path(root)
    results = scan_directory(root_path, max_file_size=max_file_size)
    return {
        "schema_version": PROVISIONAL_SCHEMA_VERSION,
        "scan_root": root_path.as_posix(),
        "references": results["references"],
        "dynamic_references": results["dynamic_references"],
        "skipped_files": results["skipped_files"],
        "warnings": results["warnings"],
    }


def save_report(report: Mapping[str, Any], output_path: str | Path) -> Path:
    """Save a scan report dictionary as formatted UTF-8 JSON."""
    if not isinstance(report, Mapping):
        raise ScanError(f"Report must be a mapping, got {type(report).__name__}.")

    path = Path(output_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise ScanError(f"Unable to write scan report to {path}: {exc}") from exc

    return path


def _format_summary(report: Mapping[str, Any], *, saved_path: Path | None = None) -> str:
    """Format a concise summary of scan findings."""
    static_refs = report.get("references", [])
    dynamic_refs = report.get("dynamic_references", [])
    skipped = report.get("skipped_files", [])
    warnings = report.get("warnings", [])

    lines = [
        f"FlagFree scan complete (root={report.get('scan_root')}):",
        f"  Static references: {len(static_refs)}",
        f"  Dynamic references: {len(dynamic_refs)}",
        f"  Skipped files: {len(skipped)}",
        f"  Warnings: {len(warnings)}",
    ]
    if saved_path is not None:
        lines.append(f"  Saved report to: {saved_path}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for scan.py."""
    parser = argparse.ArgumentParser(
        prog="scan.py",
        description=(
            "FlagFree conservative source-code scanner "
            "(version 1 supports flagsmith.hasFeature)."
        ),
    )
    parser.add_argument(
        "--root",
        required=True,
        metavar="DIR",
        help="Root directory to scan for Flagsmith references.",
    )
    parser.add_argument(
        "--output",
        metavar="PATH",
        help="Optional file path to write the JSON scan report.",
    )
    parser.add_argument(
        "--max-file-size",
        type=int,
        default=DEFAULT_MAX_FILE_SIZE_BYTES,
        metavar="BYTES",
        help=f"Maximum source file size in bytes (default: {DEFAULT_MAX_FILE_SIZE_BYTES}).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for FlagFree source scanning."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = build_scan_report(args.root, max_file_size=args.max_file_size)
        saved_path: Path | None = None
        if args.output is not None:
            saved_path = save_report(report, args.output)
    except ScanError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(_format_summary(report, saved_path=saved_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
