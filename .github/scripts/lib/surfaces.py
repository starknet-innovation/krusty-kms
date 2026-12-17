"""Shared helpers for guardrail surface extraction and file-size scans."""

from __future__ import annotations

import difflib
import json
import re
import subprocess
from pathlib import Path

SOFT_LIMIT_DEFAULT = 350
HARD_NEW_DEFAULT = 500


def _is_repo_root(path: Path) -> bool:
    return (path / "Cargo.toml").is_file() and (path / ".github/guardrails").is_dir()


def repo_root() -> Path:
    here = Path(__file__).resolve()
    for candidate in here.parents:
        if _is_repo_root(candidate):
            return candidate
    try:
        fallback = here.parents[3]
    except IndexError as exc:
        raise RuntimeError(
            f"Could not locate repo root from {here}: "
            "no ancestor contains both Cargo.toml and .github/guardrails/"
        ) from exc
    if _is_repo_root(fallback):
        return fallback
    raise RuntimeError(
        f"Could not locate repo root from {here}: "
        f"walk-up found no markers and fallback {fallback} is not a valid repo root"
    )


def load_baseline(path: Path | None = None) -> dict:
    baseline_path = path or (repo_root() / ".github/guardrails/file-size-baseline.json")
    return json.loads(baseline_path.read_text())


def baseline_paths(data: dict) -> dict[str, int]:
    return {entry["path"]: int(entry["lines"]) for entry in data["files"]}


def count_file_lines(path: Path) -> int:
    return sum(1 for _ in path.open("rb"))


def load_git_baseline_paths(base_ref: str, root: Path) -> dict[str, int] | None:
    rel = ".github/guardrails/file-size-baseline.json"
    try:
        text = subprocess.check_output(
            ["git", "show", f"{base_ref}:{rel}"],
            cwd=root,
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except subprocess.CalledProcessError:
        return None
    return baseline_paths(json.loads(text))


def path_exists_on_ref(base_ref: str | None, rel: str, root: Path) -> bool:
    """Return True when ``rel`` exists on ``base_ref`` (or when no ref is given)."""
    if not base_ref:
        return True
    try:
        subprocess.check_output(
            ["git", "cat-file", "-e", f"{base_ref}:{rel}"],
            cwd=root,
            stderr=subprocess.DEVNULL,
        )
        return True
    except subprocess.CalledProcessError:
        return False


def check_file_size_ratchet(
    head_baseline: dict,
    root: Path,
    *,
    base_known: dict[str, int] | None = None,
    base_ref: str | None = None,
) -> tuple[int, list[str]]:
    """Return ``(exit_code, lines)`` for the file-size ratchet fitness check."""
    soft = soft_limit(head_baseline)
    hard_new = hard_new_limit(head_baseline)
    known = baseline_paths(head_baseline)

    failed = 0
    out: list[str] = []
    grown: list[tuple[str, int, int]] = []
    new_oversized: list[tuple[str, int, int]] = []
    missing: list[str] = []

    for rel, baseline_lines in sorted(known.items()):
        path = root / rel
        if not path.is_file():
            missing.append(rel)
            continue
        lines = count_file_lines(path)
        if lines > baseline_lines:
            grown.append((rel, baseline_lines, lines))

    for path in sorted((root / "crates").rglob("*.rs")):
        if "target" in path.parts:
            continue
        rel = str(path.relative_to(root))
        lines = count_file_lines(path)
        existed_on_base = path_exists_on_ref(base_ref, rel, root)

        # Hard cap always applies to files that did not exist on the base ref,
        # even if the PR also adds them to file-size-baseline.json.
        if not existed_on_base:
            if lines > hard_new:
                new_oversized.append((rel, lines, hard_new))
            elif lines > soft:
                out.append(
                    f"::warning file={rel}::{rel} is {lines} lines "
                    f"(soft limit {soft}); prefer splitting before it hits {hard_new}"
                )
            continue

        if rel in known:
            # Grandfathered / already-tracked on base: growth handled above.
            # Also reject newly baselined existing files that jump over hard_new
            # when the base baseline is available and did not list them.
            if (
                base_known is not None
                and rel not in base_known
                and lines > hard_new
            ):
                new_oversized.append((rel, lines, hard_new))
            continue

        if lines > hard_new:
            new_oversized.append((rel, lines, hard_new))
        elif lines > soft:
            out.append(
                f"::warning file={rel}::{rel} is {lines} lines "
                f"(soft limit {soft}); prefer splitting before it hits {hard_new}"
            )

    if missing:
        out.append(
            "::error::baseline entries missing on disk "
            "(update baseline if intentional removals/renames):"
        )
        for rel in missing:
            out.append(f"  - {rel}")
        failed = 1

    if grown:
        out.append("::error::oversized files grew past their ratchet baseline:")
        for rel, before, after in grown:
            out.append(f"  - {rel}: {before} -> {after} (+{after - before})")
            out.append(
                "    Split the file or bump the baseline with justification in the PR."
            )
        failed = 1

    if new_oversized:
        # Deduplicate while preserving order.
        seen: set[str] = set()
        unique: list[tuple[str, int, int]] = []
        for item in new_oversized:
            if item[0] in seen:
                continue
            seen.add(item[0])
            unique.append(item)
        out.append(
            "::error::new files exceed the hard size limit for new sources "
            "(baselining does not waive this cap):"
        )
        for rel, lines, limit in unique:
            out.append(f"  - {rel}: {lines} lines (limit {limit})")
        failed = 1

    if failed:
        return failed, out

    out.append(
        f"file-size ratchet ok ({len(known)} baselined files, "
        f"soft={soft}, hard_new={hard_new})"
    )
    return 0, out


def run_file_size_ratchet_check(
    baseline_path: Path,
    root: Path,
    *,
    base_ref: str | None = None,
) -> int:
    head_baseline = json.loads(baseline_path.read_text())
    base_known: dict[str, int] | None = None
    if base_ref:
        base_known = load_git_baseline_paths(base_ref, root)
    code, lines = check_file_size_ratchet(
        head_baseline, root, base_known=base_known, base_ref=base_ref
    )
    for line in lines:
        print(line)
    return code


def soft_limit(baseline: dict | None = None) -> int:
    data = baseline if baseline is not None else load_baseline()
    return int(data.get("soft_limit", SOFT_LIMIT_DEFAULT))


def hard_new_limit(baseline: dict | None = None) -> int:
    data = baseline if baseline is not None else load_baseline()
    return int(data.get("hard_limit_new_files", HARD_NEW_DEFAULT))


def oversized_rust_files(root: Path | None = None, min_lines: int | None = None) -> list[dict]:
    root = root or repo_root()
    threshold = soft_limit() if min_lines is None else min_lines
    rows: list[dict] = []
    for path in sorted((root / "crates").rglob("*.rs")):
        if "target" in path.parts:
            continue
        n = sum(1 for _ in path.open("rb"))
        if n > threshold:
            rows.append({"path": str(path.relative_to(root)), "lines": n})
    return rows


_DECL_RE = re.compile(
    r"^\s*(pub\s+)?(async\s+)?(unsafe\s+)?(fn|struct|enum|type|const|static)\b"
)
_IMPL_RE = re.compile(r"^\s*impl\b")
_PUB_FN_RE = re.compile(
    r"^\s*pub\s+(?!(?:\(crate\)|\(super\)|\(in\b))(?:async\s+)?(?:unsafe\s+)?fn\b"
)
_FIELD_DECL_RE = re.compile(
    r"^\s*pub\s+(?!(?:\(crate\)|\(super\)|\(in\b))([\w]+)\s*:\s*(.+?)\s*,?\s*$"
)
_FIELD_START_RE = re.compile(
    r"^\s*pub\s+(?!(?:\(crate\)|\(super\)|\(in\b))([\w]+)\s*:\s*(.*)$"
)
_INLINE_MOD_RE = re.compile(
    r"^\s*(?:pub\s+(?:\([^)]*\)\s+)?)?mod\s+(\w+)\b(.*)$"
)
_ENUM_VARIANT_START_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*(.*)$")
_UNRESTRICTED_PUB_ITEM_RE = re.compile(
    r"^\s*pub\s+(?!(?:\(crate\)|\(super\)|\(in\b))"
    r"(?:async\s+)?(?:unsafe\s+)?(?:extern\s+(?:\"[^\"]*\"|'[^']*')\s+)?(?:const\s+)?"
    r"(fn|struct|enum|trait|type|const|static|use|mod|impl)\b"
)
_TRAIT_METHOD_RE = re.compile(
    r"^\s*(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\b"
)
_TRAIT_ASSOC_ITEM_RE = re.compile(r"^\s*(?:type|const)\b")
_UNRESTRICTED_PUB_DIFF_RE = re.compile(
    r"^[+-]\s*pub\s+(?!(?:\(crate\)|\(super\)|\(in\b))"
    r"(?:async\s+)?(?:unsafe\s+)?(?:extern\s+(?:\"[^\"]*\"|'[^']*')\s+)?"
)
_CFG_ATTR_RE = re.compile(r"^#\[cfg\b")
_API_BEARING_ATTR_RE = re.compile(
    r"^#\[(?:cfg_attr|cfg|derive|serde|repr|non_exhaustive)\b"
)


def _normalize_ws(text: str) -> str:
    text = re.sub(r"\s+", " ", text.strip())
    text = re.sub(r"\(\s+", "(", text)
    text = re.sub(r"\s+\)", ")", text)
    text = re.sub(r"\s+,", ",", text)
    text = re.sub(r",\s+", ", ", text)
    text = re.sub(r",\s*\)", ")", text)
    return text


def _paren_depth(text: str) -> int:
    return text.count("(") - text.count(")")


def _raw_string_hashes(text: str, quote: int) -> int | None:
    """Return the ``#`` count if the ``"`` at ``quote`` opens a raw string.

    ``r"``, ``r#"``, ``br##"`` and so on open a raw string when the ``r`` (or
    ``br``) is not the end of an identifier. Anything else, including ``b"``,
    is an ordinary string with backslash escapes, and yields ``None``.
    """
    start = quote
    while start > 0 and text[start - 1] == "#":
        start -= 1
    if start == 0 or text[start - 1] != "r":
        return None
    prefix = start - 1
    if prefix > 0 and text[prefix - 1] == "b":
        prefix -= 1
    if prefix > 0 and (text[prefix - 1].isalnum() or text[prefix - 1] == "_"):
        return None
    return quote - start


def _string_literal_spans(text: str) -> list[tuple[int, int]]:
    """Return the opening and closing quote offsets of each complete string
    literal in ``text``.

    ``"..."`` and ``b"..."`` honour backslash escapes. A raw ``r"..."``,
    ``r#"..."#`` or ``br##"..."##`` has no escapes and ends only at a ``"``
    followed by as many ``#`` as opened it, so inner quotes stay inside it.
    An unterminated literal ends the scan.
    """
    spans: list[tuple[int, int]] = []
    pos = 0
    while (opening := text.find('"', pos)) != -1:
        hashes = _raw_string_hashes(text, opening)
        if hashes is not None:
            closing = text.find('"' + "#" * hashes, opening + 1)
            if closing == -1:
                break
            spans.append((opening, closing))
            pos = closing + 1 + hashes
            continue
        index = opening + 1
        while index < len(text) and text[index] != '"':
            index += 2 if text[index] == "\\" else 1
        if index >= len(text):
            break
        spans.append((opening, index))
        pos = index + 1
    return spans


def _blank_string_literals(text: str) -> str:
    """Blank every complete string literal's contents, keeping offsets, so
    delimiter counts and searches ignore delimiters inside strings."""
    for opening, closing in reversed(_string_literal_spans(text)):
        text = text[: opening + 1] + " " * (closing - opening - 1) + text[closing:]
    return text


# The characters ``str.splitlines`` breaks on. Masking keeps them, so masked
# and original text split into the same lines with the same columns.
_LINE_BREAKS = frozenset("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")
# A char literal after its opening quote; anything else after ``'`` is a
# lifetime or a label.
_CHAR_LITERAL_RE = re.compile(
    r"(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]{1,8}\}|[^\n])|[^\\'\n])'"
)


def _block_comment_end(text: str, start: int) -> int:
    """Return the offset just past the ``/* */`` comment opening at ``start``.

    Rust block comments nest. An unclosed comment runs to the end of ``text``.
    """
    depth = 0
    pos = start
    while pos < len(text):
        if text.startswith("/*", pos):
            depth += 1
            pos += 2
        elif text.startswith("*/", pos):
            depth -= 1
            pos += 2
            if depth == 0:
                return pos
        else:
            pos += 1
    return len(text)


def _quoted_end(text: str, opening: int) -> int:
    """Return the offset of the ``"`` closing the escaped string at ``opening``."""
    pos = opening + 1
    while pos < len(text) and text[pos] != '"':
        pos += 2 if text[pos] == "\\" else 1
    return min(pos, len(text))


def _is_identifier_char(ch: str, first: bool) -> bool:
    """Whether ``ch`` may start (``first``) or continue a Rust identifier.

    ``str.isidentifier`` follows UAX #31 XID_Start / XID_Continue, as Rust
    does, so combining marks continue an identifier.
    """
    return ch.isidentifier() if first else ("a" + ch).isidentifier()


def _mask_rust_source(text: str) -> tuple[str, str]:
    """Return ``(code, bare)`` views of Rust source ``text``.

    ``code`` replaces every comment (``//`` to the end of the line and nested
    ``/* */``) with spaces. ``bare`` also blanks the contents of every string
    and char literal (ordinary, byte, C, and raw ``r#"..."#`` strings with any
    number of ``#``, including multiline ones, and ``'x'`` / ``b'x'``) but
    keeps their delimiters. Line breaks are kept and every other masked
    character becomes one space, so both views split into the same lines and
    columns as ``text``. An unterminated literal or comment masks to the end.
    Callers make syntax decisions on ``bare`` and take output from ``code``.
    """
    code = list(text)
    bare = list(text)

    def blank(views: tuple[list[str], ...], start: int, end: int) -> None:
        for pos in range(start, end):
            if text[pos] not in _LINE_BREAKS:
                for view in views:
                    view[pos] = " "

    pos = 0
    while pos < len(text):
        ch = text[pos]
        if text.startswith("//", pos):
            end = text.find("\n", pos)
            end = len(text) if end < 0 else end
            blank((code, bare), pos, end)
            pos = end
        elif text.startswith("/*", pos):
            end = _block_comment_end(text, pos)
            blank((code, bare), pos, end)
            pos = end
        elif _is_identifier_char(ch, first=True):
            end = pos + 1
            while end < len(text) and _is_identifier_char(text[end], first=False):
                end += 1
            word = text[pos:end]
            hashes = end
            while hashes < len(text) and text[hashes] == "#":
                hashes += 1
            if word in ("r", "br", "cr") and text[hashes : hashes + 1] == '"':
                close = text.find('"' + "#" * (hashes - end), hashes + 1)
                close = len(text) if close < 0 else close
                blank((bare,), hashes + 1, close)
                pos = close + 1 + (hashes - end)
            elif word in ("b", "c") and text[end : end + 1] == '"':
                close = _quoted_end(text, end)
                blank((bare,), end + 1, close)
                pos = close + 1
            elif word == "b" and text[end : end + 1] == "'":
                literal = _CHAR_LITERAL_RE.match(text, end + 1)
                pos = end + 1
                if literal:
                    blank((bare,), end + 1, literal.end() - 1)
                    pos = literal.end()
            else:
                pos = end
        elif ch == '"':
            close = _quoted_end(text, pos)
            blank((bare,), pos + 1, close)
            pos = close + 1
        elif ch == "'":
            literal = _CHAR_LITERAL_RE.match(text, pos + 1)
            if literal:
                blank((bare,), pos + 1, literal.end() - 1)
                pos = literal.end()
            else:
                pos += 1
        else:
            pos += 1
    return "".join(code), "".join(bare)


def _generic_depth(text: str) -> int:
    # ``->`` must not count as a generic closer.
    cleaned = text.replace("->", " ")
    return cleaned.count("<") - cleaned.count(">")


def _brace_delta(text: str) -> int:
    return text.count("{") - text.count("}")


def _is_field_declaration(line: str) -> bool:
    return bool(_FIELD_DECL_RE.match(line)) or bool(_FIELD_START_RE.match(line))


def _is_pub_fn_declaration(line: str) -> bool:
    return bool(_PUB_FN_RE.match(line))


def _type_delim_balanced(text: str) -> bool:
    """Return True when ``<>``, ``()``, and ``[]`` delimiters are balanced."""
    return (
        text.count("<") == text.count(">")
        and text.count("(") == text.count(")")
        and text.count("[") == text.count("]")
    )


def _attr_is_complete(attr: str) -> bool:
    return attr.count("[") <= attr.count("]")


def _append_pending_attr(pending_attrs: list[str], stripped: str) -> bool:
    """Consume an attribute line, including multiline ``#[...]`` continuations."""
    if pending_attrs and not _attr_is_complete(pending_attrs[-1]):
        pending_attrs[-1] = f"{pending_attrs[-1]} {stripped}"
        return True
    if stripped.startswith("#["):
        pending_attrs.append(stripped)
        return True
    return False


def _collect_enum_variant_signature(
    lines: list[str], line_idx: int
) -> tuple[str, int]:
    """Parse one enum variant; return ``(normalized fingerprint, last line index)``."""
    stripped = lines[line_idx].strip()
    m = _ENUM_VARIANT_START_RE.match(stripped)
    if not m:
        return "", line_idx

    name = m.group(1)
    rest = m.group(2).strip().rstrip(",")

    if not rest:
        return name, line_idx

    if rest.startswith("="):
        return _normalize_ws(f"{name} {rest}"), line_idx

    if rest.startswith("("):
        parts = [rest]
        depth = _paren_depth(rest)
        j = line_idx
        while depth > 0 and j + 1 < len(lines):
            j += 1
            nxt = lines[j].strip()
            parts.append(nxt)
            depth += _paren_depth(nxt)
        payload = _normalize_ws(" ".join(parts)).rstrip(",")
        return _normalize_ws(f"{name}{payload}"), j

    if rest.startswith("{"):
        parts = [rest]
        depth = _brace_delta(rest)
        j = line_idx
        while depth > 0 and j + 1 < len(lines):
            j += 1
            nxt = lines[j].strip()
            parts.append(nxt)
            depth += _brace_delta(nxt)
        payload = _normalize_ws(" ".join(parts)).rstrip(",")
        return _normalize_ws(f"{name} {payload}"), j

    return name, line_idx


def _find_impl_block_end(lines: list[str], impl_line: int) -> int:
    """Return the line index of the closing ``}`` for an ``impl`` block."""
    depth = 0
    started = False
    for j in range(impl_line, len(lines)):
        if not started:
            if "{" not in lines[j]:
                continue
            started = True
        depth += _brace_delta(lines[j])
        if started and depth <= 0:
            return j
    return len(lines) - 1


def _collect_impl_pub_fns(
    lines: list[str],
    impl_line: int,
    end_line: int,
    views: tuple[list[str], list[str]] | None = None,
) -> list[tuple[int, str, str]]:
    """Collect ``pub fn`` exports from a ``#[wasm_bindgen] impl`` body.

    With ``(code, bare)`` ``views``, braces are counted on ``bare`` and text
    taken from ``code``, as in ``_collect_rust_signature``.
    """
    methods: list[tuple[int, str, str]] = []
    depth = 0
    started = False
    pending_attrs: list[str] = []
    code, bare = views if views is not None else (lines, lines)

    for j in range(impl_line, end_line + 1):
        line = code[j]
        stripped = line.strip()

        if not started:
            if "{" not in bare[j]:
                continue
            depth += _brace_delta(bare[j])
            started = True
            if depth <= 0:
                break
            continue

        if depth == 1:
            if not stripped or stripped.startswith("//"):
                continue
            if _append_pending_attr(pending_attrs, stripped):
                continue
            if _is_pub_fn_declaration(line):
                attrs = "\n".join(pending_attrs)
                signature = _collect_rust_signature(lines, j, views)
                methods.append((j, attrs, signature))
                pending_attrs = []
            else:
                pending_attrs = []

        depth += _brace_delta(bare[j])

    return methods


def _format_field(attrs: str, signature: str) -> str:
    api_attrs = [
        line.strip()
        for line in attrs.splitlines()
        if _API_BEARING_ATTR_RE.match(line.strip())
    ]
    bindgen = _format_bindgen_attrs(attrs)
    if api_attrs and bindgen:
        return f"{' '.join(api_attrs)} | {bindgen} | {signature}"
    if bindgen:
        return f"{bindgen} | {signature}"
    if api_attrs:
        return f"{' '.join(api_attrs)} {signature}"
    return signature


def _collect_struct_field_signature(
    lines: list[str], start: int
) -> tuple[str | None, int]:
    """Collect a pub struct field type, including multiline generic continuations."""
    match = _FIELD_START_RE.match(lines[start])
    if not match:
        return None, start
    name = match.group(1)
    parts = [match.group(2)]
    end = start
    while end < len(lines):
        typ = _normalize_ws(" ".join(part.strip() for part in parts))
        typ_body = typ.rstrip(",").strip()
        if typ_body and _type_delim_balanced(typ_body):
            return f"pub {name}: {typ_body}", end
        end += 1
        if end >= len(lines):
            break
        nxt = lines[end].strip()
        if not nxt or nxt.startswith("//"):
            continue
        if nxt.startswith("#") or nxt.startswith("}"):
            break
        parts.append(nxt)
    typ = _normalize_ws(" ".join(part.strip() for part in parts)).rstrip(",").strip()
    if not typ:
        return None, start
    return f"pub {name}: {typ}", max(start, end)


def _collect_type_fields(lines: list[str], open_line: int, kind: str) -> list[str]:
    """Collect normalized pub struct fields or enum variants from a type body."""
    fields: list[str] = []
    depth = 0
    pending_attrs: list[str] = []
    j = open_line

    while j < len(lines):
        line = lines[j]
        stripped = line.strip()

        if depth == 0:
            if "{" not in line:
                j += 1
                continue
            depth += _brace_delta(line)
            if depth <= 0:
                break
            j += 1
            continue

        if not stripped or stripped.startswith("//"):
            j += 1
            continue

        if _append_pending_attr(pending_attrs, stripped):
            j += 1
            continue

        if kind == "struct":
            field_sig, end_j = _collect_struct_field_signature(lines, j)
            if field_sig:
                fields.append(_format_field("\n".join(pending_attrs), field_sig))
                pending_attrs = []
                for k in range(j, end_j + 1):
                    depth += _brace_delta(lines[k])
                    if depth <= 0:
                        j = end_j + 1
                        break
                else:
                    j = end_j + 1
                if depth <= 0:
                    break
                continue
            depth += _brace_delta(line)
            if depth <= 0:
                break
            pending_attrs = []
            j += 1
            continue

        if stripped.startswith("pub"):
            pending_attrs = []
            depth += _brace_delta(line)
            if depth <= 0:
                break
            j += 1
            continue

        variant_sig, end_j = _collect_enum_variant_signature(lines, j)
        if variant_sig:
            fields.append(_format_field("\n".join(pending_attrs), variant_sig))
            pending_attrs = []
            for k in range(j, end_j + 1):
                depth += _brace_delta(lines[k])
                if depth <= 0:
                    j = end_j + 1
                    break
            else:
                j = end_j + 1
            if depth <= 0:
                break
            continue

        pending_attrs = []
        depth += _brace_delta(line)
        if depth <= 0:
            break
        j += 1

    return fields


def _collect_trait_items(lines: list[str], open_line: int) -> list[str]:
    """Collect normalized method and associated item signatures from a trait body."""
    items: list[str] = []
    depth = 0
    pending_attrs: list[str] = []

    for j in range(open_line, len(lines)):
        line = lines[j]
        stripped = line.strip()

        if depth == 0:
            if "{" not in line:
                continue
            depth += _brace_delta(line)
            if depth <= 0:
                break
            continue

        if depth == 1:
            if not stripped or stripped.startswith("//"):
                depth += _brace_delta(line)
                if depth <= 0:
                    break
                continue
            if _append_pending_attr(pending_attrs, stripped):
                continue
            if _TRAIT_METHOD_RE.match(line) or _TRAIT_ASSOC_ITEM_RE.match(line):
                sig = _collect_rust_signature(lines, j)
                api_attrs = [
                    attr for attr in pending_attrs if _API_BEARING_ATTR_RE.match(attr)
                ]
                if api_attrs:
                    sig = f"{' '.join(api_attrs)} {sig}"
                items.append(sig)
                pending_attrs = []
            else:
                pending_attrs = []

        depth += _brace_delta(line)
        if depth <= 0:
            break

    return items


def _collect_rust_signature(
    lines: list[str],
    start: int,
    views: tuple[list[str], list[str]] | None = None,
) -> str:
    """Collect a single-line normalized Rust declaration (fn/struct/enum/impl).

    ``views`` are the ``(code, bare)`` lines from ``_mask_rust_source``. With
    them, a function signature is delimited on ``bare`` and its text taken
    from ``code``, so strings and comments of any form, on any number of
    lines, cannot end it early or leak into it. Without them each line is
    judged on its own, as the public-surface and FFI extractors expect.
    """
    first = lines[start]

    if _IMPL_RE.match(first):
        text = first.split("{", 1)[0].strip()
        return _normalize_ws(f"{text} {{")

    trait_match = re.match(r"^\s*(pub\s+)?trait\b", first)
    if trait_match:
        parts: list[str] = []
        for j in range(start, len(lines)):
            parts.append(lines[j].strip())
            if "{" in lines[j]:
                before = " ".join(parts).split("{", 1)[0].strip()
                header = _normalize_ws(f"{before} {{")
                body_items = _collect_trait_items(lines, j)
                if body_items:
                    return _normalize_ws(f"{header} {'; '.join(body_items)} }}")
                return header
        return _normalize_ws(" ".join(parts))

    struct_enum = re.match(r"^\s*(pub\s+)?(struct|enum)\b", first)
    if struct_enum:
        kind = struct_enum.group(2)
        parts: list[str] = []
        for j in range(start, len(lines)):
            line = lines[j]
            parts.append(line.strip())
            combined = " ".join(parts)
            if "{" in line:
                before = combined.split("{", 1)[0].strip()
                header = _normalize_ws(f"{before} {{")
                body_fields = _collect_type_fields(lines, j, kind)
                if body_fields:
                    return _normalize_ws(f"{header} {'; '.join(body_fields)} }}")
                return header
            # Unit / tuple structs terminate at `;` (no brace body).
            if ";" in line and _paren_depth(combined) == 0:
                return _normalize_ws(combined)
        return _normalize_ws(" ".join(parts))

    if re.match(r"^\s*(pub\s+)?use\b", first):
        parts: list[str] = []
        depth = 0
        for j in range(start, len(lines)):
            line = lines[j].strip()
            parts.append(line)
            depth += _brace_delta(line)
            if "{" in " ".join(parts):
                if depth <= 0:
                    return _normalize_ws(" ".join(parts))
            elif ";" in line:
                return _normalize_ws(" ".join(parts))
        return _normalize_ws(" ".join(parts))

    if re.match(r"^\s*(pub\s+)?mod\b", first):
        # Inline ``pub mod name { ... }``: fingerprint the header only so private
        # body statements (``use super::*``, helpers, etc.) cannot trip the gate.
        parts: list[str] = []
        for j in range(start, len(lines)):
            line = lines[j].strip()
            parts.append(line)
            combined = " ".join(parts)
            if "{" in combined:
                before = combined.split("{", 1)[0].strip()
                return _normalize_ws(f"{before} {{")
            if ";" in line:
                return _normalize_ws(combined)
        return _normalize_ws(" ".join(parts))

    if re.match(r"^\s*(pub\s+)?(?:type|static)\b", first) or re.match(
        r"^\s*(pub\s+)?const\s+(?!fn\b)", first
    ):
        parts: list[str] = []
        for j in range(start, len(lines)):
            line = lines[j].strip()
            parts.append(line)
            if ";" in line:
                return _normalize_ws(" ".join(parts))
        return _normalize_ws(" ".join(parts))

    # Delimiters are judged on ``bare`` text, with string literals blanked, so
    # an attribute such as ``unchecked_param_type = "a)]b"`` cannot end the
    # signature early; ``parts`` keeps the original text, without comments.
    parts: list[str] = []
    bare_parts: list[str] = []
    for j in range(start, len(lines)):
        if views is None:
            # A ``//`` comment is not signature text: dropped, it can neither
            # end the signature at a brace nor leak into the snapshot.
            code_line = _code_part(lines[j])
            bare_line = _blank_string_literals(code_line)
        else:
            code_line, bare_line = views[0][j], views[1][j]
        line = code_line.strip()
        if not line:
            continue
        if "{" in bare_line:
            before = code_line[: bare_line.index("{")].strip()
            if before:
                parts.append(before)
            return _normalize_ws(" ".join(parts))
        parts.append(line)
        bare_parts.append(bare_line.strip())
        combined = " ".join(parts)
        bare = " ".join(bare_parts)
        tail = bare_parts[-1]
        if ";" in bare_line and _paren_depth(bare) == 0 and _generic_depth(bare) <= 0:
            return _normalize_ws(combined)
        if "(" in bare and _paren_depth(bare) == 0:
            following = lines if views is None else views[1]
            nxt = following[j + 1].strip() if j + 1 < len(lines) else ""
            if nxt.startswith("->") or nxt.startswith("where"):
                continue
            if re.search(r"\bwhere\b", bare) and (
                tail == "where" or tail.endswith(",") or tail.endswith(":")
            ):
                continue
            # Keep collecting while a multiline return type's generics/parens
            # remain open (e.g. ``-> Result<\n Felt,\n>``).
            if "->" in bare:
                after_arrow = bare.split("->", 1)[1]
                if _generic_depth(bare) > 0 or _paren_depth(after_arrow) > 0:
                    continue
            return _normalize_ws(combined)
    return _normalize_ws(" ".join(parts))


def _collect_preceding_api_attrs(lines: list[str], start: int) -> str:
    """Return API-bearing attrs above ``start`` (cfg/derive/serde/repr/...)."""
    api_attrs: list[str] = []
    i = start - 1

    while i >= 0:
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("//"):
            i -= 1
            continue

        if stripped.startswith("#["):
            attr_parts = [stripped]
            k = i + 1
            while not _attr_is_complete(" ".join(attr_parts)) and k < start:
                nxt = lines[k].strip()
                if nxt:
                    attr_parts.append(nxt)
                k += 1
            attr = _normalize_ws(" ".join(attr_parts))
            if _API_BEARING_ATTR_RE.match(attr):
                api_attrs.insert(0, attr)
            i -= 1
            continue

        # Multiline attribute tail (e.g. ``)]`` from ``#[derive(...)]``): find its ``#[``.
        end = i
        j = i
        found_start = False
        while j >= 0:
            candidate = lines[j].strip()
            if not candidate or candidate.startswith("//"):
                j -= 1
                continue
            if candidate.startswith("#["):
                found_start = True
                break
            if (
                candidate.startswith("pub ")
                or candidate.startswith("fn ")
                or candidate.startswith("struct ")
                or candidate.startswith("enum ")
                or candidate.startswith("trait ")
                or candidate.startswith("impl ")
                or candidate.startswith("}")
                or candidate.startswith("mod ")
                or candidate.endswith(";")
            ):
                break
            j -= 1
        if not found_start:
            break
        attr = _normalize_ws(
            " ".join(
                lines[k].strip()
                for k in range(j, end + 1)
                if lines[k].strip() and not lines[k].strip().startswith("//")
            )
        )
        if _API_BEARING_ATTR_RE.match(attr):
            api_attrs.insert(0, attr)
        i = j - 1

    return "\n".join(api_attrs)


def _inherent_impl_type_name(header: str) -> str | None:
    """Return the type name for an inherent ``impl Type`` header, if any."""
    text = header.split("{", 1)[0].strip()
    if not re.match(r"^impl\b", text):
        return None
    if re.search(r"\bfor\b", text):
        return None
    rest = text[len("impl") :].strip()
    if rest.startswith("<"):
        depth = 0
        end = None
        for i, ch in enumerate(rest):
            if ch == "<":
                depth += 1
            elif ch == ">":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end is None:
            return None
        rest = rest[end + 1 :].strip()
    match = re.match(r"^([A-Za-z_][\w:]*)", rest)
    if not match:
        return None
    return match.group(1).split("::")[-1]


def _enclosing_inherent_impl_type(lines: list[str], idx: int) -> str | None:
    """If ``idx`` is inside an inherent ``impl Type`` body, return ``Type``."""
    depth = 0
    for j in range(idx - 1, -1, -1):
        line = lines[j]
        depth += line.count("}") - line.count("{")
        if depth >= 0:
            continue
        # Opening brace of the enclosing block — keep walking for multiline
        # ``impl<...> Type where ... {`` headers.
        header_parts: list[str] = []
        k = j
        while k >= 0:
            stripped = lines[k].strip()
            if not stripped or stripped.startswith("//"):
                k -= 1
                continue
            if stripped.startswith("#["):
                if any(re.search(r"\bimpl\b", part) for part in header_parts):
                    break
                k -= 1
                continue
            header_parts.insert(0, stripped)
            combined = " ".join(header_parts)
            if re.search(r"\bimpl\b", combined):
                return _inherent_impl_type_name(combined)
            if (
                stripped.startswith("pub ")
                or stripped.startswith("fn ")
                or stripped.startswith("struct ")
                or stripped.startswith("enum ")
                or stripped.startswith("trait ")
                or stripped.startswith("mod ")
                or stripped.startswith("}")
            ):
                return None
            k -= 1
        return None
    return None


def _preceding_has_cfg_test(lines: list[str], idx: int) -> bool:
    """True if ``idx`` is preceded by a ``#[cfg(test)]`` (or equiv) attribute."""
    i = idx - 1
    while i >= 0:
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("//"):
            i -= 1
            continue
        if stripped.startswith("#["):
            attr_parts = [stripped]
            k = i + 1
            while not _attr_is_complete(" ".join(attr_parts)) and k < idx:
                nxt = lines[k].strip()
                if nxt:
                    attr_parts.append(nxt)
                k += 1
            attr = _normalize_ws(" ".join(attr_parts))
            if re.search(r"\bcfg\s*\(\s*test\s*\)", attr):
                return True
            i -= 1
            continue
        break
    return False


def _inline_mod_is_skipped(lines: list[str], idx: int) -> bool:
    """Skip private and ``#[cfg(test)]`` inline modules when fingerprinting pub API."""
    line = lines[idx]
    if _preceding_has_cfg_test(lines, idx):
        return True
    # Only unrestricted ``pub mod`` bodies contribute to the public surface.
    if not re.match(r"^\s*pub\s+(?!\([^)]*\))mod\b", line):
        return True
    return False


def _blank_skipped_inline_mod_bodies(text: str) -> str:
    """Blank bodies of private / ``cfg(test)`` inline mods for fallback pub diffs."""
    lines = text.splitlines(keepends=True)
    plain = [ln.rstrip("\n") for ln in lines]
    out: list[str] = []
    depth = 0
    # ``(body_depth, skipped)``
    mod_stack: list[tuple[int, bool]] = []

    for i, raw in enumerate(lines):
        line = plain[i]
        inline_mod = False
        skip_mod = False
        mod_match = _INLINE_MOD_RE.match(line)
        if mod_match:
            rest = mod_match.group(2).split("//", 1)[0]
            if "{" in rest and ";" not in rest.split("{", 1)[0]:
                inline_mod = True
                skip_mod = _inline_mod_is_skipped(plain, i)

        inside_skipped = any(skipped for _, skipped in mod_stack)
        if inside_skipped:
            nl = "\n" if raw.endswith("\n") else ""
            out.append("".join(ch for ch in line if ch in "{}") + nl)
        else:
            out.append(raw)

        depth_before = depth
        depth += _brace_delta(line)
        if inline_mod:
            mod_stack.append((depth_before + 1, skip_mod))
        while mod_stack and depth < mod_stack[-1][0]:
            mod_stack.pop()

    return "".join(out)


def extract_public_surface(text: str) -> frozenset[str]:
    """Canonical fingerprint of unrestricted ``pub`` API items in Rust source."""
    lines = text.splitlines()
    surface: set[str] = set()
    depth = 0
    # ``(body_depth, mod_name, skipped)`` for enclosing inline ``mod`` blocks.
    mod_stack: list[tuple[int, str, bool]] = []

    for i, line in enumerate(lines):
        inline_mod_name: str | None = None
        skip_mod = False
        mod_match = _INLINE_MOD_RE.match(line)
        if mod_match:
            rest = mod_match.group(2).split("//", 1)[0]
            if "{" in rest and ";" not in rest.split("{", 1)[0]:
                inline_mod_name = mod_match.group(1)
                skip_mod = _inline_mod_is_skipped(lines, i)

        inside_skipped = any(skipped for _, _, skipped in mod_stack)
        if not inside_skipped and _UNRESTRICTED_PUB_ITEM_RE.match(line):
            sig = _collect_rust_signature(lines, i)
            if sig:
                cfg_attrs = _collect_preceding_api_attrs(lines, i)
                if cfg_attrs:
                    sig = f"{cfg_attrs} {sig}"
                impl_type = _enclosing_inherent_impl_type(lines, i)
                if impl_type and re.search(r"\b(?:fn|const)\b", sig):
                    sig = f"impl {impl_type} {{ {sig} }}"
                active_mods = [name for _, name, skipped in mod_stack if not skipped]
                if active_mods:
                    prefix = "::".join(active_mods)
                    sig = f"{prefix}::{sig}"
                surface.add(sig)

        depth_before = depth
        depth += _brace_delta(line)
        if inline_mod_name is not None:
            mod_stack.append((depth_before + 1, inline_mod_name, skip_mod))
        while mod_stack and depth < mod_stack[-1][0]:
            mod_stack.pop()

    return frozenset(surface)


_CRATE_SRC_PATH_RE = re.compile(r"^crates/([^/]+)/src/(.+)\.rs$")
_PUB_MOD_DECL_RE = re.compile(
    r"^\s*(?:#\[[^\]]*\]\s*)*pub\s+(?!(?:\(crate\)|\(super\)|\(in\b))mod\s+(\w+)"
)
_MOD_DECL_RE = re.compile(r"^\s*(?:#\[[^\]]*\]\s*)*mod\s+(\w+)")
_PUB_USE_START_RE = re.compile(
    r"^\s*(?:#\[[^\]]*\]\s*)*pub\s+(?!(?:\(crate\)|\(super\)|\(in\b))use\s+"
)


def _module_path_from_rel(rel_path: str) -> str | None:
    match = _CRATE_SRC_PATH_RE.match(rel_path)
    if not match:
        return None
    rest = match.group(2)
    if rest in ("lib", "main"):
        return ""
    if rest.endswith("/mod"):
        return rest[: -len("/mod")]
    return rest


def _crate_src_dir_from_rel(rel_path: str, root: Path) -> Path | None:
    match = _CRATE_SRC_PATH_RE.match(rel_path)
    if not match:
        return None
    return root / "crates" / match.group(1) / "src"


def _resolve_mod_file(src_dir: Path, parent_path: str, mod_name: str) -> Path | None:
    if parent_path:
        parent_dir = src_dir / parent_path
        candidates = (parent_dir / f"{mod_name}.rs", parent_dir / mod_name / "mod.rs")
    else:
        candidates = (src_dir / f"{mod_name}.rs", src_dir / mod_name / "mod.rs")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _parse_mod_declarations(text: str) -> list[tuple[str, bool, bool]]:
    """Return ``(name, is_public, has_external_file)`` for each ``mod`` declaration."""
    decls: list[tuple[str, bool, bool]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        pub_match = _PUB_MOD_DECL_RE.match(line)
        if pub_match:
            external = ";" in stripped.split("{", 1)[0]
            decls.append((pub_match.group(1), True, external))
            continue
        mod_match = _MOD_DECL_RE.match(line)
        if mod_match and not pub_match:
            external = ";" in stripped.split("{", 1)[0]
            decls.append((mod_match.group(1), False, external))
    return decls


def _resolve_qualified_path(segments: list[str], module_path: str) -> list[str]:
    if not segments:
        return []
    if segments[0] == "crate":
        return _resolve_qualified_path(segments[1:], "")
    if segments[0] == "self":
        base = module_path.split("/") if module_path else []
        # Remainder is relative to this module; do not re-apply ``module_path``.
        return base + _resolve_qualified_path(segments[1:], "")
    if segments[0] == "super":
        base = module_path.split("/") if module_path else []
        if base:
            base = base[:-1]
        return base + _resolve_qualified_path(segments[1:], "")
    base = module_path.split("/") if module_path else []
    return base + segments


def _split_top_level_comma_items(inner: str) -> list[str]:
    items: list[str] = []
    current: list[str] = []
    depth = 0
    for ch in inner:
        if ch == "{":
            depth += 1
            current.append(ch)
            continue
        if ch == "}":
            depth -= 1
            current.append(ch)
            continue
        if ch == "," and depth == 0:
            token = "".join(current).strip()
            if token:
                items.append(token)
            current = []
            continue
        current.append(ch)
    token = "".join(current).strip()
    if token:
        items.append(token)
    return items


def _use_source_item_name(token: str) -> str:
    name = token.split(" as ", 1)[0].strip()
    return name.split("::")[-1].strip()


def _use_statement_targets(
    use_stmt: str, module_path: str
) -> list[tuple[str, set[str] | None]]:
    """Return ``(target_module_path, item_names|None)`` for one ``pub use``.

    ``item_names is None`` means a glob (``*``) re-export of that module.
    """
    body = re.sub(
        r"^\s*(?:#\[[^\]]*\]\s*)*pub\s+(?!(?:\(crate\)|\(super\)|\(in\b))use\s+",
        "",
        use_stmt,
    )
    body = body.strip().rstrip(";").strip()
    if not body:
        return []

    brace_idx = body.find("{")
    if brace_idx >= 0:
        path_part = body[:brace_idx].strip().rstrip(":")
        inner = body[brace_idx + 1 :]
        close = inner.rfind("}")
        if close >= 0:
            inner = inner[:close]
        tokens = _split_top_level_comma_items(inner)
        if any(tok.strip() == "*" for tok in tokens):
            segments = [part.strip() for part in path_part.split("::") if part.strip()]
            resolved = _resolve_qualified_path(segments, module_path)
            if not resolved:
                return []
            return [("/".join(resolved), None)]
        targets: list[tuple[str, set[str] | None]] = []
        for tok in tokens:
            tok = tok.strip()
            if not tok:
                continue
            if "{" in tok:
                # Nested group: ``interface::{A, B}`` inside ``backend::{...}``.
                nested_brace = tok.find("{")
                nested_path = tok[:nested_brace].strip().rstrip(":")
                nested_inner = tok[nested_brace + 1 :]
                nested_close = nested_inner.rfind("}")
                if nested_close >= 0:
                    nested_inner = nested_inner[:nested_close]
                if path_part and nested_path:
                    full_path = f"{path_part}::{nested_path}"
                else:
                    full_path = path_part or nested_path
                nested_stmt = f"pub use {full_path}::{{{nested_inner}}};"
                targets.extend(_use_statement_targets(nested_stmt, module_path))
                continue
            name = _use_source_item_name(tok)
            if not name or name == "*":
                continue
            item_path = path_part
            if "::" in tok.split(" as ", 1)[0]:
                item_path = f"{path_part}::{tok.split(' as ', 1)[0].strip()}" if path_part else tok.split(" as ", 1)[0].strip()
                item_segments = [part.strip() for part in item_path.split("::") if part.strip()]
                if item_segments and item_segments[-1] == name:
                    item_segments = item_segments[:-1]
                resolved = _resolve_qualified_path(item_segments, module_path)
            else:
                segments = [part.strip() for part in path_part.split("::") if part.strip()]
                resolved = _resolve_qualified_path(segments, module_path)
            if not resolved:
                continue
            targets.append(("/".join(resolved), {name}))
        return targets

    path_part = re.sub(r"\s+as\s+\w+\s*$", "", body).strip()
    segments = [part.strip() for part in path_part.split("::") if part.strip()]
    if not segments:
        return []
    item: set[str] | None = None
    if segments[-1] == "*":
        segments = segments[:-1]
        item = None
    elif len(segments) >= 2 and (
        segments[-1][0].isupper() or segments[-1][0].islower()
    ):
        # Treat final path segment as the item name for non-brace uses.
        item = {segments[-1]}
        segments = segments[:-1]
    resolved = _resolve_qualified_path(segments, module_path)
    if not resolved:
        return []
    return [("/".join(resolved), item)]


def _use_statement_module_paths(use_stmt: str, module_path: str) -> set[str]:
    paths: set[str] = set()
    for target, _items in _use_statement_targets(use_stmt, module_path):
        parts = target.split("/") if target else []
        for i in range(1, len(parts) + 1):
            paths.add("/".join(parts[:i]))
    return paths


def _collect_pub_use_targets(
    text: str, module_path: str
) -> list[tuple[str, set[str] | None]]:
    lines = text.splitlines()
    targets: list[tuple[str, set[str] | None]] = []
    idx = 0
    while idx < len(lines):
        if not _PUB_USE_START_RE.match(lines[idx]):
            idx += 1
            continue
        parts = [lines[idx].strip()]
        while idx + 1 < len(lines) and ";" not in parts[-1]:
            idx += 1
            parts.append(lines[idx].strip())
        stmt = " ".join(parts)
        targets.extend(_use_statement_targets(stmt, module_path))
        idx += 1
    return targets


def _collect_pub_use_module_paths(text: str, module_path: str) -> set[str]:
    paths: set[str] = set()
    for target, _items in _collect_pub_use_targets(text, module_path):
        parts = target.split("/") if target else []
        for i in range(1, len(parts) + 1):
            paths.add("/".join(parts[:i]))
    return paths


_PUB_ITEM_NAME_RE = re.compile(
    r"\b(?:fn|struct|enum|trait|type|const|static|mod)\s+([A-Za-z_][\w]*)"
)


def _public_surface_item_name(sig: str) -> str | None:
    match = _PUB_ITEM_NAME_RE.search(sig)
    if match:
        return match.group(1)
    return None


def _pub_type_names_in_text(text: str) -> set[str]:
    """Return ``pub struct|enum|trait|type`` names from Rust source text."""
    names: set[str] = set()
    for line in text.splitlines():
        match = re.match(
            r"^\s*pub\s+(?:struct|enum|trait|type)\s+([A-Za-z_]\w*)\b",
            line,
        )
        if match:
            names.add(match.group(1))
    return names


def _signature_matches_exported_items(sig: str, allowed: set[str]) -> bool:
    impl_match = re.match(r"^impl\s+([A-Za-z_][\w]*)\s*\{", sig)
    if impl_match and impl_match.group(1) in allowed:
        return True
    name = _public_surface_item_name(sig)
    if name and name in allowed:
        return True
    if re.search(r"\buse\b", sig):
        return any(re.search(rf"\b{re.escape(item)}\b", sig) for item in allowed)
    return False


def filter_public_surface(
    surface: frozenset[str], allowed: set[str] | None
) -> frozenset[str]:
    """If ``allowed`` is set, keep only fingerprints for those exported item names."""
    if allowed is None:
        return surface
    return frozenset(
        sig for sig in surface if _signature_matches_exported_items(sig, allowed)
    )


class _CrateExportIndex:
    """Module reachability and ``pub use`` export map for one crate ``src/`` tree."""

    def __init__(self, src_dir: Path) -> None:
        self.src_dir = src_dir
        self._public_reachable: set[str] = set()
        # Private modules reached via pub use: None => glob/all items, set => names.
        self._export_items: dict[str, set[str] | None] = {}
        self._module_pub_uses: dict[str, list[tuple[str, set[str] | None]]] = {}
        root_rs = src_dir / "lib.rs"
        if not root_rs.is_file():
            root_rs = src_dir / "main.rs"
        if root_rs.is_file():
            self._walk_module("", root_rs, is_public=True)
            self._propagate_export_items()

    def is_exported_file(self, rel_path: str) -> bool:
        module_path = _module_path_from_rel(rel_path)
        if module_path is None:
            return False
        if module_path == "":
            return True
        if module_path in self._public_reachable:
            return True
        return module_path in self._export_items

    def exported_item_filter(self, rel_path: str) -> set[str] | None:
        """Return ``None`` for full-module export, or the selective item name set."""
        module_path = _module_path_from_rel(rel_path)
        if module_path is None:
            return set()
        if module_path == "" or module_path in self._public_reachable:
            return None
        return self._export_items.get(module_path, set())

    def exported_type_names(self) -> set[str]:
        """Return type names reachable via public modules or selective ``pub use``."""
        names: set[str] = set()
        for mod in self._public_reachable:
            file_path = self._module_file(mod)
            if file_path is None:
                continue
            names |= _pub_type_names_in_text(file_path.read_text())
        for mod, items in self._export_items.items():
            if items is None:
                file_path = self._module_file(mod)
                if file_path is not None:
                    names |= _pub_type_names_in_text(file_path.read_text())
                continue
            for item in items:
                if item[:1].isupper():
                    names.add(item)
        return names

    def _module_file(self, module_path: str) -> Path | None:
        if module_path == "":
            for candidate in (self.src_dir / "lib.rs", self.src_dir / "main.rs"):
                if candidate.is_file():
                    return candidate
            return None
        parts = module_path.split("/")
        parent = "/".join(parts[:-1])
        return _resolve_mod_file(self.src_dir, parent, parts[-1])

    def _walk_module(self, module_path: str, file_path: Path, *, is_public: bool) -> None:
        if is_public:
            self._public_reachable.add(module_path)
        text = file_path.read_text()
        self._module_pub_uses[module_path] = _collect_pub_use_targets(text, module_path)
        for name, child_public, external in _parse_mod_declarations(text):
            child_path = f"{module_path}/{name}" if module_path else name
            if not external:
                continue
            child_file = _resolve_mod_file(self.src_dir, module_path, name)
            if child_file is None:
                continue
            self._walk_module(
                child_path,
                child_file,
                is_public=is_public and child_public,
            )

    def _merge_export_items(self, mod: str, items: set[str] | None) -> bool:
        if mod in self._public_reachable:
            return False
        if mod not in self._export_items:
            self._export_items[mod] = None if items is None else set(items)
            return True
        current = self._export_items[mod]
        if current is None:
            return False
        if items is None:
            self._export_items[mod] = None
            return True
        before = len(current)
        current |= items
        return len(current) > before

    def _propagate_export_items(self) -> None:
        """Propagate selective ``pub use`` item names through private module chains."""
        for mod in self._public_reachable:
            for target, items in self._module_pub_uses.get(mod, []):
                self._merge_export_items(target, items)
        changed = True
        while changed:
            changed = False
            for from_mod in list(self._export_items):
                from_set = self._export_items[from_mod]
                for target, use_items in self._module_pub_uses.get(from_mod, []):
                    if from_set is None:
                        forwarded = use_items
                    elif use_items is None:
                        forwarded = None
                    else:
                        forwarded = use_items & from_set
                        if not forwarded:
                            continue
                    if self._merge_export_items(target, forwarded):
                        changed = True


_export_index_cache: dict[str, _CrateExportIndex] = {}


def _export_index_for_file(rel_path: str, root: Path) -> _CrateExportIndex | None:
    src_dir = _crate_src_dir_from_rel(rel_path, root)
    if src_dir is None:
        return None
    key = str(src_dir.resolve())
    if key not in _export_index_cache:
        _export_index_cache[key] = _CrateExportIndex(src_dir)
    return _export_index_cache[key]


def is_exported_crate_source(rel_path: str, root: Path | None = None) -> bool:
    """Return True when ``rel_path`` is part of the crate's exported module surface."""
    repo = root or repo_root()
    index = _export_index_for_file(rel_path, repo)
    if index is None:
        return False
    return index.is_exported_file(rel_path)


def exported_item_filter_for_source(
    rel_path: str, root: Path | None = None
) -> set[str] | None:
    """Item-name filter for ``rel_path``, or ``None`` when the whole module is public."""
    repo = root or repo_root()
    index = _export_index_for_file(rel_path, repo)
    if index is None:
        return set()
    return index.exported_item_filter(rel_path)


def exported_type_names_for_crate(
    rel_path: str, root: Path | None = None
) -> set[str]:
    """Return crate-level exported type names for inherent ``impl`` filtering."""
    repo = root or repo_root()
    index = _export_index_for_file(rel_path, repo)
    if index is None:
        return set()
    return index.exported_type_names()


def public_api_change_reasons(
    base_ref: str,
    files: list[str],
    *,
    root: Path | None = None,
) -> list[str]:
    """Return design-note trigger reasons for changed production ``src/**/*.rs`` files."""
    repo = root or repo_root()
    _export_index_cache.clear()
    reasons: list[str] = []
    for rel in files:
        exported = is_exported_crate_source(rel, repo)
        allowed = exported_item_filter_for_source(rel, repo)
        if not exported:
            # Private modules can still host public API via inherent methods on
            # re-exported types (e.g. ``impl Gateway`` in ``accounts.rs``).
            type_names = exported_type_names_for_crate(rel, repo)
            if not type_names:
                continue
            allowed = type_names
        try:
            base_text = subprocess.check_output(
                ["git", "show", f"{base_ref}:{rel}"],
                cwd=repo,
                text=True,
                stderr=subprocess.DEVNULL,
            )
        except subprocess.CalledProcessError:
            base_text = ""
        head_path = repo / rel
        head_text = head_path.read_text() if head_path.is_file() else ""
        base_surface = filter_public_surface(extract_public_surface(base_text), allowed)
        head_surface = filter_public_surface(extract_public_surface(head_text), allowed)
        if not exported:
            base_surface = frozenset(sig for sig in base_surface if sig.startswith("impl "))
            head_surface = frozenset(sig for sig in head_surface if sig.startswith("impl "))
            if not base_surface and not head_surface:
                continue
        if base_surface != head_surface:
            reasons.append(f"public API surface changed in {rel}")
            continue
        if allowed is not None:
            # Selective re-exports / type-filtered private modules: ignore unrelated pub churn.
            continue
        # Fallback over texts with private/cfg(test) inline modules blanked so
        # renaming ``pub`` test helpers cannot force a design note.
        stripped_diff = "".join(
            difflib.unified_diff(
                _blank_skipped_inline_mod_bodies(base_text).splitlines(True),
                _blank_skipped_inline_mod_bodies(head_text).splitlines(True),
                fromfile="base",
                tofile="head",
            )
        )
        if _UNRESTRICTED_PUB_DIFF_RE.search(stripped_diff):
            reasons.append(f"new/changed/removed pub items in {rel}")
    return reasons


# Where a ``#[wasm_bindgen`` attribute starts, in masked text.
_WASM_ATTR_IN_TEXT_RE = re.compile(r"#\[wasm_bindgen\b")


def _matching_delimiter(bare: str, opening: int) -> int | None:
    """Return the offset closing the ``(`` or ``[`` at ``opening`` in masked
    text, balancing brackets and parens; ``None`` if it never closes."""
    depth = 0
    for pos in range(opening, len(bare)):
        if bare[pos] in "([":
            depth += 1
        elif bare[pos] in ")]":
            depth -= 1
            if depth == 0:
                return pos
    return None


def _wasm_bindgen_option_texts(attrs: str) -> list[str]:
    """Return the option text inside each ``#[wasm_bindgen(...)]`` in ``attrs``.

    Delimiters are found on the masked text, where strings and comments are
    blank, and the options are taken from the original, so a string such as
    ``r#"x)]"#`` cannot end an attribute early. Raises ``WasmSurfaceError``
    for an attribute that never closes rather than recording part of it.
    """
    _, bare = _mask_rust_source(attrs)
    texts: list[str] = []
    for match in _WASM_ATTR_IN_TEXT_RE.finditer(bare):
        opening = match.end()
        while opening < len(bare) and bare[opening].isspace():
            opening += 1
        if bare[opening : opening + 1] != "(":
            continue  # ``#[wasm_bindgen]`` has no options.
        closing = _matching_delimiter(bare, opening)
        if closing is None:
            raise WasmSurfaceError("#[wasm_bindgen(...)] options never close")
        texts.append(attrs[opening + 1 : closing])
    return texts


def _split_bindgen_args(text: str) -> list[str]:
    """Split option text at top-level commas, judged on masked text so that
    commas and delimiters inside strings and comments do not count."""
    _, bare = _mask_rust_source(text)
    parts: list[str] = []
    depth = 0
    start = 0
    for pos, ch in enumerate(bare):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            part = text[start:pos].strip()
            if part:
                parts.append(part)
            start = pos + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _normalize_bindgen_option(option: str) -> str:
    option = _normalize_ws(option)
    if "=" not in option:
        return option
    key, _, value = option.partition("=")
    value = value.strip().strip('"').strip("'")
    return f"{key.strip()}={value}"


def _parse_wasm_bindgen_options(attrs: str) -> list[str]:
    raw: list[str] = []
    for inner in _wasm_bindgen_option_texts(attrs):
        if inner.strip():
            raw.extend(_split_bindgen_args(inner.strip()))
    flags: list[str] = []
    keyed: list[str] = []
    for option in raw:
        normalized = _normalize_bindgen_option(option)
        if "=" in normalized:
            keyed.append(normalized)
        else:
            flags.append(normalized)
    flags.sort()
    keyed.sort()
    return flags + keyed


def _format_bindgen_attrs(attrs: str) -> str:
    options = _parse_wasm_bindgen_options(attrs)
    if not options:
        return ""
    return f"wasm_bindgen({', '.join(options)})"


def _extract_api_bearing_attrs(attrs: str) -> list[str]:
    """Return normalized API-bearing attrs from a multi-line attribute blob."""
    api_attrs: list[str] = []
    pending: list[str] = []
    for line in attrs.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if _append_pending_attr(pending, stripped):
            if pending and _attr_is_complete(pending[-1]):
                attr = _normalize_ws(pending.pop())
                if _API_BEARING_ATTR_RE.match(attr):
                    api_attrs.append(attr)
            continue
    while pending:
        attr = _normalize_ws(pending.pop(0))
        if _API_BEARING_ATTR_RE.match(attr):
            api_attrs.append(attr)
    return api_attrs


def _format_wasm_export(rel_path: str, attrs: str, signature: str) -> str:
    api_attrs = _extract_api_bearing_attrs(attrs)
    bindgen = _format_bindgen_attrs(attrs)
    parts: list[str] = []
    if api_attrs:
        parts.append(" ".join(api_attrs))
    if bindgen:
        parts.append(bindgen)
    if parts:
        return f"{rel_path}: {' | '.join(parts)} | {signature}"
    return f"{rel_path}: {signature}"


class WasmSurfaceError(ValueError):
    """The WASM export scanner cannot place an attribute and refuses to guess."""


# What follows a parameter's attributes: ``name:`` or ``mut name:``, where the
# name may be raw (``r#type``). The candidate token is captured and must pass
# ``str.isidentifier``, which follows UAX #31 XID_Start / XID_Continue as Rust
# does, so combining marks (``e\u0301``) are accepted.
_PARAM_PATTERN_RE = re.compile(r"^(?:mut\s+)?(?:r#)?(?P<name>[^\s:#]+)\s*:(?!:)")


def _is_param_start(text: str) -> bool:
    """Whether ``text`` (masked, stripped) begins with a parameter pattern."""
    match = _PARAM_PATTERN_RE.match(text)
    return bool(match) and match.group("name").isidentifier()
# A ``#[wasm_bindgen]`` attribute, not ``#[wasm_bindgen_test]``.
_WASM_ATTR_START_RE = re.compile(r"^#\[\s*wasm_bindgen\b")
# What an item-level attribute may sit on, judged on masked text (so
# ``extern "C"`` reads ``extern " "``).
_WASM_ITEM_START_RE = re.compile(
    r"^(?:pub(?:\s*\([^)]*\))?\s+)?"
    r'(?:(?:async|unsafe|const|default|extern(?:\s+"[^"]*")?)\s+)*'
    r"(?:fn|struct|enum|union|impl|trait|type|const|static|mod|extern|use)\b"
)


def _attr_close(bare: list[str], line: int, text: str) -> tuple[int, str] | None:
    """Find where the attribute starting ``text`` (``#[...``) closes.

    ``bare`` are masked lines, so strings and comments are already blank and
    brackets and parens simply balance. Returns the closing line and the text
    after the attribute on it, or ``None`` if the attribute never closes.
    """
    depth = 0
    while True:
        for pos, ch in enumerate(text):
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
                if depth == 0:
                    return line, text[pos + 1 :]
        line += 1
        if line >= len(bare):
            return None
        text = bare[line]


def _code_part(text: str) -> str:
    """``text`` stripped, without a ``//`` comment; string literals are respected."""
    cut = _blank_string_literals(text).find("//")
    return (text if cut < 0 else text[:cut]).strip()


def _place_wasm_attr(bare: list[str], start: int) -> int | None:
    """Classify the ``#[wasm_bindgen]`` attribute that opens ``bare[start]``.

    Returns the last line of the run of attributes it begins when they sit on
    a parameter (``name:``): such attributes belong to the signature they are
    in, not to the next export. Returns ``None`` when they sit on an item or a
    field. Raises ``WasmSurfaceError`` when the attribute never closes or is
    followed by anything else, rather than guessing where it belongs.
    """
    line, text = start, bare[start].lstrip()
    while True:
        closed = _attr_close(bare, line, text)
        if closed is None:
            raise WasmSurfaceError(f"line {line + 1}: attribute never closes")
        end, rest = closed
        follow, at = rest.strip(), end
        while not follow and at + 1 < len(bare):
            at += 1
            follow = bare[at].strip()
        if follow.startswith("#["):
            line, text = at, follow
            continue
        if _is_param_start(follow):
            return end
        if _WASM_ITEM_START_RE.match(follow) or _is_field_declaration(follow):
            return None
        shown = follow[:40] or "end of file"
        raise WasmSurfaceError(
            f"line {start + 1}: #[wasm_bindgen] is followed by neither a parameter "
            f"nor an item ({shown!r})"
        )


def extract_wasm_exports(root: Path | None = None) -> list[str]:
    """Return the ``#[wasm_bindgen]`` export surface under ``crates/wasm/src``.

    Each file is masked once (``_mask_rust_source``): every syntax decision is
    made on the ``bare`` view and every recorded text comes from the ``code``
    view, so strings and comments cannot move an attribute or end a signature.
    Raises ``WasmSurfaceError`` naming the file and line of an attribute the
    scanner cannot place.
    """
    root = root or repo_root()
    exports: list[str] = []
    for path in sorted((root / "crates/wasm/src").rglob("*.rs")):
        text = path.read_text()
        lines = text.splitlines()
        code_text, bare_text = _mask_rust_source(text)
        views = (code_text.splitlines(), bare_text.splitlines())
        code, bare = views
        if not len(lines) == len(code) == len(bare):
            raise WasmSurfaceError(f"{path}: masking changed the line count")
        rel = str(path.relative_to(root))
        i = 0
        while i < len(lines):
            if "#[wasm_bindgen" not in bare[i] or "wasm_bindgen_test" in bare[i]:
                i += 1
                continue
            if _WASM_ATTR_START_RE.match(bare[i].lstrip()):
                try:
                    param_end = _place_wasm_attr(bare, i)
                except WasmSurfaceError as error:
                    raise WasmSurfaceError(f"{rel}: {error}") from None
                if param_end is not None:
                    i = param_end + 1
                    continue
            j = i + 1
            while j < len(lines) and not _DECL_RE.match(bare[j]) and not _IMPL_RE.match(bare[j]):
                if _is_field_declaration(bare[j]):
                    j = len(lines)
                    break
                j += 1
            if j >= len(lines):
                i += 1
                continue
            preceding = _collect_preceding_api_attrs(code, i)
            bindgen_attrs = "\n".join(code[i:j])
            attrs = f"{preceding}\n{bindgen_attrs}" if preceding else bindgen_attrs
            signature = _collect_rust_signature(lines, j, views)
            exports.append(_format_wasm_export(rel, attrs, signature))
            if _IMPL_RE.match(bare[j]):
                end = _find_impl_block_end(bare, j)
                for _, method_attrs, method_sig in _collect_impl_pub_fns(lines, j, end, views):
                    exports.append(_format_wasm_export(rel, method_attrs, method_sig))
                i = end + 1
            else:
                i = j + 1
    return exports


_EXTERN_C_FN_START_RE = re.compile(
    r'^\s*pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+([A-Za-z_]\w*)\s*\('
)
_RUST_FFI_EXPORT_NAME_RE = re.compile(r'^\s*#\[export_name\s*=\s*"([A-Za-z_]\w*)"\]$')
_C_HEADER_FN_RE = re.compile(
    r"^(?P<ret>[\w\s\*]+?)\b(?P<name>kms_[A-Za-z0-9_]+)\s*\((?P<params>.*)\)\s*;\s*$"
)
_RUST_FFI_TYPE_ALIASES = {
    "i32": "i32",
    "u32": "u32",
    "u64": "u64",
    "usize": "usize",
    "u8": "u8",
    "c_char": "char",
    "bool": "bool",
}
_C_FFI_TYPE_ALIASES = {
    "int32_t": "i32",
    "uint32_t": "u32",
    "uint64_t": "u64",
    "size_t": "usize",
    "uint8_t": "u8",
    "char": "char",
    "void": "void",
    "bool": "bool",
}


def _split_top_level_params(params: str) -> list[str]:
    items: list[str] = []
    current: list[str] = []
    depth = 0
    for ch in params:
        if ch in "([{":
            depth += 1
            current.append(ch)
            continue
        if ch in ")]}":
            depth -= 1
            current.append(ch)
            continue
        if ch == "," and depth == 0:
            token = "".join(current).strip()
            if token:
                items.append(token)
            current = []
            continue
        current.append(ch)
    token = "".join(current).strip()
    if token:
        items.append(token)
    return items


def _canonical_rust_ffi_type(typ: str) -> str:
    typ = _normalize_ws(typ)
    match = re.match(r"^\*(const|mut)\s+(.+)$", typ)
    if match:
        return f"*{match.group(1)} {_canonical_rust_ffi_type(match.group(2))}"
    base = typ.split("::")[-1]
    return _RUST_FFI_TYPE_ALIASES.get(typ, _RUST_FFI_TYPE_ALIASES.get(base, base))


def _canonical_c_ffi_type(typ: str) -> str:
    typ = _normalize_ws(typ)
    match = re.match(r"^(.+?)\[(\d*)\]$", typ)
    if match:
        inner = match.group(1).strip()
        # C array parameters decay to pointers; preserve const element types.
        if inner.startswith("const "):
            return f"*const {_canonical_c_ffi_type(inner[len('const ') :])}"
        return f"*mut {_canonical_c_ffi_type(inner)}"
    match = re.match(r"^const\s+(.+?)\s*\*$", typ)
    if match:
        return f"*const {_canonical_c_ffi_type(match.group(1))}"
    match = re.match(r"^(.+?)\s*\*$", typ)
    if match:
        inner = match.group(1).strip()
        if inner.startswith("const "):
            return f"*const {_canonical_c_ffi_type(inner[len('const ') :])}"
        return f"*mut {_canonical_c_ffi_type(inner)}"
    if typ.startswith("const "):
        # Bare const value parameters are uncommon; treat as the underlying type.
        return _canonical_c_ffi_type(typ[len("const ") :])
    return _C_FFI_TYPE_ALIASES.get(typ, typ)


def _c_param_canonical_type(param: str) -> str:
    param = _normalize_ws(param)
    if param == "void":
        return "void"
    match = re.match(r"^(.*\S)\s+([A-Za-z_]\w*)(\[\d*\])$", param)
    if match:
        return _canonical_c_ffi_type(f"{match.group(1)}{match.group(3)}")
    match = re.match(r"^(.*\*)\s*([A-Za-z_]\w*)$", param)
    if match:
        return _canonical_c_ffi_type(match.group(1).strip())
    match = re.match(r"^(.*\S)\s+([A-Za-z_]\w*)$", param)
    if match:
        return _canonical_c_ffi_type(match.group(1))
    return _canonical_c_ffi_type(param)


def _rust_ffi_type_fingerprint(sig: str) -> str:
    ret = "void"
    ret_match = re.search(r"\)\s*->\s*(.+)$", sig)
    if ret_match:
        ret = _canonical_rust_ffi_type(ret_match.group(1).strip())
    open_idx = sig.find("(")
    close_idx = sig.rfind(")")
    params_blob = sig[open_idx + 1 : close_idx] if open_idx >= 0 and close_idx > open_idx else ""
    param_types: list[str] = []
    for param in _split_top_level_params(params_blob):
        if ":" not in param:
            continue
        _name, typ = param.split(":", 1)
        param_types.append(_canonical_rust_ffi_type(typ.strip()))
    return f"{ret} ({', '.join(param_types)})"


def _c_ffi_type_fingerprint(ret: str, params: str) -> str:
    ret_norm = _canonical_c_ffi_type(ret.strip())
    param_types: list[str] = []
    for param in _split_top_level_params(params):
        if param.strip() == "void":
            continue
        param_types.append(_c_param_canonical_type(param))
    return f"{ret_norm} ({', '.join(param_types)})"


def extract_rust_ffi_functions(root: Path | None = None) -> dict[str, str]:
    """Map ``extern "C"`` export names in ``crates/ffi`` to type fingerprints."""
    root = root or repo_root()
    exports: dict[str, str] = {}
    for path in sorted((root / "crates/ffi/src").rglob("*.rs")):
        lines = path.read_text().splitlines()
        for i, line in enumerate(lines):
            match = _EXTERN_C_FN_START_RE.match(line)
            if not match:
                continue
            export_name = _RUST_FFI_EXPORT_NAME_RE.match(lines[i - 1]) if i else None
            name = export_name.group(1) if export_name else match.group(1)
            sig = _collect_rust_signature(lines, i)
            fingerprint = _rust_ffi_type_fingerprint(sig)
            cfg_attrs = _collect_preceding_api_attrs(lines, i)
            if cfg_attrs:
                fingerprint = f"{cfg_attrs} {fingerprint}"
            exports[name] = fingerprint
    return exports


def extract_c_header_functions(header_text: str) -> dict[str, str]:
    """Map ``kms_*`` function declarations in a C header to type fingerprints."""
    exports: dict[str, str] = {}
    for raw in header_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("/*") or line.startswith("*") or line.startswith("//"):
            continue
        match = _C_HEADER_FN_RE.match(line)
        if not match:
            continue
        name = match.group("name")
        exports[name] = _c_ffi_type_fingerprint(match.group("ret"), match.group("params"))
    return exports


def compare_ffi_rust_to_header(root: Path | None = None) -> list[str]:
    """Return errors when Rust ``extern "C"`` exports disagree with ``kms.h``."""
    root = root or repo_root()
    header_path = root / "packages/kms-c/include/kms.h"
    if not header_path.is_file():
        return [f"missing {header_path}"]
    rust = extract_rust_ffi_functions(root)
    header = extract_c_header_functions(header_path.read_text())
    errors: list[str] = []
    for name in sorted(set(rust) - set(header)):
        errors.append(f"Rust extern \"C\" fn {name} missing from packages/kms-c/include/kms.h")
    for name in sorted(set(header) - set(rust)):
        errors.append(f"packages/kms-c/include/kms.h declares {name} with no Rust extern \"C\" export")
    for name in sorted(set(rust) & set(header)):
        if "#[cfg" in rust[name]:
            errors.append(
                f"Rust extern \"C\" fn {name} is cfg-gated; C ABI exports must match "
                f"kms.h unconditionally ({rust[name]})"
            )
            continue
        if rust[name] != header[name]:
            errors.append(
                f"FFI type mismatch for {name}: rust={rust[name]} header={header[name]}"
            )
    return errors


_RUST_REPR_C_STRUCT_RE = re.compile(
    r"^\s*pub\s+struct\s+(Kms[A-Za-z0-9_]+)\s*\{"
)
_RUST_PUB_TYPE_ALIAS_RE = re.compile(
    r"^\s*pub\s+type\s+(Kms[A-Za-z0-9_]+)\s*=\s*(.+?)\s*;\s*$"
)
_RUST_STRUCT_FIELD_RE = re.compile(
    r"^\s*pub\s+([A-Za-z_]\w*)\s*:\s*(.+?)\s*,?\s*$"
)
_C_TYPEDEF_STRUCT_RE = re.compile(
    r"typedef\s+struct\s*\{(?P<body>.*?)\}\s*(?P<name>Kms[A-Za-z0-9_]+)\s*;",
    re.DOTALL,
)
_C_STRUCT_FIELD_RE = re.compile(
    r"^(?P<type>.+?)\s+(?P<name>[A-Za-z_]\w*)(?P<array>(?:\s*\[\d+\])+)?\s*;\s*$"
)


def _canonical_layout_type(typ: str) -> str:
    """Normalize Rust/C field types for ABI layout comparison."""
    typ = _normalize_ws(typ)
    rust_arr = re.match(r"^\[(.+?);\s*(\d+)\]$", typ)
    if rust_arr:
        return f"{_canonical_layout_type(rust_arr.group(1))}[{rust_arr.group(2)}]"
    c_arr = re.match(r"^(.+?)((?:\[\d+\])+)$", typ)
    if c_arr and not typ.startswith("["):
        return f"{_canonical_layout_type(c_arr.group(1))}{c_arr.group(2)}"
    if typ in _C_FFI_TYPE_ALIASES:
        return _C_FFI_TYPE_ALIASES[typ]
    if typ in _RUST_FFI_TYPE_ALIASES:
        return _RUST_FFI_TYPE_ALIASES[typ]
    return typ.split("::")[-1]


def _layout_fingerprint(kind: str, name: str, fields: list[tuple[str, str]]) -> str:
    if kind == "alias":
        return f"type {name} = {fields[0][1]}"
    body = "; ".join(f"{fname}: {ftype}" for fname, ftype in fields)
    return f"struct {name} {{ {body} }}"


def _has_preceding_repr_c(lines: list[str], start: int) -> bool:
    i = start - 1
    while i >= 0:
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("//"):
            i -= 1
            continue
        if stripped.startswith("#["):
            attr_parts = [stripped]
            k = i + 1
            while not _attr_is_complete(" ".join(attr_parts)) and k < start:
                nxt = lines[k].strip()
                if nxt:
                    attr_parts.append(nxt)
                k += 1
            attr = _normalize_ws(" ".join(attr_parts))
            if re.match(r"^#\[repr\s*\(\s*C\s*\)\]", attr):
                return True
            i -= 1
            continue
        break
    return False


def extract_rust_ffi_layouts(root: Path | None = None) -> dict[str, str]:
    """Map exported ``#[repr(C)]`` / ABI type aliases in ``crates/ffi`` to layouts."""
    root = root or repo_root()
    layouts: dict[str, str] = {}
    for path in sorted((root / "crates/ffi/src").rglob("*.rs")):
        lines = path.read_text().splitlines()
        for i, line in enumerate(lines):
            alias = _RUST_PUB_TYPE_ALIAS_RE.match(line)
            if alias:
                name = alias.group(1)
                layouts[name] = _layout_fingerprint(
                    "alias", name, [("", _canonical_layout_type(alias.group(2)))]
                )
                continue
            struct = _RUST_REPR_C_STRUCT_RE.match(line)
            if not struct or not _has_preceding_repr_c(lines, i):
                continue
            name = struct.group(1)
            fields: list[tuple[str, str]] = []
            depth = _brace_delta(line)
            for j in range(i + 1, len(lines)):
                depth += _brace_delta(lines[j])
                if depth <= 0:
                    break
                stripped = lines[j].strip()
                if not stripped or stripped.startswith("//") or stripped.startswith("#"):
                    continue
                field = _RUST_STRUCT_FIELD_RE.match(lines[j])
                if not field:
                    continue
                fields.append(
                    (field.group(1), _canonical_layout_type(field.group(2).rstrip(",")))
                )
            layouts[name] = _layout_fingerprint("struct", name, fields)
    return layouts


def extract_c_header_layouts(header_text: str) -> dict[str, str]:
    """Map ``typedef struct`` / scalar typedefs named ``Kms*`` to layout fingerprints."""
    layouts: dict[str, str] = {}
    for match in _C_TYPEDEF_STRUCT_RE.finditer(header_text):
        name = match.group("name")
        fields: list[tuple[str, str]] = []
        for raw in match.group("body").splitlines():
            line = raw.strip()
            if not line or line.startswith("/*") or line.startswith("*") or line.startswith("//"):
                continue
            field = _C_STRUCT_FIELD_RE.match(line)
            if not field:
                continue
            typ = field.group("type").strip()
            array = field.group("array") or ""
            fields.append((field.group("name"), _canonical_layout_type(f"{typ}{array}")))
        layouts[name] = _layout_fingerprint("struct", name, fields)
    for match in _C_SCALAR_TYPEDEF_RE.finditer(header_text):
        base, name = match.group(1), match.group(2)
        if not name.startswith("Kms"):
            continue
        layouts[name] = _layout_fingerprint(
            "alias", name, [("", _canonical_layout_type(base))]
        )
    return layouts


def compare_ffi_layouts(root: Path | None = None) -> list[str]:
    """Return errors when Rust ``repr(C)`` layouts disagree with ``kms.h`` typedefs."""
    root = root or repo_root()
    header_path = root / "packages/kms-c/include/kms.h"
    if not header_path.is_file():
        return [f"missing {header_path}"]
    rust = extract_rust_ffi_layouts(root)
    header = extract_c_header_layouts(header_path.read_text())
    errors: list[str] = []
    for name in sorted(set(rust) - set(header)):
        errors.append(
            f"Rust FFI type {name} missing from packages/kms-c/include/kms.h"
        )
    for name in sorted(set(header) - set(rust)):
        errors.append(
            f"packages/kms-c/include/kms.h typedef {name} has no Rust FFI layout"
        )
    for name in sorted(set(rust) & set(header)):
        if rust[name] != header[name]:
            errors.append(
                f"FFI layout mismatch for {name}: rust={rust[name]} header={header[name]}"
            )
    return errors


_RUST_FFI_CONST_RE = re.compile(
    r"(?:pub\s+)?const\s+(?P<name>ABI_MAJOR|ABI_MINOR|KMS_OK|KMS_ERR_[A-Z0-9_]+)\s*:\s*"
    r"[^=]*=\s*(?P<value>-?\d+)\s*;"
)
_C_FFI_DEFINE_RE = re.compile(
    r"#define\s+(?P<name>KMS_ABI_VERSION_MAJOR|KMS_ABI_VERSION_MINOR|KMS_OK|KMS_ERR_[A-Z0-9_]+)\s+"
    r"(?P<value>-?\d+)\b"
)
_RUST_FFI_CONST_TO_C = {
    "ABI_MAJOR": "KMS_ABI_VERSION_MAJOR",
    "ABI_MINOR": "KMS_ABI_VERSION_MINOR",
}


def extract_rust_ffi_constants(root: Path | None = None) -> dict[str, str]:
    """Map canonical C macro names to decimal values declared in ``crates/ffi``."""
    root = root or repo_root()
    constants: dict[str, str] = {}
    for path in sorted((root / "crates/ffi/src").rglob("*.rs")):
        for match in _RUST_FFI_CONST_RE.finditer(path.read_text()):
            rust_name = match.group("name")
            c_name = _RUST_FFI_CONST_TO_C.get(rust_name, rust_name)
            constants[c_name] = match.group("value")
    return constants


def extract_c_header_constants(header_text: str) -> dict[str, str]:
    """Map ``#define KMS_*`` numeric macros from ``kms.h``."""
    return {
        match.group("name"): match.group("value")
        for match in _C_FFI_DEFINE_RE.finditer(header_text)
    }


def compare_ffi_constants(root: Path | None = None) -> list[str]:
    """Return errors when Rust FFI constants disagree with ``kms.h`` macros."""
    root = root or repo_root()
    header_path = root / "packages/kms-c/include/kms.h"
    if not header_path.is_file():
        return [f"missing {header_path}"]
    rust = extract_rust_ffi_constants(root)
    header = extract_c_header_constants(header_path.read_text())
    errors: list[str] = []
    for name in sorted(set(rust) - set(header)):
        errors.append(
            f"Rust FFI constant {name}={rust[name]} missing from packages/kms-c/include/kms.h"
        )
    for name in sorted(set(header) - set(rust)):
        errors.append(
            f"packages/kms-c/include/kms.h macro {name}={header[name]} has no Rust FFI constant"
        )
    for name in sorted(set(rust) & set(header)):
        if rust[name] != header[name]:
            errors.append(
                f"FFI constant mismatch for {name}: rust={rust[name]} header={header[name]}"
            )
    return errors


_DART_STRUCT_RE = re.compile(
    r"final\s+class\s+(Kms[A-Za-z0-9_]+)\s+extends\s+Struct\s*\{(.*?)\n\}",
    re.DOTALL,
)
_DART_ARRAY_ATTR_RE = re.compile(r"^@Array\((\d+)\)\s*$")
_DART_NATIVE_ATTR_RE = re.compile(r"^@([A-Za-z_]\w*)\s*\(\s*\)\s*$")
_DART_EXTERNAL_FIELD_RE = re.compile(
    r"^external\s+(.+?)\s+([A-Za-z_]\w*)\s*;\s*$"
)
_DART_NATIVE_LAYOUT_ALIASES = {
    "Int32": "i32",
    "Uint32": "u32",
    "Uint64": "u64",
    "Int64": "i64",
    "Uint8": "u8",
}


def _camel_to_snake(name: str) -> str:
    step = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step).lower()


def _canonical_dart_layout_type(typ: str, array_len: int | None = None) -> str:
    typ = _normalize_ws(typ)
    arr = re.match(r"^Array\s*<\s*(.+)\s*>$", typ)
    if arr:
        inner = _DART_NATIVE_LAYOUT_ALIASES.get(arr.group(1).strip(), arr.group(1).strip())
        if array_len is None:
            return f"{inner}[]"
        return f"{inner}[{array_len}]"
    if array_len is not None:
        return f"{_canonical_dart_layout_type(typ)}[{array_len}]"
    return _DART_NATIVE_LAYOUT_ALIASES.get(typ, typ)


def extract_dart_ffi_layouts(types_text: str) -> dict[str, str]:
    """Map Dart ``final class Kms* extends Struct`` layouts to fingerprints."""
    layouts: dict[str, str] = {}
    for match in _DART_STRUCT_RE.finditer(types_text):
        name = match.group(1)
        fields: list[tuple[str, str]] = []
        pending_array: int | None = None
        pending_native: str | None = None
        for raw in match.group(2).splitlines():
            stripped = raw.strip()
            if not stripped or stripped.startswith("//"):
                continue
            array_attr = _DART_ARRAY_ATTR_RE.match(stripped)
            if array_attr:
                pending_array = int(array_attr.group(1))
                continue
            native_attr = _DART_NATIVE_ATTR_RE.match(stripped)
            if native_attr:
                pending_native = _DART_NATIVE_LAYOUT_ALIASES.get(
                    native_attr.group(1), native_attr.group(1)
                )
                continue
            field = _DART_EXTERNAL_FIELD_RE.match(stripped)
            if not field:
                pending_array = None
                pending_native = None
                continue
            field_name = _camel_to_snake(field.group(2))
            if pending_native is not None:
                field_type = pending_native
                if pending_array is not None:
                    field_type = f"{field_type}[{pending_array}]"
            else:
                field_type = _canonical_dart_layout_type(field.group(1), pending_array)
            fields.append((field_name, field_type))
            pending_array = None
            pending_native = None
        layouts[name] = _layout_fingerprint("struct", name, fields)
    return layouts


def compare_ffi_dart_layouts(root: Path | None = None) -> list[str]:
    """Return errors when Dart ``Struct`` layouts disagree with ``kms.h`` typedefs."""
    root = root or repo_root()
    header_path = root / "packages/kms-c/include/kms.h"
    dart_path = root / "packages/kms-dart/lib/src/ffi/types.dart"
    if not header_path.is_file():
        return [f"missing {header_path}"]
    if not dart_path.is_file():
        return [f"missing {dart_path}"]
    header = {
        name: fp
        for name, fp in extract_c_header_layouts(header_path.read_text()).items()
        if fp.startswith("struct ")
    }
    dart = extract_dart_ffi_layouts(dart_path.read_text())
    errors: list[str] = []
    for name in sorted(set(header) - set(dart)):
        errors.append(
            f"packages/kms-dart Struct missing kms.h typedef {name}"
        )
    for name in sorted(set(dart) - set(header)):
        errors.append(
            f"packages/kms-dart Struct {name} has no packages/kms-c/include/kms.h typedef"
        )
    for name in sorted(set(header) & set(dart)):
        if header[name] != dart[name]:
            errors.append(
                f"Dart FFI layout mismatch for {name}: dart={dart[name]} header={header[name]}"
            )
    return errors


_DART_TYPEDEF_RE = re.compile(
    r"typedef\s+(\w+)\s*=\s*(.+?)\s*Function\s*\((.*?)\);",
    re.DOTALL,
)
_DART_LOOKUP_RE = re.compile(
    r"lookupFunction<\s*(\w+)\s*,\s*(\w+)\s*>\s*\(\s*'(kms_[^']+)'\s*\)",
    re.DOTALL,
)
_C_SCALAR_TYPEDEF_RE = re.compile(r"typedef\s+(\w+)\s+(\w+)\s*;")
_DART_FFI_TYPE_ALIASES = {
    "Int32": "i32",
    "Uint32": "u32",
    "Uint64": "u64",
    "Int64": "i64",
    "Size": "usize",
    "Uint8": "u8",
    "Void": "void",
}


def _canonical_dart_ffi_type(typ: str) -> str:
    typ = _normalize_ws(typ)
    match = re.match(r"^Pointer\s*<\s*(.+)\s*>$", typ)
    if match:
        inner = match.group(1).strip()
        if inner == "Utf8":
            return "*char"
        return f"*{_canonical_dart_ffi_type(inner)}"
    return _DART_FFI_TYPE_ALIASES.get(typ, typ)


def _dart_param_canonical_type(param: str) -> str:
    """Strip a Dart param name and canonicalize its FFI type."""
    param = _normalize_ws(param)
    match = re.match(r"^(.*\S)\s+([A-Za-z_]\w*)$", param)
    if match:
        return _canonical_dart_ffi_type(match.group(1))
    return _canonical_dart_ffi_type(param)


def _soften_ffi_fingerprint(fingerprint: str) -> str:
    """Collapse ``*const``/``*mut`` to ``*`` for Dart comparisons."""
    return re.sub(r"\*(?:const|mut) ", "*", fingerprint)


def _c_scalar_typedef_aliases(header_text: str) -> dict[str, str]:
    """Map ``typedef uint64_t KmsAccountHandle;``-style aliases to canonical types."""
    aliases: dict[str, str] = {}
    for match in _C_SCALAR_TYPEDEF_RE.finditer(header_text):
        base, name = match.group(1), match.group(2)
        canon = _C_FFI_TYPE_ALIASES.get(base)
        if canon:
            aliases[name] = canon
    return aliases


def _apply_ffi_type_aliases(fingerprint: str, aliases: dict[str, str]) -> str:
    """Rewrite type tokens in ``ret (t1, t2, ...)`` using scalar typedef aliases."""
    if not aliases:
        return fingerprint
    open_idx = fingerprint.find("(")
    close_idx = fingerprint.rfind(")")
    if open_idx < 0 or close_idx < open_idx:
        return fingerprint

    def rewrite(token: str) -> str:
        token = token.strip()
        if token.startswith("*"):
            inner = token[1:]
            return f"*{aliases.get(inner, inner)}"
        return aliases.get(token, token)

    ret = rewrite(fingerprint[:open_idx].strip())
    params = [
        rewrite(param)
        for param in _split_top_level_params(fingerprint[open_idx + 1 : close_idx])
        if param.strip()
    ]
    return f"{ret} ({', '.join(params)})"


def _dart_abi_fingerprint(fingerprint: str) -> str:
    """Normalize Dart/C buffer pointer spellings for ABI equality checks."""
    # Dart uses ``Pointer<Uint8>`` for many C ``char*`` writable buffers.
    return re.sub(r"\*(?:char|u8)\b", "*byte", fingerprint)


def _dart_ffi_type_fingerprint(ret: str, params: str) -> str:
    ret_norm = _canonical_dart_ffi_type(ret.strip())
    param_types = [
        _dart_param_canonical_type(param)
        for param in _split_top_level_params(params)
        if param.strip()
    ]
    return f"{ret_norm} ({', '.join(param_types)})"


def extract_dart_ffi_functions(bindings_text: str) -> dict[str, str]:
    """Map Dart ``lookupFunction('kms_...')`` bindings to type fingerprints."""
    typedefs: dict[str, str] = {}
    for match in _DART_TYPEDEF_RE.finditer(bindings_text):
        name, ret, params = match.group(1), match.group(2), match.group(3)
        if not name.endswith("C"):
            continue
        typedefs[name] = _dart_ffi_type_fingerprint(ret, params)

    exports: dict[str, str] = {}
    for match in _DART_LOOKUP_RE.finditer(bindings_text):
        c_typedef, _dart_typedef, symbol = match.group(1), match.group(2), match.group(3)
        fingerprint = typedefs.get(c_typedef)
        if fingerprint is None:
            continue
        exports[symbol] = fingerprint
    return exports


def compare_ffi_dart_to_header(root: Path | None = None) -> list[str]:
    """Return errors when Dart FFI bindings disagree with ``kms.h``."""
    root = root or repo_root()
    header_path = root / "packages/kms-c/include/kms.h"
    dart_path = root / "packages/kms-dart/lib/src/ffi/bindings.dart"
    if not header_path.is_file():
        return [f"missing {header_path}"]
    if not dart_path.is_file():
        return [f"missing {dart_path}"]
    header_text = header_path.read_text()
    aliases = _c_scalar_typedef_aliases(header_text)
    header = {
        name: _dart_abi_fingerprint(
            _apply_ffi_type_aliases(_soften_ffi_fingerprint(fp), aliases)
        )
        for name, fp in extract_c_header_functions(header_text).items()
    }
    l1_path = dart_path.with_name("l1_bindings.dart")
    if not l1_path.is_file():
        return [f"missing {l1_path}"]
    bindings = dart_path.read_text() + "\n" + l1_path.read_text()
    dart = {
        name: _dart_abi_fingerprint(_apply_ffi_type_aliases(fp, aliases))
        for name, fp in extract_dart_ffi_functions(bindings).items()
    }
    errors: list[str] = []
    for name in sorted(set(header) - set(dart)):
        errors.append(
            f"packages/kms-dart bindings missing kms.h export {name}"
        )
    for name in sorted(set(dart) - set(header)):
        errors.append(
            f"packages/kms-dart binds {name} with no packages/kms-c/include/kms.h declaration"
        )
    for name in sorted(set(header) & set(dart)):
        if header[name] != dart[name]:
            errors.append(
                f"Dart FFI type mismatch for {name}: dart={dart[name]} header={header[name]}"
            )
    return errors


def compare_ffi_surfaces(root: Path | None = None) -> list[str]:
    """Return combined Rust/Dart/JVM vs ``kms.h`` FFI freeze errors."""
    return (
        compare_ffi_rust_to_header(root)
        + compare_ffi_layouts(root)
        + compare_ffi_constants(root)
        + compare_ffi_dart_layouts(root)
        + compare_ffi_dart_to_header(root)
        + compare_ffi_jvm_natives(root)
    )


_JAVA_NATIVE_RE = re.compile(
    r"^\s*public\s+static\s+native\s+(.+?)\s+(\w+)\s*\((.*?)\)\s*;",
    re.MULTILINE,
)
_JNI_EXPORT_START_RE = re.compile(
    r"JNIEXPORT\s+(\w+)\s+JNICALL\s+(Java_io_krustykms_KmsNative_(\w+))\s*\("
)
_JAVA_TO_JNI_TYPES = {
    "void": "void",
    "int": "jint",
    "long": "jlong",
    "boolean": "jboolean",
    "float": "jfloat",
    "double": "jdouble",
    "String": "jstring",
    "byte[]": "jbyteArray",
    "int[]": "jintArray",
    "long[]": "jlongArray",
    "boolean[]": "jbooleanArray",
    "byte[][]": "jobjectArray",
    "Object": "jobject",
}


def _java_type_to_jni(java_type: str) -> str:
    cleaned = re.sub(r"\s+", "", java_type.strip())
    return _JAVA_TO_JNI_TYPES.get(cleaned, cleaned)


def extract_java_native_methods(text: str) -> dict[str, str]:
    """Map Java native method name -> ``ret name(arg, ...)`` JNI-normalized fingerprint."""
    out: dict[str, str] = {}
    for match in _JAVA_NATIVE_RE.finditer(text):
        ret, name, args = match.group(1), match.group(2), match.group(3).strip()
        params: list[str] = []
        if args:
            for part in args.split(","):
                part = part.strip()
                if not part:
                    continue
                # ``Type name`` or just ``Type`` — drop the parameter identifier.
                tokens = part.rsplit(None, 1)
                type_text = tokens[0] if len(tokens) == 2 else part
                params.append(_java_type_to_jni(type_text))
        out[name] = _normalize_ws(
            f"{_java_type_to_jni(ret)} {name}({', '.join(params)})"
        )
    return out


def extract_jni_native_methods(text: str) -> dict[str, str]:
    """Map JNI ``Java_io_krustykms_KmsNative_*`` method name -> fingerprint."""
    lines = text.splitlines()
    out: dict[str, str] = {}
    for i, line in enumerate(lines):
        match = _JNI_EXPORT_START_RE.search(line)
        if not match:
            continue
        ret, _full, name = match.group(1), match.group(2), match.group(3)
        # Collect parameter list starting at this line's ``(``.
        buf = line[match.end() - 1 :]  # starts with '('
        j = i
        while _paren_depth(buf) > 0 and j + 1 < len(lines):
            j += 1
            buf += " " + lines[j].strip()
        inner = buf[buf.find("(") + 1 : buf.rfind(")")]
        params: list[str] = []
        depth = 0
        current: list[str] = []
        for ch in inner:
            if ch == "<":
                depth += 1
            elif ch == ">":
                depth -= 1
            if ch == "," and depth == 0:
                token = "".join(current).strip()
                if token:
                    params.append(token)
                current = []
                continue
            current.append(ch)
        token = "".join(current).strip()
        if token:
            params.append(token)
        # Drop JNIEnv*/jclass receiver args for static natives.
        filtered: list[str] = []
        for param in params:
            cleaned = re.sub(r"\s+", " ", param).strip()
            if cleaned.startswith("JNIEnv"):
                continue
            if cleaned.startswith("jclass"):
                continue
            # Keep only the JNI type token (first word / array type).
            type_token = cleaned.split()[0].rstrip(",")
            filtered.append(type_token)
        out[name] = _normalize_ws(f"{ret} {name}({', '.join(filtered)})")
    return out


def compare_ffi_jvm_natives(root: Path | None = None) -> list[str]:
    """Return errors when ``KmsNative.java`` disagrees with ``kms_jni.c`` exports."""
    root = root or repo_root()
    java_path = root / "packages/kms-jvm/src/main/java/io/krustykms/KmsNative.java"
    jni_path = root / "packages/kms-jvm/src/main/c/kms_jni.c"
    if not java_path.is_file():
        return [f"missing {java_path}"]
    if not jni_path.is_file():
        return [f"missing {jni_path}"]
    java = extract_java_native_methods(java_path.read_text())
    l1_path = jni_path.with_name("kms_jni_l1.h")
    if not l1_path.is_file():
        return [f"missing {l1_path}"]
    bridge = jni_path.read_text()
    if '#include "kms_jni_l1.h"' not in bridge.splitlines():
        return ["kms_jni.c must include the L1 JNI bridge"]
    jni = extract_jni_native_methods(bridge + "\n" + l1_path.read_text())
    errors: list[str] = []
    for name in sorted(set(java) - set(jni)):
        errors.append(
            f"kms_jni.c missing JNI export for KmsNative.{name}"
        )
    for name in sorted(set(jni) - set(java)):
        errors.append(
            f"kms_jni.c exports Java_io_krustykms_KmsNative_{name} with no KmsNative.java native"
        )
    for name in sorted(set(java) & set(jni)):
        if java[name] != jni[name]:
            errors.append(
                f"JVM/JNI signature mismatch for {name}: java={java[name]} jni={jni[name]}"
            )
    return errors


_KRUSTY_NAME = r"krusty-kms(?:-[a-z0-9-]+)?"
_KRUSTY_NAME_RE = re.compile(rf"^{_KRUSTY_NAME}$")
_KRUSTY_PACKAGE = re.compile(rf"""package\s*=\s*["']({_KRUSTY_NAME})["']""")
_TOML_KEY = r'(?:[A-Za-z0-9_.-]+|"[^"]+"|\'[^\']+\')'
_TOML_KEY_NO_DOT = r'(?:[A-Za-z0-9_-]+|"[^"]+"|\'[^\']+\')'
_DEP_KEY = re.compile(rf"^({_TOML_KEY})\s*=")
_DEP_DOTTED_FIELD_RE = re.compile(
    rf"^({_TOML_KEY_NO_DOT})\.([A-Za-z0-9_-]+)\s*="
)
_DEP_KNOWN_FIELDS = frozenset(
    {
        "branch",
        "default-features",
        "features",
        "git",
        "optional",
        "package",
        "path",
        "registry",
        "rename",
        "rev",
        "tag",
        "version",
        "workspace",
    }
)
_DEP_WS_INLINE = re.compile(rf"^({_TOML_KEY_NO_DOT})\.workspace\s*=\s*true\b")
_DEP_TABLE = re.compile(rf"^\[(?:.*\.)?dependencies\.({_TOML_KEY_NO_DOT})\]")
_WS_DEP_TABLE = re.compile(rf"^\[workspace\.dependencies\.({_TOML_KEY})\]")
_WS_TRUE = re.compile(r"\bworkspace\s*=\s*true\b")
_ENTRY_SEP = "\x1e"


def _unquote_toml_key(key: str) -> str:
    if len(key) >= 2 and key[0] == key[-1] and key[0] in "\"'":
        return key[1:-1]
    return key


def _is_krusty_dependency_section(header: str) -> bool:
    return (
        header == "[dependencies]"
        or header.startswith("[dependencies.")
        or ".dependencies]" in header
        or re.match(r"^\[target\..+\.dependencies\]$", header) is not None
    )


def _workspace_dep_package_name(key: str, body: str) -> str:
    pkg = _KRUSTY_PACKAGE.search(body)
    if pkg:
        return pkg.group(1)
    return key


def parse_workspace_dependencies(cargo_text: str) -> dict[str, str]:
    """Map ``[workspace.dependencies]`` keys to resolved crate package names."""
    mapping: dict[str, str] = {}
    sections = re.split(r"\n(?=\[)", cargo_text)
    for section in sections:
        if not section.strip():
            continue
        header = section.split("\n", 1)[0].strip()
        body = section.split("\n", 1)[1] if "\n" in section else ""
        if header == "[workspace.dependencies]":
            inline_lines = [
                line.strip()
                for line in section.splitlines()[1:]
                if line.strip() and not line.strip().startswith("#")
            ]
            for name, body in _group_inline_dep_lines(inline_lines):
                mapping[name] = _workspace_dep_package_name(name, body)
            continue
        table = _WS_DEP_TABLE.match(header)
        if table:
            key = _unquote_toml_key(table.group(1))
            mapping[key] = _workspace_dep_package_name(key, body)
    return mapping


def _uses_workspace(body: str) -> bool:
    return bool(_WS_TRUE.search(body))


def _group_inline_dep_lines(lines: list[str]) -> list[tuple[str, str]]:
    """Group dotted fields and multiline inline dependency tables into entries."""
    pending: dict[str, list[str]] = {}
    entries: list[tuple[str, str]] = []
    i = 0

    def flush() -> None:
        for name in sorted(pending):
            entries.append((name, "\n".join(pending[name])))
        pending.clear()

    while i < len(lines):
        stripped = lines[i]
        dotted = _DEP_DOTTED_FIELD_RE.match(stripped)
        if dotted:
            name, field = _unquote_toml_key(dotted.group(1)), dotted.group(2)
            if field in _DEP_KNOWN_FIELDS:
                _, _, value = stripped.partition("=")
                value = value.strip()
                field_lines = [f"{field} = {value}"]
                bracket_depth = value.count("[") - value.count("]")
                brace_depth = value.count("{") - value.count("}")
                i += 1
                while (bracket_depth > 0 or brace_depth > 0) and i < len(lines):
                    cont = lines[i]
                    field_lines.append(cont)
                    bracket_depth += cont.count("[") - cont.count("]")
                    brace_depth += cont.count("{") - cont.count("}")
                    i += 1
                pending.setdefault(name, []).append("\n".join(field_lines))
                continue
        key_match = _DEP_KEY.match(stripped)
        if not key_match:
            i += 1
            continue
        key = _unquote_toml_key(key_match.group(1))
        if "." in key:
            i += 1
            continue
        flush()
        parts = [stripped]
        brace_depth = stripped.count("{") - stripped.count("}")
        i += 1
        while brace_depth > 0 and i < len(lines):
            parts.append(lines[i])
            brace_depth += lines[i].count("{") - lines[i].count("}")
            i += 1
        entries.append((key, "\n".join(parts)))
    flush()
    return entries


def _normalize_dep_body(body: str) -> str:
    lines: list[str] = []
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(stripped)
    return _ENTRY_SEP.join(lines)


def _format_dep_entry(name: str, body: str) -> str:
    norm = _normalize_dep_body(body)
    return f"{name}{_ENTRY_SEP}{norm}" if norm else name


def _group_feature_lines(lines: list[str]) -> list[tuple[str, str]]:
    """Group ``[features]`` assignments, including multiline arrays."""
    entries: list[tuple[str, str]] = []
    i = 0
    while i < len(lines):
        stripped = lines[i]
        key_match = _DEP_KEY.match(stripped)
        if not key_match:
            i += 1
            continue
        name = _unquote_toml_key(key_match.group(1))
        if "." in name:
            i += 1
            continue
        parts = [stripped]
        depth = stripped.count("[") - stripped.count("]")
        i += 1
        while depth > 0 and i < len(lines):
            parts.append(lines[i])
            depth += lines[i].count("[") - lines[i].count("]")
            i += 1
        entries.append((name, "\n".join(parts)))
    return entries


def _mask_version(value: object) -> object:
    if isinstance(value, str):
        return "*"
    if isinstance(value, dict) and isinstance(value.get("version"), str):
        return {**value, "version": "*"}
    return value


def mask_dep_versions(entry: str) -> str:
    """Replace version requirements in a dependency entry with ``"*"``.

    The entry body is parsed as TOML, so quoted keys, either string style and
    comments are handled and no other value is touched. Two masked entries are
    equal when the dependencies differ only in their version requirements
    (Dependabot's bumps). Feature entries, and bodies that do not parse, are
    returned unchanged, which keeps the comparison strict.
    """
    import tomllib  # Python 3.11+; only the Dependabot path needs it.

    name, sep, body = entry.partition(_ENTRY_SEP)
    if not sep or name.startswith("[features]"):
        return entry
    try:
        parsed = tomllib.loads(body.replace(_ENTRY_SEP, "\n"))
    except tomllib.TOMLDecodeError:
        return entry
    if (
        not name.startswith("[")
        and list(parsed) == [name]
        and name not in _DEP_KNOWN_FIELDS
    ):
        # `name = "1"` or `name = { version = "1", ... }`.
        masked: object = {name: _mask_version(parsed[name])}
    else:
        # Field table: a `[dependencies.name]` header body, or dotted
        # `name.field = ...` lines, which arrive without the `name.` prefix.
        # Only its `version` field is masked.
        masked = _mask_version(parsed)
    try:
        return name + sep + json.dumps(masked, sort_keys=True)
    except TypeError:  # TOML dates and times are not JSON values.
        return entry


def production_dep_entries(cargo_text: str) -> list[str]:
    """Sorted atomic production dependency/feature records for manifest diffing."""
    entries: list[str] = []
    for section in re.split(r"\n(?=\[)", cargo_text):
        if not section.strip():
            continue
        header = section.split("\n", 1)[0].strip()
        if "dev-dependencies" in header or "build-dependencies" in header:
            continue
        if header == "[features]":
            inline_lines = [
                line.strip()
                for line in section.splitlines()[1:]
                if line.strip() and not line.strip().startswith("#")
            ]
            for name, body in _group_feature_lines(inline_lines):
                entries.append(_format_dep_entry(f"[features].{name}", body))
            continue
        table = _DEP_TABLE.match(header)
        if table:
            body = section.split("\n", 1)[1] if "\n" in section else ""
            norm = _normalize_dep_body(body)
            entries.append(f"{header}{_ENTRY_SEP}{norm}" if norm else header)
            continue
        if not _is_krusty_dependency_section(header):
            continue
        inline_lines = [
            line.strip()
            for line in section.splitlines()[1:]
            if line.strip() and not line.strip().startswith("#")
        ]
        for name, body in _group_inline_dep_lines(inline_lines):
            entries.append(_format_dep_entry(name, body))
    return sorted(entries)


def workspace_dep_entries(cargo_text: str) -> list[str]:
    """Sorted atomic workspace dependency records for manifest diffing."""
    entries: list[str] = []
    for section in re.split(r"\n(?=\[)", cargo_text):
        if not section.strip():
            continue
        header = section.split("\n", 1)[0].strip()
        if header == "[workspace.dependencies]":
            inline_lines = [
                line.strip()
                for line in section.splitlines()[1:]
                if line.strip() and not line.strip().startswith("#")
            ]
            for name, body in _group_inline_dep_lines(inline_lines):
                entries.append(_format_dep_entry(name, body))
            continue
        table = _WS_DEP_TABLE.match(header)
        if table:
            body = section.split("\n", 1)[1] if "\n" in section else ""
            norm = _normalize_dep_body(body)
            entries.append(f"{header}{_ENTRY_SEP}{norm}" if norm else header)
    return entries


def _add_krusty_dep_from_entry(
    deps: set[str],
    name: str,
    body: str,
    workspace_deps: dict[str, str],
) -> None:
    pkg = _KRUSTY_PACKAGE.search(body)
    if pkg and _KRUSTY_NAME_RE.match(pkg.group(1)):
        deps.add(pkg.group(1))
        return

    resolved = name
    if _uses_workspace(body) or _DEP_WS_INLINE.match(body):
        resolved = workspace_deps.get(name, name)

    if _KRUSTY_NAME_RE.match(resolved):
        deps.add(resolved)


def krusty_deps_from_cargo_toml(
    text: str,
    workspace_deps: dict[str, str] | None = None,
) -> set[str]:
    """Collect krusty-* deps from [dependencies] / target.*.dependencies (not dev/build)."""
    if workspace_deps is None:
        root_cargo = repo_root() / "Cargo.toml"
        workspace_deps = (
            parse_workspace_dependencies(root_cargo.read_text())
            if root_cargo.is_file()
            else {}
        )

    deps: set[str] = set()
    sections = re.split(r"\n(?=\[)", text)
    for section in sections:
        header = section.split("\n", 1)[0].strip()
        if "dev-dependencies" in header or "build-dependencies" in header:
            continue
        table = _DEP_TABLE.match(header)
        if table:
            body = section.split("\n", 1)[1] if "\n" in section else ""
            _add_krusty_dep_from_entry(
                deps, _unquote_toml_key(table.group(1)), body, workspace_deps
            )
            continue
        if not _is_krusty_dependency_section(header):
            continue
        inline_lines = [
            line.strip()
            for line in section.splitlines()[1:]
            if line.strip() and not line.strip().startswith("#")
        ]
        for name, body in _group_inline_dep_lines(inline_lines):
            _add_krusty_dep_from_entry(deps, name, body, workspace_deps)
    return deps


def _assert_wasm_param_attrs_stay_in_their_signature() -> None:
    import tempfile

    source = """
#[wasm_bindgen(js_name = "first")]
pub fn first(
    #[wasm_bindgen(unchecked_param_type = "number[]")] values: JsValue,
) -> u8 {
    0
}

#[wasm_bindgen(js_name = "one")]
pub fn one(
    #[wasm_bindgen(
        unchecked_param_type = "number[]"
    )]
    values: JsValue,
) -> u8 {
    0
}

#[wasm_bindgen(js_name = "two")]
pub fn two(
    #[wasm_bindgen(
        unchecked_param_type = "number"
    )]
    a: JsValue,
    #[wasm_bindgen(
        unchecked_param_type = "string"
    )] b: JsString,
) -> u8 {
    0
}

#[wasm_bindgen(js_name = "quoted")]
pub fn quoted(
    #[wasm_bindgen(
        unchecked_param_type = "a)]b",
        param_description = "[x] (y"
    )]
    mut text: JsValue,
) -> u8 {
    0
}

#[wasm_bindgen(
    js_name = "mixed",
    unchecked_return_type = "string[]"
)]
pub fn mixed(
    #[wasm_bindgen(unchecked_param_type = "number")] n: JsValue,
    plain: u8,
) -> js_sys::Array {
    js_sys::Array::new()
}

#[wasm_bindgen(js_name = "last")]
pub fn last(value: u8) -> u8 {
    value
}
""".lstrip()
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "crates/wasm/src"
        src.mkdir(parents=True)
        (src / "x.rs").write_text(source)
        exports = extract_wasm_exports(Path(tmp))
    prefix = "crates/wasm/src/x.rs: "
    assert exports == [
        prefix + "wasm_bindgen(js_name=first) | pub fn first("
        '#[wasm_bindgen(unchecked_param_type = "number[]")] values: JsValue) -> u8',
        prefix + "wasm_bindgen(js_name=one) | pub fn one("
        '#[wasm_bindgen(unchecked_param_type = "number[]")] values: JsValue) -> u8',
        prefix + "wasm_bindgen(js_name=two) | pub fn two("
        '#[wasm_bindgen(unchecked_param_type = "number")] a: JsValue, '
        '#[wasm_bindgen(unchecked_param_type = "string")] b: JsString) -> u8',
        prefix + "wasm_bindgen(js_name=quoted) | pub fn quoted("
        '#[wasm_bindgen(unchecked_param_type = "a)]b", param_description = "[x] (y")] '
        "mut text: JsValue) -> u8",
        prefix + "wasm_bindgen(js_name=mixed, unchecked_return_type=string[]) | "
        'pub fn mixed(#[wasm_bindgen(unchecked_param_type = "number")] n: JsValue, '
        "plain: u8) -> js_sys::Array",
        prefix + "wasm_bindgen(js_name=last) | pub fn last(value: u8) -> u8",
    ], exports


def _assert_raw_strings_are_literals() -> None:
    import tempfile

    blanked = {
        'r#""{x}""#': 'r#"     "#',
        'r"a{b"': 'r"   "',
        'br##"x"#{"##': 'br##"    "##',
        'br"a)]"': 'br"   "',
        'b"a\\"{"': 'b"    "',
        '"\\\\" {': '"  " {',
        'f(r#"{"#, "}", b"(")': 'f(r#" "#, " ", b" ")',
        # An identifier ending in ``r`` before a quote is not a raw prefix.
        'bar"x"': 'bar" "',
        # Unterminated literals are left alone.
        'r#"open': 'r#"open',
        '"open': '"open',
    }
    for text, expected in blanked.items():
        assert _blank_string_literals(text) == expected, (text, _blank_string_literals(text))

    source = """
#[wasm_bindgen(js_name = "raw")]
pub fn raw(
    #[wasm_bindgen(unchecked_param_type = r#""{x}""#)] value: JsValue,
    #[wasm_bindgen(
        unchecked_param_type = r"a)]b"
    )]
    other: JsValue,
    #[wasm_bindgen(param_description = br##"say "#{}" (here)"##)] bytes: JsValue,
) -> u8 {
    0
}

#[wasm_bindgen(js_name = "after")]
pub fn after(value: u8) -> u8 {
    value
}
""".lstrip()
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "crates/wasm/src"
        src.mkdir(parents=True)
        (src / "x.rs").write_text(source)
        exports = extract_wasm_exports(Path(tmp))
    prefix = "crates/wasm/src/x.rs: "
    assert exports == [
        prefix + "wasm_bindgen(js_name=raw) | pub fn raw("
        '#[wasm_bindgen(unchecked_param_type = r#""{x}""#)] value: JsValue, '
        '#[wasm_bindgen(unchecked_param_type = r"a)]b")] other: JsValue, '
        '#[wasm_bindgen(param_description = br##"say "#{}" (here)"##)] bytes: JsValue) -> u8',
        prefix + "wasm_bindgen(js_name=after) | pub fn after(value: u8) -> u8",
    ], exports


def _assert_comments_stay_out_of_signatures() -> None:
    import tempfile

    # ``//`` comments between a parameter attribute and its parameter, or
    # after code (even holding a brace or a URL in a string), stay out.
    prefix = "crates/wasm/src/x.rs: "
    commented = """
#[wasm_bindgen(js_name = "commented")]
pub fn commented(
    #[wasm_bindgen(unchecked_param_type = "number")]
    // a note between the attribute and its parameter
    first: JsValue, // a trailing note with { a brace
    #[wasm_bindgen(param_description = "see https://x.test")] // trailing note
    second: JsValue,
) -> u8 {
    0
}

#[wasm_bindgen(js_name = "after")]
pub fn after(value: u8) -> u8 {
    value
}
""".lstrip()
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "crates/wasm/src"
        src.mkdir(parents=True)
        (src / "x.rs").write_text(commented)
        exports = extract_wasm_exports(Path(tmp))
    assert exports == [
        prefix + "wasm_bindgen(js_name=commented) | pub fn commented("
        '#[wasm_bindgen(unchecked_param_type = "number")] first: JsValue, '
        '#[wasm_bindgen(param_description = "see https://x.test")] second: JsValue) -> u8',
        prefix + "wasm_bindgen(js_name=after) | pub fn after(value: u8) -> u8",
    ], exports


def _assert_param_attr_edge_cases() -> None:
    import tempfile

    # A raw-identifier parameter (``r#type``), and a ``//`` comment holding
    # ``)]`` inside a multiline attribute, keep the attribute with its own
    # parameter instead of moving its options onto the next export.
    prefix = "crates/wasm/src/x.rs: "
    source = """
#[wasm_bindgen(js_name = "rawid")]
pub fn rawid(
    #[wasm_bindgen(unchecked_param_type = "number")]
    r#type: JsValue,
) -> u8 {
    0
}

#[wasm_bindgen(js_name = "noted")]
pub fn noted(
    #[wasm_bindgen(
        unchecked_param_type = "number" // keep )]
    )]
    value: JsValue,
) -> u8 {
    0
}

#[wasm_bindgen(js_name = "after")]
pub fn after(value: u8) -> u8 {
    value
}
""".lstrip()
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "crates/wasm/src"
        src.mkdir(parents=True)
        (src / "x.rs").write_text(source)
        exports = extract_wasm_exports(Path(tmp))
    assert exports == [
        prefix + "wasm_bindgen(js_name=rawid) | pub fn rawid("
        '#[wasm_bindgen(unchecked_param_type = "number")] r#type: JsValue) -> u8',
        prefix + "wasm_bindgen(js_name=noted) | pub fn noted("
        '#[wasm_bindgen(unchecked_param_type = "number")] value: JsValue) -> u8',
        prefix + "wasm_bindgen(js_name=after) | pub fn after(value: u8) -> u8",
    ], exports


def _wasm_exports_of(source: str) -> list[str]:
    """Run ``extract_wasm_exports`` on one ``crates/wasm/src/x.rs`` file."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "crates/wasm/src"
        src.mkdir(parents=True)
        (src / "x.rs").write_text(source.lstrip())
        return [
            export.removeprefix("crates/wasm/src/x.rs: ")
            for export in extract_wasm_exports(Path(tmp))
        ]


def _assert_rust_source_masking() -> None:
    masked = {
        # (source, code view, bare view)
        'f("a\\"b") // c )': ('f("a\\"b")' + " " * 7, 'f("    ")' + " " * 7),
        "x /* a /* b */ c */ y": ("x" + " " * 19 + "y", "x" + " " * 19 + "y"),
        "r##\"a\"#b\"## br\"[\" cr#\"(\"#": (
            "r##\"a\"#b\"## br\"[\" cr#\"(\"#",
            "r##\"    \"## br\" \" cr#\" \"#",
        ),
        "let q = '\"'; let l: &'a str = b'(';": (
            "let q = '\"'; let l: &'a str = b'(';",
            "let q = ' '; let l: &'a str = b' ';",
        ),
        'c"(" r#type': ('c"(" r#type', 'c" " r#type'),
        '"open': ('"open', '"    '),
        "/* open": ("       ", "       "),
    }
    for text, expected in masked.items():
        assert _mask_rust_source(text) == expected, (text, _mask_rust_source(text))
    text = 'a("x\ny") /* p\nq */ b c // d\r\ne'
    code, bare = _mask_rust_source(text)
    assert len(code) == len(bare) == len(text)
    assert code.splitlines() and len(code.splitlines()) == len(text.splitlines())
    assert [len(line) for line in bare.splitlines()] == [len(line) for line in text.splitlines()]


def _assert_masked_scanner_edge_cases() -> None:
    after = """
#[wasm_bindgen(js_name = "after")]
pub fn after(value: u8) -> u8 {
    value
}
"""
    tail = "wasm_bindgen(js_name=after) | pub fn after(value: u8) -> u8"
    cases = {
        # A multiline raw string holding ``))``, a quote and ``//``.
        """
#[wasm_bindgen(js_name = "described")]
pub fn described(
    #[wasm_bindgen(param_description = r#"spans
        lines )) and "quotes" // too"#)]
    value: JsValue,
) -> u8 {
    0
}
""": "wasm_bindgen(js_name=described) | pub fn described("
        '#[wasm_bindgen(param_description = r#"spans lines)) and "quotes" // too"#)] '
        "value: JsValue) -> u8",
        # A block comment holding ``)]`` inside the attribute.
        """
#[wasm_bindgen(js_name = "blocked")]
pub fn blocked(
    #[wasm_bindgen(unchecked_param_type = "number" /* keep )] */)]
    value: JsValue,
) -> u8 {
    0
}
""": "wasm_bindgen(js_name=blocked) | pub fn blocked("
        '#[wasm_bindgen(unchecked_param_type = "number")] value: JsValue) -> u8',
        # A nested block comment.
        """
#[wasm_bindgen(js_name = "nested")]
pub fn nested(
    #[wasm_bindgen(
        unchecked_param_type = "number" /* outer /* inner )] */ still )] */
    )]
    value: JsValue,
) -> u8 {
    0
}
""": "wasm_bindgen(js_name=nested) | pub fn nested("
        '#[wasm_bindgen(unchecked_param_type = "number")] value: JsValue) -> u8',
        # A Unicode parameter name.
        """
#[wasm_bindgen(js_name = "unicode")]
pub fn unicode(
    #[wasm_bindgen(unchecked_param_type = "number")] écart: JsValue,
) -> u8 {
    0
}
""": "wasm_bindgen(js_name=unicode) | pub fn unicode("
        '#[wasm_bindgen(unchecked_param_type = "number")] écart: JsValue) -> u8',
    }
    for source, expected in cases.items():
        exports = _wasm_exports_of(source + after)
        assert exports == [expected, tail], exports

    # Attributes the scanner cannot place fail the check, naming file and
    # line, instead of moving onto the next export or being dropped.
    unplaceable = {
        """
#[wasm_bindgen(js_name = "open"
pub fn open() -> u8 {
    0
}
""": "crates/wasm/src/x.rs: line 1: attribute never closes",
        """
pub fn stray() {
    #[wasm_bindgen(js_name = "stray")]
    let value = 1;
}
"""
        + after: "crates/wasm/src/x.rs: line 2: #[wasm_bindgen] is followed by neither",
        """
pub fn last() {}
#[wasm_bindgen(js_name = "dangling")]
""": "crates/wasm/src/x.rs: line 2: #[wasm_bindgen] is followed by neither "
        "a parameter nor an item ('end of file')",
    }
    for source, message in unplaceable.items():
        try:
            exports = _wasm_exports_of(source)
        except WasmSurfaceError as error:
            assert str(error).startswith(message), str(error)
        else:
            raise AssertionError(f"unplaceable attribute was placed: {exports}")


def _assert_option_strings_and_xid_names() -> None:
    after = """
#[wasm_bindgen(js_name = "after")]
pub fn after(value: u8) -> u8 {
    value
}
"""
    tail = "wasm_bindgen(js_name=after) | pub fn after(value: u8) -> u8"
    # ``)]`` inside a raw or ordinary option string does not end the attribute.
    options = """
#[wasm_bindgen(typescript_type = r#""x)]""#)]
pub fn typed() -> u8 {
    0
}

#[wasm_bindgen(js_name = "a)]b", skip_typescript)]
pub fn quoted_option() -> u8 {
    0
}
"""
    assert _wasm_exports_of(options + after) == [
        'wasm_bindgen(typescript_type=r#""x)]""#) | pub fn typed() -> u8',
        "wasm_bindgen(skip_typescript, js_name=a)]b) | pub fn quoted_option() -> u8",
        tail,
    ], _wasm_exports_of(options + after)

    # Parameter names follow XID rules: combining marks may continue a name.
    accent, book = "é", "किताब"
    names = f"""
#[wasm_bindgen(js_name = "accent")]
pub fn accent(
    #[wasm_bindgen(unchecked_param_type = "number")] {accent}: JsValue,
    #[wasm_bindgen(unchecked_param_type = "string")] mut {book}: JsString,
) -> u8 {{
    0
}}
"""
    assert _wasm_exports_of(names + after) == [
        "wasm_bindgen(js_name=accent) | pub fn accent("
        f'#[wasm_bindgen(unchecked_param_type = "number")] {accent}: JsValue, '
        f'#[wasm_bindgen(unchecked_param_type = "string")] mut {book}: JsString) -> u8',
        tail,
    ], _wasm_exports_of(names + after)

    # A combining mark cannot start a name: still refused, loudly.
    bad = """
#[wasm_bindgen(js_name = "bad")]
pub fn bad(
    #[wasm_bindgen(unchecked_param_type = "number")] ́e: JsValue,
) -> u8 {
    0
}
"""
    try:
        exports = _wasm_exports_of(bad + after)
    except WasmSurfaceError as error:
        assert str(error).startswith(
            "crates/wasm/src/x.rs: line 3: #[wasm_bindgen] is followed by neither"
        ), str(error)
    else:
        raise AssertionError(f"non-identifier parameter was placed: {exports}")


def _assert_surfaces_self_checks() -> None:
    assert (
        _format_field('#[wasm_bindgen(skip)]', "pub foo: String")
        == "wasm_bindgen(skip) | pub foo: String"
    )
    assert (
        _format_field(
            '#[wasm_bindgen(js_name = "encryptedKey")]',
            "pub encrypted_key: String",
        )
        == "wasm_bindgen(js_name=encryptedKey) | pub encrypted_key: String"
    )
    assert (
        _format_field('#[cfg(feature = "x")]', "pub a: u8")
        == '#[cfg(feature = "x")] pub a: u8'
    )
    assert (
        _format_field(
            '#[cfg(feature = "x")]\n#[wasm_bindgen(skip)]',
            "pub a: u8",
        )
        == '#[cfg(feature = "x")] | wasm_bindgen(skip) | pub a: u8'
    )
    cfg_field = """
pub struct Foo {
    #[cfg(feature = "x")]
    pub a: u8,
}
""".strip()
    no_cfg_field = """
pub struct Foo {
    pub a: u8,
}
""".strip()
    assert extract_public_surface(cfg_field) != extract_public_surface(no_cfg_field)
    assert any('#[cfg(feature = "x")]' in s for s in extract_public_surface(cfg_field))
    assert compare_ffi_surfaces(repo_root()) == []
    rust_ffi = extract_rust_ffi_functions(repo_root())
    assert "kms_stark_sign" in rust_ffi
    assert rust_ffi["kms_get_coin_type_tongo"] == "u32 ()"
    assert rust_ffi["kms_stark_sign"] == (
        "i32 (*const KmsFelt, *const KmsFelt, *mut KmsFelt, *mut KmsFelt)"
    )
    assert rust_ffi["kms_stark_sign"] != rust_ffi["kms_stark_sign"].replace(
        "*const KmsFelt", "*const i32"
    )
    header_ffi = extract_c_header_functions(
        (repo_root() / "packages/kms-c/include/kms.h").read_text()
    )
    assert header_ffi["kms_stark_sign"] == rust_ffi["kms_stark_sign"]
    assert header_ffi["kms_derive_nostr_private_key"] == rust_ffi[
        "kms_derive_nostr_private_key"
    ]
    rust_layouts = extract_rust_ffi_layouts(repo_root())
    header_layouts = extract_c_header_layouts(
        (repo_root() / "packages/kms-c/include/kms.h").read_text()
    )
    assert rust_layouts["KmsAccountState"] == header_layouts["KmsAccountState"]
    assert "balance_low: u64" in rust_layouts["KmsAccountState"]
    swapped = rust_layouts["KmsAccountState"].replace(
        "balance_low: u64; balance_high: u64",
        "balance_high: u64; balance_low: u64",
    )
    assert swapped != header_layouts["KmsAccountState"]
    assert rust_layouts["KmsFelt"] == "struct KmsFelt { bytes: u8[32] }"
    assert rust_layouts["KmsAccountHandle"] == (
        "struct KmsAccountHandle { low: u64; high: u64 }"
    )
    assert compare_ffi_layouts(repo_root()) == []
    dart_layouts = extract_dart_ffi_layouts(
        (repo_root() / "packages/kms-dart/lib/src/ffi/types.dart").read_text()
    )
    assert dart_layouts["KmsAccountState"] == header_layouts["KmsAccountState"]
    assert dart_layouts["KmsFelt"] == header_layouts["KmsFelt"]
    assert dart_layouts["KmsNostrKeyPair"] == header_layouts["KmsNostrKeyPair"]
    assert dart_layouts["KmsAccountHandle"] == header_layouts["KmsAccountHandle"]
    assert compare_ffi_dart_layouts(repo_root()) == []
    assert compare_ffi_constants(repo_root()) == []
    assert extract_rust_ffi_constants(repo_root())["KMS_ABI_VERSION_MAJOR"] == "3"
    assert extract_c_header_constants(
        (repo_root() / "packages/kms-c/include/kms.h").read_text()
    )["KMS_ERR_JSON"] == "7"
    java_natives = extract_java_native_methods(
        (
            repo_root()
            / "packages/kms-jvm/src/main/java/io/krustykms/KmsNative.java"
        ).read_text()
    )
    jni_natives = extract_jni_native_methods(
        (repo_root() / "packages/kms-jvm/src/main/c/kms_jni.c").read_text()
    )
    rust_exports = extract_rust_ffi_functions(repo_root())
    assert "kms_account_create_from_private_key_v3" in rust_exports
    assert "kms_account_create_from_private_key" not in rust_exports
    assert "getAbiVersionV3" in java_natives
    assert java_natives["getAbiVersionV3"] == jni_natives["getAbiVersionV3"]
    assert "accountCreateFromPrivateKeyV3" in jni_natives
    assert "accountCreateFromPrivateKey" not in jni_natives
    assert compare_ffi_jvm_natives(repo_root()) == []
    cfg_gated_ffi = (
        '#[cfg(feature = "zz_never_enabled")]\n'
        "#[no_mangle]\n"
        'pub extern "C" fn kms_get_coin_type_tongo() -> u32 {}\n'
    )
    cfg_lines = cfg_gated_ffi.splitlines()
    cfg_i = next(i for i, line in enumerate(cfg_lines) if _EXTERN_C_FN_START_RE.match(line))
    cfg_fp = _rust_ffi_type_fingerprint(_collect_rust_signature(cfg_lines, cfg_i))
    cfg_attrs = _collect_preceding_api_attrs(cfg_lines, cfg_i)
    assert '#[cfg(feature = "zz_never_enabled")]' in cfg_attrs
    assert f"{cfg_attrs} {cfg_fp}" != header_ffi["kms_get_coin_type_tongo"]
    wasm_cfg_line = _format_wasm_export(
        "crates/wasm/src/x.rs",
        '#[cfg(feature = "zz_never_enabled")]\n#[wasm_bindgen]',
        "pub fn gated_export()",
    )
    wasm_plain = _format_wasm_export(
        "crates/wasm/src/x.rs",
        "#[wasm_bindgen]",
        "pub fn gated_export()",
    )
    assert '#[cfg(feature = "zz_never_enabled")]' in wasm_cfg_line
    assert wasm_cfg_line != wasm_plain
    assert "gated_export" in wasm_cfg_line
    _assert_wasm_param_attrs_stay_in_their_signature()
    _assert_raw_strings_are_literals()
    _assert_comments_stay_out_of_signatures()
    _assert_param_attr_edge_cases()
    _assert_rust_source_masking()
    _assert_masked_scanner_edge_cases()
    _assert_option_strings_and_xid_names()
    assert _resolve_qualified_path(
        ["self", "interface", "GatewayBackend"], "backend"
    ) == ["backend", "interface", "GatewayBackend"]
    assert _resolve_qualified_path(["super", "peer"], "backend/nested") == [
        "backend",
        "peer",
    ]
    dart_ffi = extract_dart_ffi_functions(
        (repo_root() / "packages/kms-dart/lib/src/ffi/bindings.dart").read_text()
    )
    assert "kms_stark_sign" in dart_ffi
    assert dart_ffi["kms_stark_sign"] == _soften_ffi_fingerprint(
        header_ffi["kms_stark_sign"]
    )
    assert krusty_deps_from_cargo_toml(
        "[dependencies]\nkrusty-kms-common.workspace = true\n"
    ) == {"krusty-kms-common"}
    assert krusty_deps_from_cargo_toml(
        '[dependencies]\n"krusty-kms" = { path = "../kms" }\n'
    ) == {"krusty-kms"}
    assert krusty_deps_from_cargo_toml(
        "[dependencies.'krusty-kms-common']\nworkspace = true\n"
    ) == {"krusty-kms-common"}
    assert krusty_deps_from_cargo_toml(
        '[dependencies]\nfoo = { package = "krusty-kms-sdk", path = "../sdk" }\n'
    ) == {"krusty-kms-sdk"}
    assert krusty_deps_from_cargo_toml(
        "[dependencies]\nserde.workspace = true\n"
    ) == set()
    assert krusty_deps_from_cargo_toml(
        "[dependencies.krusty-kms-common]\nworkspace = true\n"
    ) == {"krusty-kms-common"}
    ws_map = {"kms": "krusty-kms"}
    assert krusty_deps_from_cargo_toml(
        "[dependencies]\nkms.workspace = true\n",
        workspace_deps=ws_map,
    ) == {"krusty-kms"}
    assert krusty_deps_from_cargo_toml(
        "[dependencies]\nkms = { workspace = true }\n",
        workspace_deps=ws_map,
    ) == {"krusty-kms"}
    assert krusty_deps_from_cargo_toml(
        "[dependencies]\nkms.workspace = true\n",
        workspace_deps={},
    ) == set()
    assert krusty_deps_from_cargo_toml(
        "[dependencies]\nkms = { workspace = true }\n",
        workspace_deps={},
    ) == set()
    assert parse_workspace_dependencies(
        '[workspace.dependencies]\nkms = { package = "krusty-kms", path = "crates/kms" }\n'
    ) == {"kms": "krusty-kms"}
    assert parse_workspace_dependencies(
        '[workspace.dependencies]\nkms.package = "krusty-kms"\nkms.path = "crates/kms"\n'
    ) == {"kms": "krusty-kms"}
    ws_map_multiline = parse_workspace_dependencies(
        "[workspace.dependencies]\n"
        "kms = {\n"
        '  package = "krusty-kms",\n'
        '  path = "crates/kms",\n'
        "}\n"
    )
    assert ws_map_multiline == {"kms": "krusty-kms"}
    assert krusty_deps_from_cargo_toml(
        "[dependencies]\nkms.workspace = true\n",
        workspace_deps=ws_map_multiline,
    ) == {"krusty-kms"}
    ws_map_dotted = parse_workspace_dependencies(
        '[workspace.dependencies]\nkms.package = "krusty-kms"\nkms.path = "crates/kms"\n'
    )
    assert krusty_deps_from_cargo_toml(
        "[dependencies]\nkms.workspace = true\n",
        workspace_deps=ws_map_dotted,
    ) == {"krusty-kms"}
    assert krusty_deps_from_cargo_toml(
        '[dependencies]\nkms.package = "krusty-kms"\nkms.path = "../kms"\n'
    ) == {"krusty-kms"}
    forbidden = krusty_deps_from_cargo_toml(
        '[dependencies]\nclient.package = "krusty-kms-client"\nclient.path = "../client"\n'
    )
    assert "krusty-kms-client" in forbidden
    assert production_dep_entries(
        '[dependencies]\nkms.package = "krusty-kms"\nkms.path = "../kms"\n'
    ) == [
        f"kms{_ENTRY_SEP}package = \"krusty-kms\"{_ENTRY_SEP}path = \"../kms\""
    ]
    assert production_dep_entries(
        '[dependencies]\nkms.package = "krusty-kms"\nkms.path = "../kms"\n'
    ) != production_dep_entries(
        '[dependencies]\nkms.package = "krusty-kms"\nkms.path = "../kms-v2"\n'
    )
    feats_a = """
[features]
default = []
nats = ["dep:async-nats"]
[dependencies]
async-nats = { version = "1", optional = true }
""".strip()
    feats_b = feats_a.replace("default = []", 'default = ["nats"]')
    assert any(e.startswith("[features].default") for e in production_dep_entries(feats_a))
    assert production_dep_entries(feats_a) != production_dep_entries(feats_b)
    feats_multiline = """
[features]
default = [
  "nats",
]
""".strip()
    assert production_dep_entries(feats_a) != production_dep_entries(feats_multiline)
    dotted_features_a = """
[dependencies]
foo.path = "../foo"
foo.features = [
  "a",
]
""".strip()
    dotted_features_b = dotted_features_a.replace('"a"', '"a",\n  "b"')
    assert production_dep_entries(dotted_features_a) != production_dep_entries(
        dotted_features_b
    )
    assert any(
        "features = [" in e and '"a"' in e
        for e in production_dep_entries(dotted_features_a)
    )

    multiline_impl = """
impl Foo {
    #[wasm_bindgen(
        js_name = "doThing"
    )]
    pub fn do_thing(&self) {}
}
""".strip().splitlines()
    methods = _collect_impl_pub_fns(multiline_impl, 0, len(multiline_impl) - 1)
    assert len(methods) == 1
    assert "js_name=doThing" in _format_bindgen_attrs(methods[0][1])
    changed_impl = """
impl Foo {
    #[wasm_bindgen(
        js_name = "doThingV2"
    )]
    pub fn do_thing(&self) {}
}
""".strip().splitlines()
    changed_methods = _collect_impl_pub_fns(changed_impl, 0, len(changed_impl) - 1)
    assert _format_bindgen_attrs(methods[0][1]) != _format_bindgen_attrs(
        changed_methods[0][1]
    )

    extern_fn = (
        'pub unsafe extern "C" fn kms_stark_sign(\n'
        "  sk: *const u8,\n"
        ") -> i32"
    )
    extern_surface = extract_public_surface(extern_fn)
    assert extern_surface
    assert "kms_stark_sign" in next(iter(extern_surface))
    assert extract_public_surface(extern_fn) != extract_public_surface(
        extern_fn.replace("*const u8", "*const i32")
    )
    assert is_exported_crate_source("crates/ffi/src/signing.rs", repo_root())

    fn_where = """
pub fn serialize_cairo_some<F>(f: F) -> Vec<Felt>
where
    F: FnOnce() -> Vec<Felt>,
{
    f()
}
""".strip()
    assert any("where" in s and "FnOnce" in s for s in extract_public_surface(fn_where))
    assert extract_public_surface(fn_where) != extract_public_surface(
        fn_where.replace("FnOnce", "FnMut")
    )

    trait_src = """
pub trait WalletExecutor: Send + Sync {
    async fn execute(&self, calls: Vec<Call>) -> Result<Tx>;
    async fn estimate_fee(&self, calls: Vec<Call>) -> Result<FeeEstimate>;
}
""".strip()
    changed_trait = trait_src.replace("estimate_fee", "estimate_fee_v2")
    assert extract_public_surface(trait_src) != extract_public_surface(changed_trait)

    trait_assoc = """
pub trait Provider {
    type Error;
    const ID: u8;
    fn get(&self) -> Result<(), Self::Error>;
}
""".strip()
    assert extract_public_surface(trait_assoc) != extract_public_surface(
        trait_assoc.replace("type Error;", "type Error: Debug;")
    )
    assert extract_public_surface(trait_assoc) != extract_public_surface(
        trait_assoc.replace("const ID: u8;", "const ID: u16;")
    )
    assert any("type Error;" in s for s in extract_public_surface(trait_assoc))
    assert any("const ID: u8;" in s for s in extract_public_surface(trait_assoc))

    trait_cfg = """
pub trait Provider {
    #[cfg(feature = "x")]
    type Error;
    #[cfg(feature = "y")]
    fn get(&self);
}
""".strip()
    trait_cfg_changed = trait_cfg.replace('feature = "x"', 'feature = "z"')
    assert extract_public_surface(trait_cfg) != extract_public_surface(trait_cfg_changed)
    assert any('#[cfg(feature = "x")]' in s for s in extract_public_surface(trait_cfg))
    assert any('#[cfg(feature = "y")]' in s for s in extract_public_surface(trait_cfg))

    enum_cfg = """
pub enum Mode {
    #[cfg(feature = "x")]
    Fast,
    Safe,
}
""".strip()
    enum_cfg_changed = enum_cfg.replace('feature = "x"', 'feature = "z"')
    assert extract_public_surface(enum_cfg) != extract_public_surface(enum_cfg_changed)
    assert any('#[cfg(feature = "x")]' in s for s in extract_public_surface(enum_cfg))

    use_a = """
pub use operations::{
    fund, transfer,
};
""".strip()
    use_b = """
pub use operations::{
    fund, transfer, withdraw,
};
""".strip()
    assert extract_public_surface(use_a) != extract_public_surface(use_b)

    cfg_use = """
#[cfg(feature = "nats")]
pub use multisig::NatsMultisigCoordinator;
""".strip()
    no_cfg_use = "pub use multisig::NatsMultisigCoordinator;"
    assert extract_public_surface(cfg_use) != extract_public_surface(no_cfg_use)
    assert any('#[cfg(feature = "nats")]' in s for s in extract_public_surface(cfg_use))

    cfg_through_derive = """
#[cfg(feature = "x")]
#[derive(Debug)]
pub struct Foo;
""".strip()
    cfg_through_multiline_derive = """
#[cfg(feature = "x")]
#[derive(
    Debug,
)]
pub struct Foo;
""".strip()
    no_cfg_struct = """
#[derive(Debug)]
pub struct Foo;
""".strip()
    assert any('#[cfg(feature = "x")]' in s for s in extract_public_surface(cfg_through_derive))
    assert any(
        '#[cfg(feature = "x")]' in s for s in extract_public_surface(cfg_through_multiline_derive)
    )
    assert extract_public_surface(cfg_through_derive) != extract_public_surface(no_cfg_struct)
    assert extract_public_surface(cfg_through_derive) != extract_public_surface(
        cfg_through_derive.replace('feature = "x"', 'feature = "y"')
    )

    serde_enum = """
#[derive(Debug, Serialize)]
#[serde(tag = "command", content = "params", rename_all = "snake_case")]
pub enum OracleCommand {
    Sign,
}
""".strip()
    serde_enum_changed = serde_enum.replace('tag = "command"', 'tag = "cmd"')
    assert extract_public_surface(serde_enum) != extract_public_surface(serde_enum_changed)
    assert any("serde(tag" in s for s in extract_public_surface(serde_enum))
    assert any("derive(Debug, Serialize)" in s for s in extract_public_surface(serde_enum))
    derive_only = """
#[derive(Debug)]
pub struct Foo;
""".strip()
    derive_changed = derive_only.replace("Debug", "Debug, Clone")
    assert extract_public_surface(derive_only) != extract_public_surface(derive_changed)

    multiline_field = """
pub struct Container {
    pub items: Vec<
        Felt
    >,
}
""".strip()
    multiline_field_changed = multiline_field.replace("Felt", "String")
    assert any("Vec< Felt >" in s or "Vec<Felt>" in s for s in extract_public_surface(multiline_field))
    assert extract_public_surface(multiline_field) != extract_public_surface(
        multiline_field_changed
    )

    inline_mods = """
pub mod erc20 {
    pub static TRANSFER: u8 = 1;
}
pub mod tongo {
    pub static TRANSFER: u8 = 1;
}
""".strip()
    inline_mods_removed = """
pub mod erc20 {
    pub static TRANSFER: u8 = 1;
}
pub mod tongo {
}
""".strip()
    inline_surface = extract_public_surface(inline_mods)
    assert "erc20::pub static TRANSFER: u8 = 1;" in inline_surface
    assert "tongo::pub static TRANSFER: u8 = 1;" in inline_surface
    assert "pub mod erc20 {" in inline_surface
    assert "pub mod tongo {" in inline_surface
    assert not any("use super" in s for s in inline_surface)
    assert extract_public_surface(inline_mods) != extract_public_surface(inline_mods_removed)
    inline_with_private_use = """
pub mod erc20 {
    use super::*;
    pub static TRANSFER: u8 = 1;
}
""".strip()
    inline_private_use_changed = inline_with_private_use.replace(
        "use super::*;", "use crate::other::*;"
    )
    assert extract_public_surface(inline_with_private_use) == extract_public_surface(
        inline_private_use_changed
    )

    inherent_src = """
pub struct StarknetGatewayBackend;
impl StarknetGatewayBackend {
    pub fn new() -> Self { Self }
    pub fn network(&self) -> u8 { 0 }
}
impl Other {
    pub fn new() -> Self { Self }
}
""".strip()
    inherent_allowed = {"StarknetGatewayBackend"}
    inherent_filtered = filter_public_surface(
        extract_public_surface(inherent_src), inherent_allowed
    )
    assert any(
        "impl StarknetGatewayBackend" in s and "fn new" in s for s in inherent_filtered
    )
    assert any("network" in s for s in inherent_filtered)
    assert not any("impl Other" in s for s in inherent_filtered)
    inherent_changed = inherent_src.replace(
        "pub fn network(&self) -> u8", "pub fn network(&self) -> u16"
    )
    assert inherent_filtered != filter_public_surface(
        extract_public_surface(inherent_changed), inherent_allowed
    )

    inherent_const_src = """
pub struct ProtocolVersion;
impl ProtocolVersion {
    pub const V1_0: u8 = 1;
    pub fn label() -> &'static str { "v1" }
}
""".strip()
    const_filtered = filter_public_surface(
        extract_public_surface(inherent_const_src), {"ProtocolVersion"}
    )
    assert any(
        "impl ProtocolVersion" in s and "const V1_0" in s for s in const_filtered
    )
    assert const_filtered != filter_public_surface(
        extract_public_surface(
            inherent_const_src.replace("pub const V1_0: u8 = 1", "pub const V1_0: u8 = 2")
        ),
        {"ProtocolVersion"},
    )

    private_test_mod = """
pub fn visible() {}
mod tests {
    pub fn generator_h() {}
}
#[cfg(test)]
mod cfg_tests {
    pub fn only_in_tests() {}
}
""".strip()
    private_test_surface = extract_public_surface(private_test_mod)
    assert any("visible" in s for s in private_test_surface)
    assert not any("generator_h" in s for s in private_test_surface)
    assert not any("only_in_tests" in s for s in private_test_surface)
    renamed_helper = private_test_mod.replace("generator_h", "generator_h2")
    assert extract_public_surface(private_test_mod) == extract_public_surface(
        renamed_helper
    )
    stripped_diff = "".join(
        difflib.unified_diff(
            _blank_skipped_inline_mod_bodies(private_test_mod).splitlines(True),
            _blank_skipped_inline_mod_bodies(renamed_helper).splitlines(True),
            fromfile="base",
            tofile="head",
        )
    )
    assert not _UNRESTRICTED_PUB_DIFF_RE.search(stripped_diff)

    multiline_return = """
pub fn parse() -> Result<
    Felt,
    Error,
> { unimplemented!() }
""".strip()
    multiline_return_changed = multiline_return.replace("Felt,", "String,")
    assert any("Felt" in s for s in extract_public_surface(multiline_return))
    assert extract_public_surface(multiline_return) != extract_public_surface(
        multiline_return_changed
    )

    cfg_attr_item = """
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct WireFormat;
""".strip()
    cfg_attr_changed = cfg_attr_item.replace("Serialize", "Deserialize")
    cfg_attr_surface = extract_public_surface(cfg_attr_item)
    assert any("cfg_attr" in s for s in cfg_attr_surface)
    assert cfg_attr_surface != extract_public_surface(cfg_attr_changed)

    multiline_where_impl = """
pub struct Gateway<B, S>;
impl<B, S> Gateway<B, S>
where
    B: Backend,
    S: Resolver,
{
    pub fn new(backend: B, secret_resolver: S) -> Self { Self }
    pub fn with_clock(backend: B, secret_resolver: S) -> Self { Self }
}
""".strip()
    where_filtered = filter_public_surface(
        extract_public_surface(multiline_where_impl), {"Gateway"}
    )
    assert any("impl Gateway" in s and "fn new" in s for s in where_filtered)
    assert any("with_clock" in s for s in where_filtered)
    assert where_filtered != filter_public_surface(
        extract_public_surface(
            multiline_where_impl.replace("pub fn new(backend: B, secret_resolver: S)", "pub fn new(backend: B)")
        ),
        {"Gateway"},
    )

    mod_a = """
pub mod secret_felt;
pub mod other;
""".strip()
    mod_b = """
pub mod secret_felt;
#[allow(unsafe_code)]
pub mod other;
""".strip()
    mod_c = """
#[allow(unsafe_code)]
pub mod secret_felt;
pub mod other;
""".strip()
    surface_a = extract_public_surface(mod_a)
    surface_b = extract_public_surface(mod_b)
    surface_c = extract_public_surface(mod_c)
    assert surface_a == surface_b
    assert "pub mod secret_felt;" in surface_a
    assert "pub mod other;" in surface_a
    assert surface_a == surface_c

    enum_unit_and_tuple = """
pub enum KmsError {
    Other,
    InvalidPublicKey(String),
}
""".strip()
    enum_tuple_felt = enum_unit_and_tuple.replace("InvalidPublicKey(String)", "InvalidPublicKey(Felt)")
    enum_surface_string = extract_public_surface(enum_unit_and_tuple)
    enum_surface_felt = extract_public_surface(enum_tuple_felt)
    assert enum_surface_string != enum_surface_felt
    assert "InvalidPublicKey(String)" in next(
        s for s in enum_surface_string if s.startswith("pub enum KmsError")
    )
    assert "InvalidPublicKey(Felt)" in next(
        s for s in enum_surface_felt if s.startswith("pub enum KmsError")
    )
    assert "Other" in next(s for s in enum_surface_string if s.startswith("pub enum KmsError"))

    enum_struct = """
pub enum KmsError {
    Other,
    Detailed {
        code: u32,
        message: String,
    },
}
""".strip()
    enum_struct_changed = enum_struct.replace("message: String", "message: Felt")
    assert extract_public_surface(enum_struct) != extract_public_surface(enum_struct_changed)

    unit_struct = """
pub struct StarkCurve;
const G_X: Felt = Felt::ZERO;
""".strip()
    unit_surface = extract_public_surface(unit_struct)
    assert unit_surface == frozenset({"pub struct StarkCurve;"})
    tuple_struct = """
pub struct Point(
    u8,
);
const SECRET: u8 = 1;
""".strip()
    assert extract_public_surface(tuple_struct) == frozenset(
        {_normalize_ws("pub struct Point( u8, );")}
    )

    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / "crates/synthetic/src"
        src.mkdir(parents=True)
        (src / "lib.rs").write_text(
            "\n".join(
                [
                    "mod wallet;",
                    "pub use wallet::Wallet;",
                    "pub mod discovery;",
                ]
            )
            + "\n"
        )
        wallet_dir = src / "wallet"
        wallet_dir.mkdir()
        (wallet_dir / "mod.rs").write_text(
            "\n".join(
                [
                    "pub mod utils;",
                    "pub struct Wallet;",
                ]
            )
            + "\n"
        )
        (wallet_dir / "utils.rs").write_text("pub fn foo() {}\n")
        (src / "discovery.rs").write_text("pub fn discover() {}\n")

        rel_utils = "crates/synthetic/src/wallet/utils.rs"
        rel_wallet_mod = "crates/synthetic/src/wallet/mod.rs"
        rel_discovery = "crates/synthetic/src/discovery.rs"
        rel_lib = "crates/synthetic/src/lib.rs"

        assert not is_exported_crate_source(rel_utils, root)
        assert is_exported_crate_source(rel_wallet_mod, root)
        assert is_exported_crate_source(rel_discovery, root)
        assert is_exported_crate_source(rel_lib, root)

        utils_text = (wallet_dir / "utils.rs").read_text()
        wallet_text = (wallet_dir / "mod.rs").read_text()
        wallet_changed = wallet_text.replace("pub struct Wallet;", "pub struct WalletV2;")
        assert extract_public_surface("") != extract_public_surface(utils_text)
        assert not is_exported_crate_source(rel_utils, root)
        assert is_exported_crate_source(rel_wallet_mod, root)
        assert extract_public_surface(wallet_text) != extract_public_surface(wallet_changed)

        nested = root / "crates/nested/src"
        nested.mkdir(parents=True)
        (nested / "lib.rs").write_text(
            "mod backend;\npub use backend::{GatewayBackend, StarknetGatewayBackend};\n"
        )
        (nested / "backend.rs").write_text(
            "mod interface;\nmod starknet;\nmod rpc;\n"
            "pub use self::interface::GatewayBackend;\n"
            "pub use self::starknet::StarknetGatewayBackend;\n"
        )
        (nested / "backend").mkdir()
        (nested / "backend/interface.rs").write_text(
            "pub trait GatewayBackend {}\npub trait InternalBackend {}\n"
        )
        (nested / "backend/starknet.rs").write_text("pub struct StarknetGatewayBackend;\n")
        (nested / "backend/rpc.rs").write_text("pub fn helper() {}\n")
        assert is_exported_crate_source("crates/nested/src/backend.rs", root)
        assert is_exported_crate_source("crates/nested/src/backend/interface.rs", root)
        assert is_exported_crate_source("crates/nested/src/backend/starknet.rs", root)
        assert not is_exported_crate_source("crates/nested/src/backend/rpc.rs", root)
        assert exported_item_filter_for_source(
            "crates/nested/src/backend/interface.rs", root
        ) == {"GatewayBackend"}
        nested_iface = filter_public_surface(
            extract_public_surface((nested / "backend/interface.rs").read_text()),
            exported_item_filter_for_source("crates/nested/src/backend/interface.rs", root),
        )
        assert any("GatewayBackend" in s for s in nested_iface)
        assert not any("InternalBackend" in s for s in nested_iface)

        nested_group = root / "crates/nested_group/src"
        nested_group.mkdir(parents=True)
        (nested_group / "lib.rs").write_text(
            "mod backend;\n"
            "pub use backend::{interface::{GatewayBackend, DeployExecution}};\n"
        )
        (nested_group / "backend.rs").write_text("mod interface;\n")
        (nested_group / "backend").mkdir()
        (nested_group / "backend/interface.rs").write_text(
            "pub trait GatewayBackend {}\n"
            "pub struct DeployExecution;\n"
            "pub trait Hidden {}\n"
        )
        assert is_exported_crate_source(
            "crates/nested_group/src/backend/interface.rs", root
        )
        assert exported_item_filter_for_source(
            "crates/nested_group/src/backend/interface.rs", root
        ) == {"GatewayBackend", "DeployExecution"}
        nested_group_surface = filter_public_surface(
            extract_public_surface(
                (nested_group / "backend/interface.rs").read_text()
            ),
            exported_item_filter_for_source(
                "crates/nested_group/src/backend/interface.rs", root
            ),
        )
        assert any("GatewayBackend" in s for s in nested_group_surface)
        assert any("DeployExecution" in s for s in nested_group_surface)
        assert not any("Hidden" in s for s in nested_group_surface)

        selective = root / "crates/selective/src"
        selective.mkdir(parents=True)
        (selective / "lib.rs").write_text(
            "mod crypto;\npub use crypto::{decrypt_as_auditor, encrypt_for_auditor};\n"
        )
        (selective / "crypto.rs").write_text(
            "\n".join(
                [
                    "pub const NONCE_SIZE: usize = 24;",
                    "pub fn encrypt_for_auditor() {}",
                    "pub fn decrypt_as_auditor() {}",
                    "pub fn derive_shared_secret() {}",
                ]
            )
            + "\n"
        )
        assert is_exported_crate_source("crates/selective/src/crypto.rs", root)
        assert exported_item_filter_for_source("crates/selective/src/crypto.rs", root) == {
            "decrypt_as_auditor",
            "encrypt_for_auditor",
        }
        selective_surface = filter_public_surface(
            extract_public_surface((selective / "crypto.rs").read_text()),
            exported_item_filter_for_source("crates/selective/src/crypto.rs", root),
        )
        assert any("encrypt_for_auditor" in s for s in selective_surface)
        assert any("decrypt_as_auditor" in s for s in selective_surface)
        assert not any("NONCE_SIZE" in s for s in selective_surface)
        assert not any("derive_shared_secret" in s for s in selective_surface)

        client_utils = "crates/client/src/wallet/utils.rs"
        client_wallet_mod = "crates/client/src/wallet/mod.rs"
        client_discovery = "crates/client/src/discovery.rs"
        assert not is_exported_crate_source(client_utils, repo_root())
        assert is_exported_crate_source(client_wallet_mod, repo_root())
        assert is_exported_crate_source(client_discovery, repo_root())
        assert is_exported_crate_source(
            "crates/gateway/src/backend/interface.rs", repo_root()
        )
        assert is_exported_crate_source(
            "crates/gateway/src/backend/starknet.rs", repo_root()
        )
        assert not is_exported_crate_source(
            "crates/gateway/src/backend/rpc.rs", repo_root()
        )
        assert exported_item_filter_for_source(
            "crates/gateway/src/backend/interface.rs", repo_root()
        ) == {"DeployExecution", "GatewayBackend"}
        # sdk::crypto is `pub mod`, so helpers remain part of the public module surface.
        assert exported_item_filter_for_source(
            "crates/sdk/src/crypto.rs", repo_root()
        ) is None
        assert "Gateway" in exported_type_names_for_crate(
            "crates/gateway/src/accounts.rs", repo_root()
        )
        gateway_accounts = (repo_root() / "crates/gateway/src/accounts.rs").read_text()
        gateway_types = exported_type_names_for_crate(
            "crates/gateway/src/accounts.rs", repo_root()
        )
        gateway_surface = frozenset(
            sig
            for sig in filter_public_surface(
                extract_public_surface(gateway_accounts), gateway_types
            )
            if sig.startswith("impl ")
        )
        assert any("deploy_account" in sig for sig in gateway_surface)
        changed_accounts = gateway_accounts.replace(
            "deploy_account(", "deploy_account_v2(", 1
        )
        changed_surface = frozenset(
            sig
            for sig in filter_public_surface(
                extract_public_surface(changed_accounts), gateway_types
            )
            if sig.startswith("impl ")
        )
        assert gateway_surface != changed_surface

        inherent_priv = root / "crates/inherent_priv/src"
        inherent_priv.mkdir(parents=True)
        (inherent_priv / "lib.rs").write_text(
            "mod helpers;\npub use helpers::PublicApi;\n"
        )
        (inherent_priv / "helpers.rs").write_text("pub struct PublicApi;\n")
        (inherent_priv / "methods.rs").write_text(
            "use crate::PublicApi;\n"
            "impl PublicApi {\n"
            "    pub fn run(&self) {}\n"
            "}\n"
        )
        (inherent_priv / "lib.rs").write_text(
            "mod helpers;\nmod methods;\npub use helpers::PublicApi;\n"
        )
        assert not is_exported_crate_source(
            "crates/inherent_priv/src/methods.rs", root
        )
        assert "PublicApi" in exported_type_names_for_crate(
            "crates/inherent_priv/src/methods.rs", root
        )
        methods_text = (inherent_priv / "methods.rs").read_text()
        methods_types = exported_type_names_for_crate(
            "crates/inherent_priv/src/methods.rs", root
        )
        methods_surface = frozenset(
            sig
            for sig in filter_public_surface(
                extract_public_surface(methods_text), methods_types
            )
            if sig.startswith("impl ")
        )
        assert any("run" in sig for sig in methods_surface)
        assert methods_surface != frozenset(
            sig
            for sig in filter_public_surface(
                extract_public_surface(methods_text.replace("run(", "run_v2(", 1)),
                methods_types,
            )
            if sig.startswith("impl ")
        )


def _assert_file_size_ratchet_checks() -> None:
    import tempfile

    head = {
        "soft_limit": 350,
        "hard_limit_new_files": 500,
        "files": [
            {"path": "crates/old/src/lib.rs", "lines": 400},
            {"path": "crates/new/src/huge.rs", "lines": 600},
        ],
    }
    base_known = {"crates/old/src/lib.rs": 400}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        old = root / "crates/old/src"
        new = root / "crates/new/src"
        old.mkdir(parents=True)
        new.mkdir(parents=True)
        (old / "lib.rs").write_text("\n" * 400)
        (new / "huge.rs").write_text("\n" * 600)

        # Existing-on-base but newly baselined over hard_new → fail.
        code, lines = check_file_size_ratchet(head, root, base_known=base_known)
        assert code == 1
        assert any("hard size limit" in line for line in lines)
        assert any("crates/new/src/huge.rs" in line for line in lines)

        # Without base baseline/ref, grandfathered known files are not re-checked.
        code, lines = check_file_size_ratchet(head, root, base_known=None, base_ref=None)
        assert code == 0
        assert any(line.startswith("file-size ratchet ok") for line in lines)

        unbaselined = root / "crates/fresh/src"
        unbaselined.mkdir(parents=True)
        (unbaselined / "big.rs").write_text("\n" * 501)
        code, lines = check_file_size_ratchet(head, root, base_known=base_known)
        assert code == 1
        assert any("hard size limit" in line for line in lines)

        # Brand-new file over hard_new is rejected even when baselined, when
        # base_ref reports the path as absent (simulate with a bogus ref and
        # direct path_exists override via missing base_ref semantics: use a
        # base_ref that makes cat-file fail for the new path).
        # Here we call with base_ref set to an empty tree-ish that won't have
        # the path: use HEAD with a synthetic relative path check by temporarily
        # pointing base_ref at a commit that lacks crates/new.
        # Simpler: monkey-check via path_exists_on_ref returning False when
        # base_ref is "__missing__" (git cat-file fails).
        code, lines = check_file_size_ratchet(
            head, root, base_known=None, base_ref="__missing_ref__"
        )
        assert code == 1
        assert any("crates/new/src/huge.rs" in line for line in lines)
        assert any("baselining does not waive" in line for line in lines)


def _assert_mask_dep_versions_checks() -> None:
    sep = _ENTRY_SEP

    def same(before: str, after: str) -> bool:
        return mask_dep_versions(before) == mask_dep_versions(after)

    # Version-only bumps compare equal, whatever the TOML spelling.
    exempt = [
        (f'foo{sep}foo = "1"', f'foo{sep}foo = "2"'),
        (f'foo{sep}foo = "1" # pinned', f'foo{sep}foo = "2" # pinned'),
        (f"foo{sep}\"foo\" = '1'", f"foo{sep}\"foo\" = '2'"),
        (f"foo{sep}foo = {{ version = '1' }}", f"foo{sep}foo = {{ version = '2' }}"),
        (
            f'foo{sep}foo = {{ version = "1", optional = true }}',
            f'foo{sep}foo = {{ version = "2", optional = true }}',
        ),
        (
            f'[dependencies.foo]{sep}version = "1"{sep}features = ["a"]',
            f'[dependencies.foo]{sep}version = "2"{sep}features = ["a"]',
        ),
    ]
    for before, after in exempt:
        assert same(before, after), (before, after)

    # Anything other than the version requirement still differs.
    strict = [
        (
            f"foo{sep}foo = {{ version = \"1\", path = 'v/version=\"old\"' }}",
            f"foo{sep}foo = {{ version = \"1\", path = 'v/version=\"new\"' }}",
        ),
        (f'foo{sep}foo = {{ version = "1" }}', f'foo{sep}foo = {{ version = "1", features = ["a"] }}'),
        (f'foo{sep}foo = "1"', f'foo{sep}foo = {{ version = "2" }}'),
        (f'[dependencies.foo]{sep}version = "1"', f'[dependencies.foo]{sep}version = "1"{sep}optional = true'),
        (f'foo{sep}foo = {{ git = "u", rev = "a" }}', f'foo{sep}foo = {{ git = "u", rev = "b" }}'),
        (f'foo{sep}foo = {{ package = "a", version = "1" }}', f'foo{sep}foo = {{ package = "b", version = "1" }}'),
        (f'foo{sep}workspace = true', f'foo{sep}workspace = true{sep}features = ["a"]'),
        (f'[features].nats{sep}nats = ["dep:a"]', f'[features].nats{sep}nats = ["dep:b"]'),
    ]
    for before, after in strict:
        assert not same(before, after), (before, after)

    # Dotted fields, as production_dep_entries actually emits them.
    def dotted(lines: str) -> list[str]:
        return production_dep_entries(f"[dependencies]\n{lines}\n")

    assert dotted('foo.version = "1"\nfoo.features = ["a"]') == [
        f'foo{sep}version = "1"{sep}features = ["a"]'
    ]
    for before, after, equal in [
        ('foo.version = "1"\nfoo.features = ["a"]', 'foo.version = "2"\nfoo.features = ["a"]', True),
        ('foo.version = "1"', 'foo.version = "2"', True),
        ('foo.path = "../a"', 'foo.path = "../b"', False),
        ('foo.git = "https://a"', 'foo.git = "https://b"', False),
        ('foo.version = "1"\nfoo.features = ["a"]', 'foo.version = "1"\nfoo.features = ["b"]', False),
    ]:
        got = [mask_dep_versions(e) for e in dotted(before)] == [
            mask_dep_versions(e) for e in dotted(after)
        ]
        assert got == equal, (before, after)

    # A body that does not parse is compared verbatim.
    assert mask_dep_versions(f'foo{sep}foo = "1') == f'foo{sep}foo = "1'


if __name__ == "__main__":
    _assert_surfaces_self_checks()
    _assert_file_size_ratchet_checks()
    _assert_mask_dep_versions_checks()
