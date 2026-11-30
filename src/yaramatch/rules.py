"""YARA style rule parsing and byte scanning for malware triage.

Analysts keep detection rules as text: a header with optional tags, an
optional meta block, a strings block that may mix text and hex patterns
with modifiers, and one condition expression over those identifiers.
Compiling and scanning is deterministic: the same rule text and the same
bytes always produce the same offsets, in ascending order.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_ASCII_FOLD = bytes.maketrans(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", b"abcdefghijklmnopqrstuvwxyz"
)
_HEX = frozenset("0123456789abcdefABCDEF")
_WORD = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
)
_ESCAPES = {"n": 0x0A, "t": 0x09, "r": 0x0D, "0": 0x00, "\\": 0x5C, '"': 0x22}
_MODIFIERS = frozenset({"nocase", "wide", "ascii", "fullword", "xor"})
_IDENT_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\Z")
_HEADER_RE = re.compile(
    r"rule\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*([A-Za-z0-9_ ]+?))?\s*\{\Z"
)
_TOKEN_RE = re.compile(
    r"\s*(\$\w+|#\w+|\d+|\.\.|==|!=|<=|>=|<|>|[(),]|[A-Za-z_][A-Za-z0-9_]*)"
)
_COMPARE = {
    "==": lambda left, right: left == right,
    "!=": lambda left, right: left != right,
    "<": lambda left, right: left < right,
    "<=": lambda left, right: left <= right,
    ">": lambda left, right: left > right,
    ">=": lambda left, right: left >= right,
}


class RuleError(ValueError):
    """Raised when rule text, a string definition or scan data is invalid."""


@dataclass(frozen=True)
class StringDef:
    """One ``$name = value`` line and its modifiers."""

    ident: str
    kind: str
    body: str
    modifiers: tuple
    xor_from: int = 0
    xor_to: int = 0


@dataclass(frozen=True)
class Alternative:
    """A single concrete byte pattern produced by :func:`compile_string`."""

    pattern: bytes
    mask: bytes | None = None
    nocase: bool = False
    fullword: bool = False
    key: int | None = None


@dataclass(frozen=True)
class Rule:
    """A parsed rule: metadata, string definitions and condition syntax tree."""

    name: str
    tags: tuple
    meta: dict
    strings: dict
    condition: tuple
    source: str


@dataclass(frozen=True)
class Match:
    """One hit inside the scanned buffer."""

    ident: str
    offset: int
    length: int
    key: int | None = None


def _as_bytes(data):
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    raise RuleError("scan data must be bytes")


def _decode_text(body):
    """Decode the escape sequences allowed inside a text string."""
    out = bytearray()
    index = 0
    while index < len(body):
        char = body[index]
        if char != "\\":
            out.extend(char.encode("utf-8"))
            index += 1
            continue
        index += 1
        if index >= len(body):
            raise RuleError("trailing backslash")
        escape = body[index]
        index += 1
        if escape == "x":
            chunk = body[index:index + 2]
            if len(chunk) != 2 or any(char not in _HEX for char in chunk):
                raise RuleError("bad \\x escape")
            out.append(int(chunk, 16))
            index += 2
        elif escape in _ESCAPES:
            out.append(_ESCAPES[escape])
        else:
            raise RuleError("unknown escape")
    return bytes(out)


def _parse_hex(body):
    """Return ``(value, mask)`` units for the tokens of a hex string."""
    units = []
    for token in body.split():
        if len(token) != 2:
            raise RuleError("bad hex token")
        high, low = token[0], token[1]
        if high == "?" and low == "?":
            # Whole byte is arbitrary.
            units.append((0x00, 0x00))
        elif high == "?":
            # ``?5`` fixes the low nibble only.
            if low not in _HEX:
                raise RuleError("bad hex token")
            units.append((int(low, 16), 0x0F))
        elif low == "?":
            # ``5?`` fixes the high nibble only.
            if high not in _HEX:
                raise RuleError("bad hex token")
            units.append((int(high, 16) << 4, 0xF0))
        else:
            if high not in _HEX or low not in _HEX:
                raise RuleError("bad hex token")
            units.append((int(token, 16), 0xFF))
    if not units:
        raise RuleError("empty hex string")
    return units


def _parse_modifiers(text):
    modifiers = set()
    xor_from, xor_to = 0, 0
    for token in text.split():
        if token in ("nocase", "wide", "ascii", "fullword"):
            modifiers.add(token)
        elif token == "xor":
            modifiers.add("xor")
            xor_from, xor_to = 0, 255
        elif token.startswith("xor(") and token.endswith(")"):
            low, sep, high = token[4:-1].partition("-")
            if not sep:
                raise RuleError("bad xor range")
            try:
                xor_from, xor_to = int(low, 0), int(high, 0)
            except ValueError:
                raise RuleError("bad xor range")
            if not 0 <= xor_from <= xor_to <= 255:
                raise RuleError("xor range out of bounds")
            modifiers.add("xor")
        else:
            raise RuleError("unknown modifier")
    return modifiers, xor_from, xor_to


def parse_string_def(line):
    """Parse one ``$ident = "text" modifiers`` or ``$ident = { hex }`` line."""
    text = line.strip()
    if not text.startswith("$"):
        raise RuleError("string definition must start with $")
    ident, sep, rest = text.partition("=")
    if not sep:
        raise RuleError("string definition has no value")
    ident = ident.strip()
    if not _IDENT_RE.match(ident):
        raise RuleError("bad string identifier")
    ident = ident[1:]
    rest = rest.strip()
    if rest.startswith("{"):
        close = rest.find("}")
        if close == -1:
            raise RuleError("unterminated hex string")
        modifiers, xor_from, xor_to = _parse_modifiers(rest[close + 1:])
        body = rest[1:close]
        # Validate the hex tokens up front so a bad definition can never be
        # handed to a later stage.
        _parse_hex(body)
        if modifiers:
            raise RuleError("hex strings take no modifiers")
        return StringDef(
            ident=ident,
            kind="hex",
            body=body,
            modifiers=tuple(sorted(modifiers)),
            xor_from=xor_from,
            xor_to=xor_to,
        )
    if not rest.startswith('"'):
        raise RuleError("string value must be quoted")
    buffer = []
    index = 1
    while index < len(rest):
        char = rest[index]
        if char == "\\":
            if index + 1 >= len(rest):
                raise RuleError("trailing backslash")
            buffer.append(rest[index:index + 2])
            index += 2
            continue
        if char == '"':
            index += 1
            break
        buffer.append(char)
        index += 1
    else:
        raise RuleError("unterminated text string")
    modifiers, xor_from, xor_to = _parse_modifiers(rest[index:])
    body = "".join(buffer)
    # Decode immediately so invalid escapes or an empty body fail at parse time.
    if not _decode_text(body):
        raise RuleError("empty text string")
    return StringDef(
        ident=ident,
        kind="text",
        body=body,
        modifiers=tuple(sorted(modifiers)),
        xor_from=xor_from,
        xor_to=xor_to,
    )


def compile_string(sdef):
    """Expand one string definition into the alternatives that must be searched."""
    if not isinstance(sdef, StringDef):
        raise RuleError("compile_string needs a string definition")
    if sdef.kind == "hex":
        if sdef.modifiers:
            raise RuleError("hex strings take no modifiers")
        units = _parse_hex(sdef.body)
        pattern = bytes(value for value, _ in units)
        mask = bytes(weight for _, weight in units)
        if all(weight == 0xFF for weight in mask):
            mask = None
        return (Alternative(pattern=pattern, mask=mask),)
    base = _decode_text(sdef.body)
    if not base:
        raise RuleError("empty text string")
    modifiers = set(sdef.modifiers)
    nocase = "nocase" in modifiers
    fullword = "fullword" in modifiers
    forms = []
    if "wide" in modifiers:
        if "ascii" in modifiers:
            forms.append(base)
        # Each byte is followed by one zero byte; no terminator is appended.
        forms.append(b"".join(bytes([byte, 0x00]) for byte in base))
    else:
        forms.append(base)
    if "xor" in modifiers:
        keys = list(range(sdef.xor_from, sdef.xor_to + 1))
    else:
        keys = [None]
    alternatives = []
    for form in forms:
        pattern = form.translate(_ASCII_FOLD) if nocase else form
        for key in keys:
            if key is None:
                alternatives.append(
                    Alternative(pattern=pattern, nocase=nocase, fullword=fullword)
                )
            else:
                alternatives.append(
                    Alternative(
                        pattern=bytes(byte ^ key for byte in pattern),
                        nocase=nocase,
                        fullword=fullword,
                        key=key,
                    )
                )
    return tuple(alternatives)


def _match_at(data, folded, pos, alt):
    pattern = alt.pattern
    if alt.mask is not None:
        for index, weight in enumerate(alt.mask):
            if data[pos + index] & weight != pattern[index] & weight:
                return False
        return True
    if alt.nocase:
        return folded[pos:pos + len(pattern)] == pattern
    return data[pos:pos + len(pattern)] == pattern


def _boundary_ok(data, pos, width):
    # Zero bytes (and buffer edges) count as word boundaries.
    if pos > 0 and data[pos - 1] in _WORD:
        return False
    end = pos + width
    if end < len(data) and data[end] in _WORD:
        return False
    return True


def _scan_data(alternatives, data):
    """Return non-overlapping ``(offset, length, key)`` triples in ascending order."""
    folded = data.translate(_ASCII_FOLD)
    hits = []
    pos = 0
    size = len(data)
    while pos < size:
        hit = None
        for alt in alternatives:
            width = len(alt.pattern)
            if width == 0 or pos + width > size:
                continue
            if _match_at(data, folded, pos, alt) and (
                not alt.fullword or _boundary_ok(data, pos, width)
            ):
                hit = (pos, width, alt.key)
                break
        if hit is None:
            pos += 1
        else:
            # Hits of one identifier never overlap: resume at the hit tail.
            hits.append(hit)
            pos += hit[1]
    return hits


def find_matches(sdef, data):
    """Search one compiled string definition and return ``(offset, length, key)``."""
    if not isinstance(sdef, StringDef):
        raise RuleError("find_matches needs a string definition")
    return _scan_data(compile_string(sdef), _as_bytes(data))


def _tokenize(text):
    tokens = []
    index = 0
    while index < len(text):
        match = _TOKEN_RE.match(text, index)
        if not match:
            raise RuleError("bad condition token")
        tokens.append(match.group(1))
        index = match.end()
    if not tokens:
        raise RuleError("empty condition")
    return tokens


class _ConditionParser:
    # Precedence, tightest first: not, and, or.
    def __init__(self, tokens):
        self.tokens = list(tokens)
        self.index = 0

    def parse(self):
        node = self._or()
        if self.index != len(self.tokens):
            raise RuleError("trailing condition tokens")
        return node

    def _peek(self):
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def _next(self):
        token = self._peek()
        if token is None:
            raise RuleError("unexpected end of condition")
        self.index += 1
        return token

    def _expect(self, token):
        got = self._next()
        if got != token:
            raise RuleError("expected %r" % token)

    def _number(self):
        token = self._next()
        if not token.isdigit():
            raise RuleError("expected integer")
        return int(token)

    def _or(self):
        node = self._and()
        while self._peek() == "or":
            self._next()
            node = ("or", node, self._and())
        return node

    def _and(self):
        node = self._unary()
        while self._peek() == "and":
            self._next()
            node = ("and", node, self._unary())
        return node

    def _unary(self):
        if self._peek() == "not":
            self._next()
            return ("not", self._unary())
        return self._primary()

    def _primary(self):
        token = self._peek()
        if token is None:
            raise RuleError("unexpected end of condition")
        if token == "(":
            self._next()
            node = self._or()
            self._expect(")")
            return node
        if token in ("all", "any"):
            return self._quantifier()
        if token in ("true", "false"):
            self._next()
            return ("const", token == "true")
        return self._term()

    def _quantifier(self):
        which = self._next()
        self._expect("of")
        if self._peek() == "them":
            self._next()
            return ("quant", which, None)
        self._expect("(")
        idents = [self._next()]
        while self._peek() == ",":
            self._next()
            idents.append(self._next())
        self._expect(")")
        for ident in idents:
            if not ident.startswith("$"):
                raise RuleError("quantifier needs string identifiers")
        return ("quant", which, [ident[1:] for ident in idents])

    def _term(self):
        token = self._next()
        if token.startswith("$"):
            ident = token[1:]
            node = ("str", ident)
        elif token.startswith("#"):
            ident = token[1:]
            operator = self._next()
            if operator not in _COMPARE:
                raise RuleError("bad count operator")
            node = ("count", ident, operator, self._number())
        else:
            raise RuleError("bad condition term")
        if self._peek() == "at":
            self._next()
            if token.startswith("#"):
                raise RuleError("at takes a string identifier")
            return ("at", ident, self._number())
        if self._peek() == "in":
            self._next()
            if token.startswith("#"):
                raise RuleError("in takes a string identifier")
            self._expect("(")
            low = self._number()
            self._expect("..")
            high = self._number()
            self._expect(")")
            return ("in", ident, low, high)
        return node


def _condition_idents(node, into):
    kind = node[0]
    if kind in ("str", "at", "in"):
        into.add(node[1])
    elif kind == "count":
        into.add(node[1])
    elif kind in ("not",):
        _condition_idents(node[1], into)
    elif kind in ("and", "or"):
        _condition_idents(node[1], into)
        _condition_idents(node[2], into)
    elif kind == "quant" and node[2] is not None:
        into.update(node[2])
    return into


def parse_rule(text):
    """Parse one rule block; section order and identifiers are validated."""
    if not isinstance(text, str):
        raise RuleError("rule text must be a string")
    lines = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("//"):
            continue
        lines.append(stripped)
    if not lines:
        raise RuleError("empty rule text")
    header = _HEADER_RE.match(lines[0])
    if not header:
        raise RuleError("malformed rule header")
    name = header.group(1)
    tags = tuple(header.group(2).split()) if header.group(2) else ()
    meta = {}
    defs = {}
    condition_lines = []
    state = "before_meta"
    closed = False
    for line in lines[1:]:
        if closed:
            raise RuleError("content after rule body")
        if line == "}":
            closed = True
            continue
        if line == "meta:":
            if state != "before_meta":
                raise RuleError("meta section out of order")
            state = "meta"
            continue
        if line == "strings:":
            if state not in ("before_meta", "meta"):
                raise RuleError("strings section out of order")
            state = "strings"
            continue
        if line.startswith("condition:"):
            if state == "condition":
                raise RuleError("duplicate condition section")
            state = "condition"
            condition_lines.append(line[len("condition:"):].strip())
            continue
        if state == "meta":
            key, value = _parse_meta(line)
            if key in meta:
                raise RuleError("duplicate meta key")
            meta[key] = value
        elif state == "strings":
            sdef = parse_string_def(line)
            if sdef.ident in defs:
                raise RuleError("duplicate string identifier")
            defs[sdef.ident] = sdef
        elif state == "condition":
            condition_lines.append(line)
        else:
            raise RuleError("content before any section")
    if not closed:
        raise RuleError("unterminated rule body")
    body = " ".join(part for part in condition_lines if part).strip()
    if not body:
        raise RuleError("rule has no condition")
    condition = _ConditionParser(_tokenize(body)).parse()
    for ident in _condition_idents(condition, set()):
        if ident not in defs:
            raise RuleError("undefined string identifier: $%s" % ident)
    return Rule(
        name=name,
        tags=tags,
        meta=meta,
        strings=dict(defs),
        condition=condition,
        source=text,
    )


def _parse_meta(line):
    key, sep, value = line.partition("=")
    if not sep:
        raise RuleError("malformed meta entry")
    key = key.strip()
    value = value.strip()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        raise RuleError("bad meta key")
    if value.startswith('"'):
        if len(value) < 2 or not value.endswith('"'):
            raise RuleError("unterminated meta string")
        return key, value[1:-1]
    if value in ("true", "false"):
        return key, value == "true"
    if re.fullmatch(r"-?\d+", value):
        return key, int(value)
    raise RuleError("bad meta value")


def scan(rule, data):
    """Return every match of every string of ``rule`` in ``data``."""
    if not isinstance(rule, Rule):
        raise RuleError("scan needs a parsed rule")
    raw = _as_bytes(data)
    matches = []
    for ident in sorted(rule.strings):
        for offset, width, key in _scan_data(compile_string(rule.strings[ident]), raw):
            matches.append(Match(ident=ident, offset=offset, length=width, key=key))
    matches.sort(key=lambda item: (item.offset, item.ident, item.length))
    return matches


def _group(matches):
    grouped = {}
    for match in matches:
        grouped.setdefault(match.ident, []).append(match)
    return grouped


def _eval(node, grouped, strings):
    kind = node[0]
    if kind == "const":
        return node[1]
    if kind == "str":
        return bool(grouped.get(node[1]))
    if kind == "count":
        _, ident, operator, value = node
        return _COMPARE[operator](len(grouped.get(ident, ())), value)
    if kind == "at":
        _, ident, offset = node
        return any(match.offset == offset for match in grouped.get(ident, ()))
    if kind == "in":
        _, ident, low, high = node
        # Both ends of the interval are inclusive.
        return any(low <= match.offset <= high for match in grouped.get(ident, ()))
    if kind == "not":
        return not _eval(node[1], grouped, strings)
    if kind == "and":
        return _eval(node[1], grouped, strings) and _eval(node[2], grouped, strings)
    if kind == "or":
        return _eval(node[1], grouped, strings) or _eval(node[2], grouped, strings)
    if kind == "quant":
        which, idents = node[1], node[2]
        names = list(strings) if idents is None else list(idents)
        if which == "any":
            # Empty set: any is false.
            return any(bool(grouped.get(name)) for name in names)
        # Empty set: all is vacuously true.
        return all(bool(grouped.get(name)) for name in names)
    raise RuleError("unknown condition node")


def evaluate(rule, data):
    """Return whether ``rule`` fires on ``data``."""
    if not isinstance(rule, Rule):
        raise RuleError("evaluate needs a parsed rule")
    return _eval(rule.condition, _group(scan(rule, data)), rule.strings)


def match_report(rules, data):
    """Return ``{rule name: [(ident, offset, length), ...]}`` for firing rules."""
    raw = _as_bytes(data)
    report = {}
    for rule in rules:
        if not isinstance(rule, Rule):
            raise RuleError("match_report needs parsed rules")
        matches = scan(rule, raw)
        if _eval(rule.condition, _group(matches), rule.strings):
            report[rule.name] = [
                (match.ident, match.offset, match.length) for match in matches
            ]
    return {name: report[name] for name in sorted(report)}


def format_alert(report):
    """Render a report as one ``rule ident@offset+length`` line per match."""
    lines = []
    for name in sorted(report):
        for ident, offset, length in report[name]:
            lines.append("%s %s@%d+%d" % (name, ident, offset, length))
    return "\n".join(lines)
