"""Qt-independent display filter parser and evaluator.

Supports Wireshark-style protocol keywords, field comparisons, boolean operators,
parentheses, and strict validation that preserves the previous valid filter on error.

Author: Rajesh Jillella
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from typing import Callable

from .models import PacketRecord


class DisplayFilterError(ValueError):
    """Raised when a display filter expression has invalid syntax or unknown fields."""


@dataclass(frozen=True, slots=True)
class _Token:
    kind: str  # IDENT, STRING, NUMBER, OP, LPAREN, RPAREN, AND, OR, NOT, EOF
    value: str
    pos: int


_PROTOCOL_KEYWORDS = {
    "eth",
    "ethernet",
    "arp",
    "ip",
    "ipv4",
    "ipv6",
    "tcp",
    "udp",
    "icmp",
    "icmpv6",
    "dns",
    "malformed",
    "fragment",
    "encrypted",
    "loopback",
}

_BOOLEAN_FLAG_FIELDS = {
    "tcp.flags.syn": "syn",
    "tcp.flags.ack": "ack",
    "tcp.flags.fin": "fin",
    "tcp.flags.rst": "rst",
    "tcp.flags.psh": "psh",
    "tcp.flags.urg": "urg",
    "tcp.flags.ece": "ece",
    "tcp.flags.cwr": "cwr",
}

_VALID_FIELDS = {
    "ip.addr",
    "ip.src",
    "ip.dst",
    "ip.ttl",
    "ip.proto",
    "ipv6.addr",
    "ipv6.src",
    "ipv6.dst",
    "eth.addr",
    "eth.src",
    "eth.dst",
    "tcp.port",
    "tcp.srcport",
    "tcp.dstport",
    "udp.port",
    "udp.srcport",
    "udp.dstport",
    "port",
    "icmp.type",
    "icmp.code",
    "icmpv6.type",
    "icmpv6.code",
    "dns.qry.name",
    "arp.addr",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
    "frame.len",
    "frame.cap_len",
    "frame.number",
    "length",
    "protocol",
    "info",
    *_BOOLEAN_FLAG_FIELDS.keys(),
}

_INT_FIELDS = {
    "ip.ttl",
    "ip.proto",
    "tcp.port",
    "tcp.srcport",
    "tcp.dstport",
    "udp.port",
    "udp.srcport",
    "udp.dstport",
    "port",
    "icmp.type",
    "icmp.code",
    "icmpv6.type",
    "icmpv6.code",
    "frame.len",
    "frame.cap_len",
    "frame.number",
    "length",
    *_BOOLEAN_FLAG_FIELDS.keys(),
}

_IP_FIELDS = {
    "ip.addr",
    "ip.src",
    "ip.dst",
    "ipv6.addr",
    "ipv6.src",
    "ipv6.dst",
    "arp.addr",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
}

_TOKEN_REGEX = re.compile(
    r"""
    (?P<WS>\s+)
    |(?P<LPAREN>\()
    |(?P<RPAREN>\))
    |(?P<OP>==|!=|>=|<=|>|<|&&|\|\|)
    |(?P<BANG>!)
    |(?P<STRING>"([^"\\]|\\.)*"|'([^'\\]|\\.)*')
    |(?P<WORD>[A-Za-z0-9_.:/\-]+)
    """,
    re.VERBOSE,
)


def _tokenize(expr: str) -> list[_Token]:
    tokens: list[_Token] = []
    pos = 0
    length = len(expr)
    while pos < length:
        match = _TOKEN_REGEX.match(expr, pos)
        if not match:
            raise DisplayFilterError(f"Unexpected character '{expr[pos]}' at position {pos + 1}")
        pos = match.end()
        kind = match.lastgroup
        text = match.group()
        if kind == "WS":
            continue
        if kind == "LPAREN":
            tokens.append(_Token("LPAREN", text, match.start()))
        elif kind == "RPAREN":
            tokens.append(_Token("RPAREN", text, match.start()))
        elif kind == "OP":
            if text == "&&":
                tokens.append(_Token("AND", text, match.start()))
            elif text == "||":
                tokens.append(_Token("OR", text, match.start()))
            else:
                tokens.append(_Token("OP", text, match.start()))
        elif kind == "BANG":
            tokens.append(_Token("NOT", text, match.start()))
        elif kind == "STRING":
            unquoted = bytes(text[1:-1], "utf-8").decode("unicode_escape")
            tokens.append(_Token("STRING", unquoted, match.start()))
        elif kind == "WORD":
            lower = text.lower()
            if lower == "and":
                tokens.append(_Token("AND", lower, match.start()))
            elif lower == "or":
                tokens.append(_Token("OR", lower, match.start()))
            elif lower == "not":
                tokens.append(_Token("NOT", lower, match.start()))
            elif lower == "contains":
                tokens.append(_Token("OP", "contains", match.start()))
            else:
                tokens.append(_Token("WORD", text, match.start()))
    tokens.append(_Token("EOF", "", length))
    return tokens


@dataclass(frozen=True)
class CompiledDisplayFilter:
    """Compiled predicate over PacketRecord."""

    expression: str
    predicate: Callable[[PacketRecord], bool]

    def matches(self, record: PacketRecord) -> bool:
        return self.predicate(record)


class _Parser:
    def __init__(self, tokens: list[_Token]) -> None:
        self.tokens = tokens
        self.idx = 0

    def peek(self) -> _Token:
        return self.tokens[self.idx]

    def consume(self) -> _Token:
        tok = self.tokens[self.idx]
        self.idx += 1
        return tok

    def parse(self) -> Callable[[PacketRecord], bool]:
        node = self._parse_or()
        if self.peek().kind != "EOF":
            tok = self.peek()
            raise DisplayFilterError(f"Unexpected token '{tok.value}' at position {tok.pos + 1}")
        return node

    def _parse_or(self) -> Callable[[PacketRecord], bool]:
        left = self._parse_and()
        while self.peek().kind == "OR":
            self.consume()
            right = self._parse_and()
            l_fn, r_fn = left, right
            left = lambda rec, l=l_fn, r=r_fn: l(rec) or r(rec)
        return left

    def _parse_and(self) -> Callable[[PacketRecord], bool]:
        left = self._parse_not()
        while self.peek().kind == "AND":
            self.consume()
            right = self._parse_not()
            l_fn, r_fn = left, right
            left = lambda rec, l=l_fn, r=r_fn: l(rec) and r(rec)
        return left

    def _parse_not(self) -> Callable[[PacketRecord], bool]:
        if self.peek().kind == "NOT":
            self.consume()
            inner = self._parse_not()
            return lambda rec, f=inner: not f(rec)
        return self._parse_primary()

    def _parse_primary(self) -> Callable[[PacketRecord], bool]:
        tok = self.peek()
        if tok.kind == "LPAREN":
            self.consume()
            inner = self._parse_or()
            if self.peek().kind != "RPAREN":
                raise DisplayFilterError(f"Missing closing ')' for '(' at position {tok.pos + 1}")
            self.consume()
            return inner

        if tok.kind != "WORD":
            raise DisplayFilterError(
                f"Expected protocol or field expression at position {tok.pos + 1}, got '{tok.value or 'end of filter'}'"
            )

        self.consume()
        field_name = tok.value.lower()

        if self.peek().kind == "OP":
            op_tok = self.consume()
            val_tok = self.peek()
            if val_tok.kind not in ("WORD", "STRING"):
                raise DisplayFilterError(
                    f"Expected comparison value after '{op_tok.value}' at position {op_tok.pos + 1}"
                )
            self.consume()
            return _build_comparison(field_name, op_tok.value, val_tok.value)

        # Bare protocol or boolean flag keyword
        if field_name in _PROTOCOL_KEYWORDS:
            return lambda rec, p=field_name: p in rec.protocols
        if field_name in _BOOLEAN_FLAG_FIELDS:
            flag_name = _BOOLEAN_FLAG_FIELDS[field_name]
            return lambda rec, fn=flag_name: "tcp" in rec.protocols and fn in rec.tcp_flags

        raise DisplayFilterError(f"Unknown protocol or field '{tok.value}'")


def _validate_comparison_value(field: str, op: str, raw_value: str) -> int | str:
    if field not in _VALID_FIELDS:
        raise DisplayFilterError(f"Unknown display filter field '{field}'")

    if field in _INT_FIELDS:
        if op == "contains":
            raise DisplayFilterError(f"Operator 'contains' is not valid for numeric field '{field}'")
        try:
            val = int(raw_value, 0)
        except ValueError as exc:
            raise DisplayFilterError(f"Expected integer value for '{field}', got '{raw_value}'") from exc
        if field in ("tcp.port", "tcp.srcport", "tcp.dstport", "udp.port", "udp.srcport", "udp.dstport", "port"):
            if not (0 <= val <= 65535):
                raise DisplayFilterError(f"Port number out of range (0-65535): {val}")
        return val

    if op in (">", ">=", "<", "<="):
        raise DisplayFilterError(f"Numeric operator '{op}' is not valid for field '{field}'")

    if field in _IP_FIELDS and op in ("==", "!="):
        try:
            ip_obj = ipaddress.ip_address(raw_value)
        except ValueError as exc:
            raise DisplayFilterError(f"Invalid IP address '{raw_value}' for '{field}'") from exc
        if field.startswith("ipv6.") and ip_obj.version != 6:
            raise DisplayFilterError(f"Expected IPv6 address for '{field}', got '{raw_value}'")
        if field.startswith(("ip.", "arp.")) and ip_obj.version != 4:
            raise DisplayFilterError(f"Expected IPv4 address for '{field}', got '{raw_value}'")
        return str(ip_obj)

    return raw_value.lower()


def _compare_numeric(actual: int | None, op: str, expected: int) -> bool:
    if actual is None:
        return False
    if op == "==":
        return actual == expected
    if op == "!=":
        return actual != expected
    if op == ">":
        return actual > expected
    if op == ">=":
        return actual >= expected
    if op == "<":
        return actual < expected
    if op == "<=":
        return actual <= expected
    return False


def _compare_text(actual: str | None, op: str, expected: str) -> bool:
    if actual is None:
        return False
    low = actual.lower()
    if op == "==":
        return low == expected
    if op == "!=":
        return low != expected
    if op == "contains":
        return expected in low
    return False


def _build_comparison(field: str, op: str, raw_value: str) -> Callable[[PacketRecord], bool]:
    val = _validate_comparison_value(field, op, raw_value)

    if field == "ip.addr":
        if op == "==":
            return lambda r: r.ip_src == val or r.ip_dst == val
        if op == "!=":
            return lambda r: (r.ip_src is not None or r.ip_dst is not None) and r.ip_src != val and r.ip_dst != val
        return lambda r: _compare_text(r.ip_src, op, str(val)) or _compare_text(r.ip_dst, op, str(val))

    if field == "ip.src":
        return lambda r: _compare_text(r.ip_src, op, str(val))
    if field == "ip.dst":
        return lambda r: _compare_text(r.ip_dst, op, str(val))
    if field == "ip.ttl":
        return lambda r: _compare_numeric(r.ttl, op, int(val))
    if field == "ip.proto":
        return lambda r: _compare_numeric(r.ip_proto, op, int(val))

    if field == "ipv6.addr":
        return lambda r: _compare_text(r.ipv6_src, op, str(val)) or _compare_text(r.ipv6_dst, op, str(val))
    if field == "ipv6.src":
        return lambda r: _compare_text(r.ipv6_src, op, str(val))
    if field == "ipv6.dst":
        return lambda r: _compare_text(r.ipv6_dst, op, str(val))

    if field == "eth.addr":
        return lambda r: _compare_text(r.eth_src, op, str(val)) or _compare_text(r.eth_dst, op, str(val))
    if field == "eth.src":
        return lambda r: _compare_text(r.eth_src, op, str(val))
    if field == "eth.dst":
        return lambda r: _compare_text(r.eth_dst, op, str(val))

    if field == "arp.addr":
        return lambda r: _compare_text(r.arp_psrc, op, str(val)) or _compare_text(r.arp_pdst, op, str(val))
    if field == "arp.src.proto_ipv4":
        return lambda r: _compare_text(r.arp_psrc, op, str(val))
    if field == "arp.dst.proto_ipv4":
        return lambda r: _compare_text(r.arp_pdst, op, str(val))

    if field == "tcp.port":
        if op == "!=":
            return lambda r: "tcp" in r.protocols and r.src_port != int(val) and r.dst_port != int(val)
        return lambda r: "tcp" in r.protocols and (
            _compare_numeric(r.src_port, op, int(val)) or _compare_numeric(r.dst_port, op, int(val))
        )
    if field == "tcp.srcport":
        return lambda r: "tcp" in r.protocols and _compare_numeric(r.src_port, op, int(val))
    if field == "tcp.dstport":
        return lambda r: "tcp" in r.protocols and _compare_numeric(r.dst_port, op, int(val))

    if field == "udp.port":
        if op == "!=":
            return lambda r: "udp" in r.protocols and r.src_port != int(val) and r.dst_port != int(val)
        return lambda r: "udp" in r.protocols and (
            _compare_numeric(r.src_port, op, int(val)) or _compare_numeric(r.dst_port, op, int(val))
        )
    if field == "udp.srcport":
        return lambda r: "udp" in r.protocols and _compare_numeric(r.src_port, op, int(val))
    if field == "udp.dstport":
        return lambda r: "udp" in r.protocols and _compare_numeric(r.dst_port, op, int(val))

    if field == "port":
        if op == "!=":
            return lambda r: (r.src_port is not None or r.dst_port is not None) and r.src_port != int(val) and r.dst_port != int(val)
        return lambda r: _compare_numeric(r.src_port, op, int(val)) or _compare_numeric(r.dst_port, op, int(val))

    if field in _BOOLEAN_FLAG_FIELDS:
        flag_name = _BOOLEAN_FLAG_FIELDS[field]
        return lambda r: "tcp" in r.protocols and _compare_numeric(1 if flag_name in r.tcp_flags else 0, op, int(val))

    if field == "icmp.type":
        return lambda r: _compare_numeric(r.icmp_type, op, int(val))
    if field == "icmp.code":
        return lambda r: _compare_numeric(r.icmp_code, op, int(val))
    if field == "icmpv6.type":
        return lambda r: _compare_numeric(r.icmpv6_type, op, int(val))
    if field == "icmpv6.code":
        return lambda r: _compare_numeric(r.icmpv6_code, op, int(val))

    if field == "dns.qry.name":
        return lambda r: _compare_text(r.dns_qname, op, str(val))

    if field in ("frame.len", "length"):
        return lambda r: _compare_numeric(r.length, op, int(val))
    if field == "frame.cap_len":
        return lambda r: _compare_numeric(r.captured_length, op, int(val))
    if field == "frame.number":
        return lambda r: _compare_numeric(r.number, op, int(val))

    if field == "protocol":
        return lambda r: _compare_text(r.protocol, op, str(val))
    if field == "info":
        return lambda r: _compare_text(r.info, op, str(val))

    raise DisplayFilterError(f"Unsupported display filter field '{field}'")


def compile_display_filter(expression: str) -> CompiledDisplayFilter:
    """Compile a display filter expression, raising DisplayFilterError if invalid."""
    trimmed = expression.strip()
    if not trimmed:
        return CompiledDisplayFilter(expression="", predicate=lambda _rec: True)

    tokens = _tokenize(trimmed)
    predicate = _Parser(tokens).parse()
    return CompiledDisplayFilter(expression=trimmed, predicate=predicate)
