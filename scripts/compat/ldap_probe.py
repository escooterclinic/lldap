"""Small RFC 4511 client for the harness's fixed, loopback-only probes."""

import io
import re
import socket


def tlv(tag, value):
    if isinstance(value, str):
        value = value.encode()
    size = len(value)
    if size < 128:
        length = bytes([size])
    else:
        raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + value


def read_exact(stream, size):
    value = stream.read(size)
    if len(value) != size:
        raise EOFError("LDAP connection closed")
    return value


def read_tlv(stream):
    tag, size = read_exact(stream, 2)
    if size & 0x80:
        size = int.from_bytes(read_exact(stream, size & 0x7F), "big")
    return tag, read_exact(stream, size)


def filter_wire(expression):
    """Encode the equality, presence, simple substring, AND and OR cases used here."""
    tokens = iter(re.findall(r"\(|\)|[^()]+", expression))

    def encode(token):
        if token in ("&", "|"):
            children = []
            for token_after_operator in tokens:
                if token_after_operator == ")":
                    return tlv(0xA0 if token == "&" else 0xA1, b"".join(children))
                assert token_after_operator == "(", expression
                children.append(encode(next(tokens)))
        name, value = token.split("=", 1)
        assert next(tokens) == ")", expression
        if value == "*":
            return tlv(0x87, name)
        if "*" in value:
            parts = value.split("*")
            pieces = []
            for index, part in enumerate(parts):
                if part:
                    tag = 0x80 if index == 0 else 0x82 if index == len(parts) - 1 else 0x81
                    pieces.append(tlv(tag, part))
            return tlv(0xA4, tlv(0x04, name) + tlv(0x30, b"".join(pieces)))
        return tlv(0xA3, tlv(0x04, name) + tlv(0x04, value))

    assert next(tokens) == "(", expression
    encoded = encode(next(tokens))
    assert next(tokens, None) is None, expression
    return encoded


def result_code(payload):
    tag, code = read_tlv(io.BytesIO(payload))
    assert tag == 0x0A, tag
    return int.from_bytes(code, "big")


class LDAP:
    def __init__(self, host, port):
        self.socket = socket.create_connection((host, port), timeout=5)
        self.stream = self.socket.makefile("rb")
        self.message_id = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.stream.close()
        self.socket.close()

    def send(self, tag, body):
        self.message_id += 1
        identifier = tlv(0x02, bytes([self.message_id]))
        self.socket.sendall(tlv(0x30, identifier + tlv(tag, body)))

    def receive(self):
        tag, payload = read_tlv(self.stream)
        assert tag == 0x30, tag
        body = io.BytesIO(payload)
        identifier = read_tlv(body)
        assert identifier == (0x02, bytes([self.message_id])), identifier
        return read_tlv(body)

    def bind(self, dn, password):
        self.send(0x60, tlv(0x02, b"\x03") + tlv(0x04, dn) + tlv(0x80, password))
        tag, payload = self.receive()
        assert tag == 0x61, tag
        return result_code(payload)

    def search(self, base, filter_text):
        fields = (
            tlv(0x04, base),  # baseObject
            b"\x0a\x01\x02\x0a\x01\x00",  # wholeSubtree, neverDerefAliases
            b"\x02\x01\x00\x02\x01\x00\x01\x01\x00",  # no limits, typesOnly false
            filter_wire(filter_text),
            tlv(0x30, tlv(0x04, "1.1")),  # entry DNs suffice
        )
        self.send(0x63, b"".join(fields))
        entries = 0
        while True:
            tag, payload = self.receive()
            if tag == 0x65:
                return result_code(payload), entries
            assert tag == 0x64, tag
            entries += 1

    def password_modify(self, dn, password):
        fields = tlv(0x80, dn) + tlv(0x82, password)
        self.send(0x77, tlv(0x80, "1.3.6.1.4.1.4203.1.11.1") + tlv(0x81, tlv(0x30, fields)))
        tag, payload = self.receive()
        assert tag == 0x78, tag
        return result_code(payload)
