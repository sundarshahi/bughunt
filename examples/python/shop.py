"""A tiny codec to fuzz: bytes to hex and back."""


def encode(data: bytes) -> str:
    return data.hex()


def decode(text: str) -> bytes:
    return bytes.fromhex(text)


def first_field(data: bytes) -> int:
    """The planted bug: a length is trusted without being checked."""
    if len(data) >= 2 and data[0] == 0x21:
        return data[2 + data[1]]
    return 0
