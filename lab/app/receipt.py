"""Reads a receipt: a count byte, then that many price bytes."""


def parse(data: bytes) -> int:
    if not data:
        return 0
    count = data[0]
    # Planted: the count is trusted without being checked against what is there.
    return sum(data[1 + i] for i in range(count))
