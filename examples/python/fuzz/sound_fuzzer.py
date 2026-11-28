import os
import sys

import atheris

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
with atheris.instrument_imports():
    import shop


def TestOneInput(data: bytes) -> None:
    # A promise, not just "did not crash": decoding what was encoded gives the original back.
    assert shop.decode(shop.encode(data)) == data


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
