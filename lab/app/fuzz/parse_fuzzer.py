import os
import sys

import atheris

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
with atheris.instrument_imports():
    from receipt import parse


def TestOneInput(data: bytes) -> None:
    parse(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
