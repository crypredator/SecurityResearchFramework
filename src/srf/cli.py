import argparse
from collections.abc import Sequence
from importlib.metadata import version


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="srf", description="Local Security Research Framework"
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {version('srf')}"
    )
    parser.parse_args(argv)
    parser.print_help()
    return 0
