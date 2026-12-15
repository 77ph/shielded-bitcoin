"""Not a Python package. shielded-bitcoin (private transfers on the Bitcoin L1, an implementation of Shielded Bitcoin) is a Rust program, sb.

This package holds the name so that nothing else can use it. It installs nothing:
importing anything from it raises ImportError, and its command (if any) prints where
the real tool comes from.
"""

MESSAGE = (
    "shbtc-cli is not distributed through PyPI.\n"
    "shielded-bitcoin is an implementation of Shielded Bitcoin (private transfers on the Bitcoin L1).\n"
    "Build it from https://github.com/77ph/shielded-bitcoin or install its command line, sb, with:\n"
    "  cargo install shbtc --version <a release's number> --locked\n"
    "Official sources are that repository, its release tags and the crates it names."
)


def main() -> int:
    import sys

    print(MESSAGE, file=sys.stderr)
    return 1


def __getattr__(name):
    raise ImportError(MESSAGE)
