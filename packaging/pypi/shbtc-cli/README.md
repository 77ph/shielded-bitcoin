# shbtc-cli

Not a Python package. shielded-bitcoin (private transfers on the Bitcoin L1, an implementation of Shielded Bitcoin) is a Rust program, sb: build it from [the repository](https://github.com/77ph/shielded-bitcoin) or install the command line with
`cargo install shbtc --version <a release's number> --locked`. This package holds the name so that nothing
else can use it: it installs nothing, importing from it raises `ImportError`, and its command, if it has
one, prints where the real tool comes from.
