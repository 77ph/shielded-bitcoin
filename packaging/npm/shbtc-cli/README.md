# shbtc-cli

Not an npm package. [shielded-bitcoin](https://github.com/77ph/shielded-bitcoin) is an implementation of Shielded Bitcoin, private transfers on
the Bitcoin L1; its command line, `sb`, is a Rust program built from that repository or installed with
`cargo install shbtc --version <a release's number> --locked`. This package holds the name so that nothing
else can use it; running it prints where the real tool comes from, and installs nothing.
