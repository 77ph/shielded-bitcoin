#!/usr/bin/env node
// This package installs nothing: it only says where the real tool comes from.
console.error(
  "shielded-bitcoin is not distributed through npm.\n" +
  "It is an implementation of Shielded Bitcoin (private transfers on the Bitcoin L1); its command line,\n" +
  "sb, is a Rust program: build it from\n" +
  "  https://github.com/77ph/shielded-bitcoin\n" +
  "or install it with:  cargo install shbtc --version <a release's number> --locked\n" +
  "Official sources are that repository, its release tags and the crates it names. Anything else using\n" +
  "this name is not ours."
);
process.exitCode = 1;
