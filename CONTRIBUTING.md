# Contributing

Thank you for your interest in Fraŋkini Share.

- **Issues** are welcome: bugs, devices that do not work, questions about the protocols.
- **Security problems** go through [`SECURITY.md`](SECURITY.md), never a public issue.
- **Pull requests**: this repository is published from Frankini's own repository, one commit per release. A change
  that is accepted is applied there and appears here with the next release, with credit.

When you send code:

- it is under the Mozilla Public License 2.0, like the file it changes; a new file starts with the same header
  (`SPDX-License-Identifier: MPL-2.0`) as the others;
- `cargo fmt --all` and `cargo test --workspace` pass;
- no captures, logs or test data from real devices: they carry names and addresses of people.