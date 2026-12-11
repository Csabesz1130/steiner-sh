# Licence for the prebuilt `steiner` binary

Copyright (c) 2026 Csabesz1130. All rights reserved.

The `steiner` executable published in this repository's releases is proprietary software. It is not covered by the
MIT licence of the files in this repository. This is a plain-language licence written by the publisher, not a
lawyer-reviewed agreement; if your organisation needs formal terms, ask before relying on it.

## What you may do without paying

You may download, install and run the binary, for personal or commercial work, within the free tier:

* compile, `search`, `grep` and `slice` on local `.stnr` graphs of up to 25,000 nodes;
* `steiner xray` (reading the header of a local or remote model file);
* `steiner receipt verify` (verifying a receipt someone else created);
* `steiner init`, `steiner whoami`, `steiner login`.

You may keep and share the `.stnr` files you create. The file format is open (`docs/SPEC.md`, MIT).

## What needs a paid subscription

Features the binary unlocks only with a valid entitlement obtained through `steiner login`:

* graphs above 25,000 nodes and remote `.stnr` files over HTTP Range;
* signed scope policies with redaction (`--scope`, `--trust`) and creating signed receipts;
* binaries, model graphs and traces compiled into a graph;
* the multi-agent swarm and the training gym (Team plan).

An entitlement is personal to the subscribing account and expires; the binary checks it offline.

## What you may not do

* Remove, bypass or tamper with the entitlement check, or use a modified binary to reach paid features.
* Redistribute the binary as part of another product or service, or resell it, without written permission.
  Linking to this repository's releases is fine.
* Reverse engineer the binary, except where applicable law allows it regardless of this text.

## No warranty

The binary is provided "as is", without warranty of any kind. Redaction and scope policies reduce what the tool
returns; they are not a guarantee that no sensitive data can ever be exposed, and a `.stnr` file contains what its
sources contained. The publisher is not liable for damages arising from its use, to the extent the law permits.
