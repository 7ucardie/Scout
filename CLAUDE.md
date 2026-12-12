# Scout

What stands out on a Mac across the Patina suite's apps, and Follow for one process: Rust (edition 2024),
the same stack as [Redline](https://github.com/7ucardie/Redline). A library with `scout-cli`; a window and a
Patina section come next.

## Checks

Run all three before saying a change works, and quote their result:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

They run on macOS and Linux alike: Scout reads JSON, not the kernel. Keep rules and diffs in plain
functions with a fixture test: `findings::find`, `odd_place`, `system_or_app`, `follow::snapshot`, `diff`,
`new_startup_items`, `cli::parse`, `report`, `follow_loop` (with a fake `Source`). Fixtures use
documentation addresses (192.0.2.x, 198.51.100.x, 203.0.113.x) and example.com/.net/.org, never real ones.

## Rules

- Scout only reads. No call stops, pauses, signals, disables or blocks anything; acting belongs to the
  apps that already can, behind their dialogs, and to a separate optional app (Patina#8).
- Scout knows none of the other apps' code. Its facts come through `source::Source` as each app's
  `--json` output; `Commands` runs `ignition-cli`, `redline-cli` and `relay-cli`, Patina will hand over
  its own. A new fact is a method there, with the arguments in a plain function.
- Never overclaim: a finding says why it stands out, never that something is malware. An app that could
  not be asked is named, and the result says it is not the whole picture.
- Nothing leaves the Mac: no lookup online. Never a process's command line or environment: the source
  calls never pass `--args`.
- Follow reads metadata only: sockets, children, open files, startup items. Never contents.
- Comment only the why. Update README.md when a finding, option or script changes.
