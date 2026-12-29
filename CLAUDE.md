# Scout

What stands out on a Mac across the Patina suite's apps, and Follow for one process: Rust (edition 2024),
the same stack as [Redline](https://github.com/7ucardie/Redline). A library with a window (`scout`, and
`App::embedded` for Patina) and `scout-cli`.

## Checks

Run all three before saying a change works, and quote their result:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

They run on macOS and Linux alike: Scout reads JSON, not the kernel. Keep rules and diffs in plain
functions with a fixture test: `findings::find`, `odd_place`, `system_or_app`, `runtime`, `hashes_in`,
`known_hashes`, `follow::snapshot`, `diff`,
`new_startup_items`, `cli::parse`, `report`, `follow_loop` (with a fake `Source`), and for the window
`actions_for`, `contain_links`, `visible`, `menus` and `menu_action`. Fixtures use
documentation addresses (192.0.2.x, 198.51.100.x, 203.0.113.x) and example.com/.net/.org, never real ones.

## Rules

- Code by [ponytail](https://github.com/DietrichGebert/ponytail): the smallest change that fully solves the task.
  In this order: leave it out, reuse what is here, std or macOS itself, a crate already in Cargo.toml, and only
  then new code. No new dependency for a few lines, no option or abstraction nobody asked for; deleting beats
  adding. Never cut checks on input from outside, errors that would lose data, security, accessibility or tests.
- Scout only reads. No call stops, pauses, signals, disables or blocks anything; acting belongs to the
  apps that already can, behind their dialogs, and to Contain (Patina#8). Scout reaches Contain only
  through `Link::ContainProcess`, `ContainFile` and `ContainAddress`, raised by Contain… embedded;
  on its own Scout leaves Contain… out.
- Scout knows none of the other apps' code. Its facts come through `source::Source` as each app's
  `--json` output; `Commands` runs `ignition-cli`, `redline-cli` and `relay-cli`, Patina will hand over
  its own. A new fact is a method there, with the arguments in a plain function.
- Never overclaim: a finding says why it stands out, never that something is malware. An app that could
  not be asked is named, and the result says it is not the whole picture.
- Nothing leaves the Mac: no lookup online. Never a process's command line or environment: the source
  calls never pass `--args`.
- Only `scout-cli --hashes` opens other programs' files, to hash them here, and only those that run or start
  by themselves: Scout is no disk scanner. It always says how many it compared and could not read. `output`,
  which an AI tool reaches through Patina, refuses it: it names a file to read.
- `RuntimeShell` never hands Contain its file: that is `/bin/sh`.
- Follow reads metadata only: sockets, children, open files, startup items. Never contents.
- The window never waits: looking and following run on threads of their own and answer over a channel.
  Embedded it never sets visuals; Patina owns the look. The inspector's buttons and the Finding menu are
  built from `actions_for`, and an action is a line there; none acts on a process.
- `App::embedded`, `logic`, `ui`, `menus`, `menu_action`, `take_links` (and the `Link` it returns, which
  Patina's src/parts.rs maps) and `show_search` are what Patina builds against: change them together
  with Patina. src/menu.rs keeps the other apps' menu types field
  for field.
- src/suite.rs is the Patina suite as an app on its own shows it, the same file in every app: change
  it in all of them at once. Its window and entry are only in the standalone window, never embedded.
- Comment only the why. Update README.md when a finding, option or script changes.
