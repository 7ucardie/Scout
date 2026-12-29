<p align="center"><img src="assets/scout.png" width="128" alt="Scout logo"></p>

<h1 align="center">Scout</h1>

What stands out on your Mac, across the other apps of the [Patina](https://github.com/7ucardie/Patina)
suite, and **Follow** for a process you do not trust. Rust and egui, macOS.

Scout reads what [Ignition](https://github.com/7ucardie/Ignition) (startup items),
[Redline](https://github.com/7ucardie/Redline) (processes) and [Relay](https://github.com/7ucardie/Relay)
(connections) already know, and links them: an unsigned launch agent → the process it runs → the hosts it
talks to. It is a tool to look with, not an antivirus: it promises no protection, it shows what stands out
and why.

## What it finds

| Finding | Level | From |
| --- | --- | --- |
| A startup item no identified developer signed | unusual, or worth a look when the signature could not be read; stands out when it runs and talks to the internet | Ignition, linked to Redline and Relay |
| A startup item signed ad hoc, or that starts a script | worth a look | Ignition |
| A startup item whose program is gone | worth a look | Ignition |
| A process running from a temporary folder or Downloads | unusual; stands out when it talks to the internet | Redline, linked to Relay |
| A process running from a hidden folder that is not a usual tool manager (`.cargo`, `.nvm`, `.local`…) | worth a look | Redline |
| A process outside the system and Applications listening on every interface | worth a look; stands out from a temporary or hidden place | Relay |
| A shell started by a language runtime (Node.js, Bun, Deno, Python) | worth a look; unusual when that runtime accepts connections; stands out when the shell itself talks to the internet | Redline, linked to Relay |
| A program that runs or starts by itself and is on your list of SHA-256 hashes (`scout-cli --hashes FILE`) | stands out | Redline, Ignition |

Each finding says why it stands out and which app shows it in full.

**A runtime's shell** is what a server taken over through a flaw in its runtime looks like, and threat
bulletins name it as the thing to watch. It is also what `npm run` and coding agents do all day, so on its
own it is only worth a look.

**A list of hashes** comes from a threat bulletin or a threat feed: any text file with SHA-256 hashes in
it. Scout reads the files of the programs that run or start by themselves and compares, on this machine;
nothing is sent. It does not scan the disk, and an attack script does not match when a runtime runs it: the
program is then the runtime. No match means no match among those programs. Scanning a disk for malware is
the work of XProtect, an EDR, ClamAV or YARA.

## Follow

Pick a process and Scout watches it, every two seconds, and says what is new: connections and listening
ports, child processes, files it opens, and startup items that appear (every fifteen seconds). Metadata
only, as Redline and Ignition see it: never the contents of traffic or files.

## The window

`scout` opens the findings as a table, the most standing out first, with a search and **Only unusual**.
Select one and the inspector shows why it stands out, its process and path, and what you can do: **Follow**,
**Inspect in Redline**, **Show in Ignition**, **Show in Relay**, **Copy Path**, and in Patina
**Contain…** (the Finding menu offers the same). **Look Again** (⌘R) asks the apps again; the status line names any app that could not be asked.
Following opens a panel below with what is new, newest last, and **Stop**. Following goes on while another
section of Patina is on screen: you asked for it.

In Patina, Scout is a section like the others, and its links open the other apps on what you were looking
at. On its own, it asks the apps' command lines and shows a link as the command to run.

**Contain…** hands the finding to [Contain](https://github.com/7ucardie/Contain), the one app of the
suite that acts, with every target it has: its process; the file it is about (the program of a startup
item, a process's executable; not a program that is gone); and each remote address its process talks to,
never a loopback or unspecified one. Contain only fills them in, and asks in its own dialog before
anything happens: for Scout it is a link, never an action. Greyed out when the finding has none of these.
On its own Scout leaves it out, since Contain takes no target from a command line.

## Command line

```sh
scout-cli                          # what stands out
scout-cli --unusual                # only what is unusual or stands out
scout-cli --json
scout-cli --hashes bulletin.txt    # compare running and startup programs with SHA-256 hashes
scout-cli --follow 4821            # watch one process until it ends or Ctrl-C
scout-cli --follow 4821 --seconds 60 --json   # JSON lines
```

`scout-cli` asks `ignition-cli`, `redline-cli` and `relay-cli`, next to it or on the PATH. An app it cannot
ask is named, and the result says it is not the whole picture.

On a Linux server, Scout reads the same three command lines, which now build there too. Each release
has `scout-cli-<version>-linux-amd64.tar.gz` and `-arm64.tar.gz`, listed in `SHA256SUMS`; put it
next to `redline-cli`, `ignition-cli` and `relay-cli` from their releases. Or build all four with
`cargo install --git https://github.com/7ucardie/<App> --bin <app>-cli`.

## Rules

- **Scout only reads.** It never stops, pauses, disables or blocks anything. Acting on what it finds is for
  the apps that already can, behind their dialogs (Redline's Quit, Ignition's Disable), and for
  [Contain](https://github.com/7ucardie/Contain), a separate, optional app that Contain… links to
  ([Patina#8](https://github.com/7ucardie/Patina/issues/8)).
- Nothing leaves the Mac. No lookup online.
- Never a process's command line or environment.

**Flows:** [docs/FLOWS.md](docs/FLOWS.md) walks through looking, a finding, and Scout on a server.

## Build and run

```sh
cargo run --release --bin scout-cli
cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked
```

Scout's library knows none of the other apps' code: it reads their JSON through `source::Source`. So it
builds and is tested on macOS and Linux alike; on Linux, `redline-cli`, `ignition-cli` and `relay-cli`
all build too, so Scout sees the whole picture on a server.

## Part of the Patina suite

Scout works on its own, and is one of the apps of the [Patina suite](https://7ucardie.github.io/Patina/):
Redline (processes), RustDU (disk), Hangar (AI coding projects), Ignition (startup items), Spare
(backups), Relay (network), Scout (what stands out), Lookout (other computers and clusters) and
Contain (acting, after asking). [Patina](https://github.com/7ucardie/Patina) runs them in one window,
with one menu bar and links from one app to another. In Scout on its own, "Part of the Patina suite" at the bottom right of the window lists the
others, opens the ones you have installed and links to the download of the rest; inside Patina it is
not shown. The list is src/suite.rs, the same file in every app.

## Bills of materials

Every CI run stores what the build is made of under its Artifacts (`bom`): an SBOM and a CBOM (the
cryptography the crates and the system programs bring), CycloneDX 1.7, and the SBOM again in 1.6 for
tools that read no newer. They come from Patina's action, `.github/actions/bom`, pinned to a commit;
see [Patina's README](https://github.com/7ucardie/Patina#bills-of-materials). Releases attach them as `scout-<version>.sbom.cdx.json` and so on, listed in `SHA256SUMS`.

## Layout

```
src/lib.rs        the library
src/source.rs     where the facts come from: `Source`, and `Commands`, the apps' command lines
src/findings.rs   the rules: plain functions over the apps' JSON
src/follow.rs     Follow: a snapshot of one process, and what is new between two
src/cli.rs        `scout-cli` (src/bin/scout-cli.rs)
src/gui.rs        the window: `App::embedded` for Patina, `run` on its own (src/main.rs)
src/menu.rs       the menus as data, the same types as the other apps' src/menu.rs
```

A release can also be started from GitHub's Actions tab, on a phone too: Release › Run workflow, with the tag (it must match the version in Cargo.toml). Publishing `patina-scout` to crates.io comes after, by hand, once the release has been tried: Publish › Run workflow publishes the commit of the release whose version is in Cargo.toml, and refuses when that release is not published yet. It needs the repository secret `CARGO_REGISTRY_TOKEN`.

**Where a download comes from.** Every file of a release, `SHA256SUMS` included, has a build attestation from GitHub: proof that this repository's Release workflow made it from the tagged commit. Check one with `gh attestation verify <file> -R 7ucardie/Scout`. It does not replace Apple's signature: the app is signed ad hoc, and macOS asks once before it opens.

## From crates.io

Published as `patina-scout` when a release is made:

```sh
cargo install patina-scout
```

It installs `scout` and `scout-cli`; the library is still called `scout` in Rust code.

## Support

Free and MIT-licensed. If it saves you time, you can
[sponsor the work on GitHub](https://github.com/sponsors/evandervecht?metadata_project=scout).
