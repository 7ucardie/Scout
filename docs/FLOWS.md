# Scout: flows

How Scout answers "what stands out?", alone and inside [Patina](https://github.com/7ucardie/Patina). The
diagrams are [Mermaid](https://mermaid.js.org), which GitHub draws.

## Looking

```mermaid
flowchart TD
    A["Look"] --> B["ignition-cli --json<br/>redline-cli --json<br/>relay-cli --json"]
    B --> C{"Every app answered?"}
    C -- "no" --> D["Named: not the whole picture"]
    C -- "yes" --> E["The rules: unsigned startup item,<br/>a script, a missing program,<br/>an odd place, listening everywhere"]
    D --> E
    E --> F["Findings, each with why"]
```

## A finding

```mermaid
flowchart TD
    A["A finding"] --> B{"What next?"}
    B -- "a process" --> C["Inspect in Redline"]
    B -- "a startup item" --> D["Show in Ignition"]
    B -- "its connections" --> E["Show in Relay"]
    B -- "watch it" --> F["Follow"]
    F --> G["Every 2 s: new connections,<br/>children, files; startup items every 15 s"]
    G --> H{"Act?"}
    H -- "yes" --> I["Contain: pause, quarantine, block<br/>(a separate app, behind a dialog)"]
```

## On a server

```mermaid
flowchart LR
    A["Lookout on the Mac"] -- "ssh" --> B["scout-cli --json<br/>on the server"]
    B --> C["redline-cli, ignition-cli,<br/>relay-cli on the server"]
    C --> B --> A
```
