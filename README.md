# LeafFuzz

![LeafFuzz: 1-command plugin security, permission-leak scanner, memory-leak detector, and 500-bot stress tester](resource/LeafFuzz/docs/assets/leaffuzz-header-banner.png)

**1-command plugin & mod security scanner, `LuckPerms` permission-leak finder, GUI menu item-leak & bot stress tester (`1..500` players), post-GC memory-leak detector, and unwired config/command auditor for Paper, Spigot, Folia, Fabric, and NeoForge.**

---

## Quick Start: 3-Step Server & Plugin QC

1. **Install:** Drop `LeafFuzz-<version>.jar` into `plugins/` (Paper, Spigot, Folia) or `mods/` (Fabric, NeoForge) and start the server.
2. **Run a check:** Run `/fuzz check target=<PluginOrModName>` (or `/fuzz check target=TargetA,TargetB` / `/fuzz check players=auto`).
3. **Read the scorecard:** Click `[Open Book Scorecard]` in chat (or run `/fuzz report`) for the 5-stage `PASS`/`WARN`/`FAIL` summary, and open `reports/<target>-qc-report.md` (also exported as `.yml` and `.json`) for minimal bug reproducers, ready-to-paste `LuckPerms`/`commands.yml` fixes, memory-leak findings, and unwired config/command alerts.

---

## How the 5-Stage Automated QC Pass Works

| Stage | What It Checks |
| :--- | :--- |
| **1. Command & Permission Audit** | Walks live Brigadier and Bukkit command trees for both `default` and `op` players (plus hidden subcommands found in bytecode) and flags admin or state-changing subcommands (`reload`, `delete`, `give`, `admin`, `config`) accidentally left open to non-op players, with ready-to-paste `LuckPerms` fixes. |
| **2. Synthetic Player, GUI & Swarm Fuzzing** | Spawns in-game synthetic test players (`1..500`, or `players=auto` to ramp until instability) that test numeric boundary arguments (`-1`, `0`, max int), click GUI menu slots to catch item-stealing bugs, move across chunk borders, and disconnect mid-countdown — then shrinks any failure down to a minimal 1–2 command reproducer. |
| **3. Main-Thread Stall, Sync-Hazard & Exception Guard** | Watches the server log and tick loop for uncaught exceptions, slow ticks (`> 100 ms` outside GC pauses), and blocking main-thread chunk/disk I/O, blaming the exact plugin or mod `.jar` responsible. |
| **4. Post-GC Memory-Leak Screen** | Compares background post-GC heap class histograms across an idle baseline and paced test batches to flag classes that keep growing as players disconnect, while ignoring normal bounded caches. |
| **5. Static Bytecode & Wiring Audit** | Scans target `.jar` bytecode and YAML files without loading classes to flag dead config keys, unregistered event listeners, and hollow or broken commands, cross-checked against live test telemetry. |

---

## Commands & Standalone CLI (`/fuzz`, `/leaffuzz`, `/qc`)

### In-Game & Console Commands
- `/fuzz check [target=<plugin|mod|TargetA,TargetB|all>] [episodes=<n>] [players=<auto|ramp|1..500>] [stage=<all|commands|fuzz|faults|leaks|causal|snapshot>]` — Run the 5-stage QC pass and write `reports/<target>-qc-report.md`, `.yml`, and `.json`.
- `/fuzz report` — Open the interactive in-game written-book scorecard.
- `/fuzz reset [scope=<all|faults|leaks|campaign>]` — Clear recorded fault signatures, memory-leak checkpoints, or campaign state.
- `/fuzz test` — Run LeafFuzz's built-in self-tests (`7` offline checks + `3` live-server canaries).
- `/fuzz reload` — Validate and hot-reload `config.yml`, `messages.yml`, and optional `personas.jsonl`.

### Standalone Terminal CLI (No Server Required)
- `java -jar LeafFuzz.jar triage (--input-dir ./submissions | --jar ./MyPlugin.jar) [--max-pass 200] [--threads <n>] [--out-json triage.json] [--out-csv triage.csv] [--out-md triage.md] [--fail-on-reject]` — Screen a folder of plugin or mod `.jar` files in seconds without booting a server, ranking submissions, flagging hard defects, and listing companion dependencies (`Vault`, `PlaceholderAPI`, `WorldGuard`).
- `java -jar LeafFuzz.jar swarm --host 127.0.0.1 --port 25565 --players auto` — Drive an external TCP bot swarm against a target server to measure capacity (`java -jar LeafFuzz.jar extract-mineflayer` extracts the bundled `bench-swarm.js` script).

---

## Documentation

- [**Storefront Overview (`FRONT_PAGE.md`)**](resource/LeafFuzz/docs/publishing/FRONT_PAGE.md)
- [**Commands & Permissions Reference (`COMMANDS.md`)**](resource/LeafFuzz/docs/admin/COMMANDS.md)
- [**Configuration Reference (`CONFIGURATION.md`)**](resource/LeafFuzz/docs/admin/CONFIGURATION.md)
- [**BIT Diagnostic Codes (`BIT_CODES.md`)**](resource/LeafFuzz/docs/dev/BIT_CODES.md)
- [**Architecture Decision Records (`docs/adr/README.md`)**](resource/LeafFuzz/docs/adr/README.md)
- [**Changelog (`CHANGELOG.md`)**](resource/LeafFuzz/CHANGELOG.md)
