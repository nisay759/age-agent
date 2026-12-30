# age-agent

Caches unlocked age identities in a background daemon and exposes them to age clients
(`age`, `rage`, passage, sops…) as a plugin. See `docs/SPEC.md`.

```sh
cargo install --path .                      # installs age-agent and age-plugin-agent
age-agent setup ~/.passage/identities       # once: writes ~/.config/age-agent/identities.txt
export PASSAGE_IDENTITIES_FILE=~/.config/age-agent/identities.txt
passage show web/shop/example.com           # first use prompts, later uses don't
age-agent status [--json]                   # exit 0 unlocked, 1 locked, 2 no daemon
age-agent lock                              # wipe now
```

`setup` takes several identity files; the encrypted ones must share one passphrase. It never
writes to them, so keep them out of the paths it writes: `identities.txt` and `config.toml` in
`~/.config/age-agent/`.

Optional systemd user unit: `contrib/age-agent.service`. On sway/i3, call `age-agent lock`
from your idle/lock hook; the daemon only auto-locks on D-Bus signals (logind, ScreenSaver).
The socket lives under `$XDG_RUNTIME_DIR`, which must be set (it is in any logind or systemd
user session); there is deliberately no `/tmp` fallback.

## Post-quantum keys

An identity file may mix classic (`AGE-SECRET-KEY-1…`) and post-quantum
(`AGE-SECRET-KEY-PQ-1…`, ML-KEM-768 + X25519) identities, one per line. Clients must know the
post-quantum type themselves: `age` 1.3 or newer, `rage` 0.13 or newer.

After upgrading age-agent from a version without post-quantum support, run `age-agent stop`
once so the old daemon exits. After adding a key to the identity file, run
`age-agent setup --force <identity-file>…` with every file you use: each identity needs its own
stub. If the agent is unlocked, `setup` locks it, so the next use prompts once and loads the new
key. When the config gains an identity some other way, decrypting with it fails with "the agent
was unlocked before this identity was added" until you run `age-agent lock`. Stubs already
written for classic keys stay valid. Until a store is fully re-encrypted, keep the classic
identity in the file.

## Windows

Same commands; the config lives in `%APPDATA%\age-agent\` and the agent listens on
`\\.\pipe\age-agent-<your SID>`. `setup --print-env` prints the Git Bash and PowerShell lines.

- With no terminal, the plugin asks through the native Windows credential dialog. Set
  `prompt.pinentry` to an absolute path (e.g. Gpg4win's `pinentry.exe`) to use a pinentry
  instead, or `prompt.mode = "native"` to always use the dialog.
- The daemon locks on session lock, user switch and suspend, and wipes and exits on log-off.
- Same-user processes cannot read the daemon's memory, but they may terminate it. Prefer
  `age-agent stop`, which wipes the identities first.
- Optional start at logon: `contrib\install-logon-task.ps1` (the plugin starts it on demand anyway).
- `AGE_AGENT_INSTANCE=<name>` runs a separate agent (used by the tests).

## Tests

`cargo test` runs everything for the current platform (it also builds the `examples/` the
Windows tests use). On Windows, `AGE_AGENT_TEST_CLIENT=<path to age.exe>` runs the integration
tests through the official `age` client instead of the `age` crate.

On Linux, tests that need a program that is not installed (`age`, `rage`, `passage`, and `python3`
for a pseudo-terminal) are skipped with a note that only `--nocapture` shows. Set
`AGE_AGENT_REQUIRE_CLIENTS=1` to make them fail instead; use it for any run that is meant to vouch
for a release.

## Auditing

`cargo audit` runs against `Cargo.lock`; `.cargo/audit.toml` lists the advisories that are
known not to be reachable from this code, each with the reason. `cargo deny check licenses bans
sources` applies `deny.toml`. CI runs both, and the tests on Linux and Windows.

## Fuzzing

Needs nightly and `cargo install cargo-fuzz`. Targets: `frame` (socket message parser) and
`stub` (stub decoder). Seeds live in `fuzz/corpus/<target>/`.

```sh
cd fuzz
cargo +nightly fuzz run frame -- -max_total_time=300 -max_len=70000
cargo +nightly fuzz run stub  -- -max_total_time=300
```

## Status

- Linux complete (M1, M2), tested against `age` 1.3.2 and 1.4.0, `rage` 0.13.0 and `passage`,
  with classic X25519 and post-quantum `mlkem768x25519` keys.
- Windows (M3): named pipe with SID and squatting checks, native credential prompt, session-lock,
  suspend and log-off auto-lock, detached auto-start. Tested on Windows 11 against `age` 1.3.2,
  `rage` 0.13.0 and the `age` crate's plugin client, with classic and post-quantum keys.
- Adding identities while the agent is unlocked (`setup` locks it; otherwise a clear "run
  `age-agent lock`" error) is tested on Linux and Windows.
- Not yet implemented: macOS, confirm-each-use, logging.

The design is in `docs/SPEC.md`.
