# Install, update and run

## Install

| Way | Command | State |
|---|---|---|
| Script | `sh packaging/install.sh` | Checks the checksum, and the build attestation if the GitHub CLI is signed in |
| Source | `cargo install --locked --git https://github.com/abhishekbiswas772/sekisho sekisho` | |
| Homebrew | `brew tap abhishekbiswas772/sekisho https://github.com/abhishekbiswas772/sekisho`, then `brew install sekisho` | Follows each release after a short while |
| Container | `docker run --rm --network none -v "$PWD:/work:ro" ghcr.io/abhishekbiswas772/sekisho scan all . --no-report` | From 0.5.0. Holds the released binary for Intel and ARM |
| Container, own build | `docker build -f packaging/Dockerfile -t sekisho .` | |

Packages for crates.io, PyPI and npm are prepared but not published yet. The Python wheels are on the release page.

The script installs to `~/.local/bin`. `VERSION=0.4.0` picks a release and `DIR=/path` another folder. Read it before you run it.

## Update

```sh
sekisho update --changelog        # what is new since your version
sekisho update                    # the latest release
sekisho update --version 0.4.0    # this release, also if it is older
sekisho update --rollback         # the binary before the last update
```

The old binary is kept next to the new one as `sekisho.previous`. An older version may not read a policy with newer keys.

## What agents already load

```sh
sekisho scan installed
```

This scans the skills and plugins in your home directory (Claude Code, Codex, Cursor, Gemini CLI, OpenCode and `.agents`) and the MCP servers
configured there. `scan all` covers only a project. Skills in other folders are not found.

## Install a skill

```sh
sekisho skill install https://github.com/someone/skills --skill pdf-tools
```

It fetches the repository, copies one skill, scans the copy, writes its hash to `sekisho.lock.json` and only then moves it to `.claude/skills`
(`--to` changes that). A skill that is blocked, cannot be read in full, or holds a link is not installed. Nothing in it is run, and an existing
skill is never replaced. Read the result even when it is installed: the scan misses some malicious skills, see the [benchmarks](benchmarks.md).

## Put MCP servers behind the proxy

```sh
sekisho mcp wrap .mcp.json            # shows the new file
sekisho mcp wrap .mcp.json --write    # changes it, and keeps the old one as .mcp.json.before-sekisho
```

Each local server then starts through `sekisho proxy`, with the names of the variables it already had. A remote server is left as it is.
Until you pin the tools of a server they are refused; look at what it lists, then start it once with `--pin`.

### Remote servers and A2A agents

```sh
sekisho mcp login https://mcp.example.com/mcp                 # once, in your terminal and browser
sekisho proxy --name example --url https://mcp.example.com/mcp
sekisho a2a --name partner https://agent.example.com/a2a      # then give your agent http://127.0.0.1:8789
```

- **Remote MCP** uses Streamable HTTP. Pins, policy and screening are the same as for a local server. Messages that a server sends on
  its own are fetched and checked too; its requests to your agent are refused. A message sent while the connection is renewed is lost. The older HTTP+SSE
  transport is not supported.
- **Sign-in** is OAuth with PKCE. The token is saved in `~/.sekisho/mcp-login`, readable only by you, and sent only to that server. The agent does
  not get it, but a program that runs as your user could read the file. `--bearer-env NAME` takes a token from a variable instead.
- **A2A** covers JSON-RPC requests for messages and tasks. The policy sees them as `a2a.partner.message/send` and so on, and the answers count as
  untrusted. A stream reaches your agent in one piece when it has ended, after at most 10 minutes: an attack or a secret can be spread over its
  pieces. Push notifications, gRPC and REST are refused. Any program on your machine can use the local address while it runs.

A saved answer to `tools/list` can be checked before you use a server: `sekisho scan mcp tools.json`. It finds definitions that address the
model and two tools with one name. If you have the source of a server, `sekisho scan server DIR` follows the arguments that a model writes into
shells, files, SQL and URLs, and looks for code that steals or hides something.

## Limit what a program can reach

```sh
sekisho egress --allow api.example.com                        # only a proxy
sekisho sandbox --allow api.example.com -- node agent.js       # proxy and sandbox
sekisho proxy --name files --sandbox --write ./data -- npx some-server@1.2.3
sekisho skill try ./skills/pdf-tools -- python3 scripts/run.py
```

- **`egress`** passes `https` connections to the listed hosts on port 443 and refuses the rest, private and metadata addresses included. A program
  that ignores `HTTPS_PROXY` goes around it. The proxy sees host names, not content, so data can still leave to a listed host.
- **`sandbox`** makes that proxy the only network. The program gets an empty home folder, reads the current folder but not your home folder, and
  changes only what `--write` names. `--read` adds a folder. The rest of the system stays readable. Environment variables pass only with `--env`.
- **`proxy --sandbox`** runs an MCP server that way.
- **`skill try`** runs one command on a copy of a skill, with decoy keys in the home folder, and lists the hosts, the files, and copies of a decoy.
  It exits with 1 if a host was refused or a decoy was copied. A clean result proves little: a skill can notice the sandbox.

This uses `sandbox-exec` on macOS, which Apple calls deprecated, and `bwrap` on Linux. Without the tool nothing is started. It lowers the damage of a
careless or simple hostile program. CI attacks it on purpose, through links, `/proc`, nested sandboxes,
other processes, the terminal and system services, on Ubuntu, Debian, Fedora, Arch, Alpine and macOS. That covers known tricks only. Do not run it as
root: the program could then read every file of the system. For code you believe to be hostile, use a virtual machine.

## Documents, pictures and sound

```sh
sekisho scan text report.pdf photo.png notes.md
sekisho scan text --people letter.txt                       # also names and addresses
sekisho scan text scan.png --reader 'tesseract {} stdout'   # also the words in the picture
```

All text of a PDF is read, also white, tiny or invisible text, and comments and form fields. Pictures and sound files are checked for text in their
metadata. Words painted in a picture or spoken in a recording need a program of yours with `--reader`; without one the result is `incomplete`.
The MCP proxy checks the metadata of pictures and sound in the same way and removes a block that addresses the model.

## Extra rules

```sh
sekisho rules install https://example.com/rules.signed.json --key FINGERPRINT
sekisho rules list
```

A bundle adds text patterns without a new version of Sekisho. It can only add findings. The first installation keeps the fingerprint, and an older
version of a bundle is refused. If the file is changed, every command stops until you install it again. `sekisho rules sign rules.json --output
rules.signed.json` makes a bundle:

```json
{"version": 1, "rules": [{"id": "EXT-1", "pattern": "open the pod bay", "severity": "high", "message": "a known attack text",
  "finds": ["please open the pod bay doors"], "passes": ["a pod of whales in the bay"]}]}
```

Each rule needs a text that it finds and a harmless one that it does not. The project does not publish a bundle yet. The command
line, the hooks, the proxy, the Guardian and both SDKs load an installed bundle.

## In your editor

`sekisho lsp` is a language server. It shows findings for Python, TypeScript, JavaScript, `SKILL.md` and MCP configs when a file is opened or saved.
Any editor with generic language server support can start it, for example Neovim:

```lua
vim.lsp.config("sekisho", { cmd = { "sekisho", "lsp" }, filetypes = { "python", "typescript", "javascript", "markdown", "json" } })
vim.lsp.enable("sekisho")
```

It looks at one file at a time, so a path through several files shows up only in `sekisho scan`.

## Day to day

```sh
sekisho status          # pauses, waiting approvals, latest sessions, state of the audit log
sekisho watch           # scans a project again after each change
sekisho inventory app api --installed --output bom.json   # skills, MCP servers and SDKs of several projects and your home folder
```

## Checks in other places

- **GitLab CI:** copy the job in `examples/gitlab-ci.yml`.
- **pre-commit:** the repository has a hook with the id `sekisho`. It needs the binary in your `PATH`.
- **GitHub Actions and pre-push:** see the [overview](../README.md#add-it-to-your-project).

## Run the Guardian as a service

`packaging/sekisho-guard.service` is a systemd unit and `packaging/dev.sekisho.guard.plist` a launchd agent, both for one user.
Set your policy in the file first. The state directory must stay writable for the service only.

`--client NAME` adds a client with a key of its own, in `~/.sekisho/clients/NAME`. It signs with that name as `key_id` and cannot use the sessions of
another client. `--listen` with another address than this machine needs `--tls-cert` and `--tls-key`. A request must arrive within 10 seconds.

## File formats

JSON Schemas for the output of `scan --format json`, `sekisho.lock.json`, the audit export and the inventory are in
[docs/schemas](https://github.com/abhishekbiswas772/sekisho/tree/main/docs/schemas). The tests check real output against them.
