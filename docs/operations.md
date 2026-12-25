# Install, update and run

## Install

| Way | Command | State |
|---|---|---|
| Script | `sh packaging/install.sh` | Checks the checksum, and the build attestation if the GitHub CLI is signed in |
| Source | `cargo install --locked --git https://github.com/abhishekbiswas772/sekisho sekisho` | |
| Container | `docker build -f packaging/Dockerfile -t sekisho .` | Not published; build it yourself |
| Homebrew | `packaging/sekisho.rb` | A formula for your own tap. There is no public tap yet |

The script installs to `~/.local/bin`. `VERSION=0.3.0` picks a release and `DIR=/path` another folder. Read it before you run it.

## Update

```sh
sekisho update --changelog        # what is new since your version
sekisho update                    # the latest release
sekisho update --version 0.3.0    # this release, also if it is older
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

A saved answer to `tools/list` can be checked before you use a server: `sekisho scan mcp tools.json`. It finds definitions that address the
model and two tools with one name.

## Day to day

```sh
sekisho status          # pauses, waiting approvals, latest sessions, state of the audit log
sekisho watch           # scans a project again after each change
```

## Checks in other places

- **GitLab CI:** copy the job in `examples/gitlab-ci.yml`.
- **pre-commit:** the repository has a hook with the id `sekisho`. It needs the binary in your `PATH`.
- **GitHub Actions and pre-push:** see the [overview](../README.md#add-it-to-your-project).

## Run the Guardian as a service

`packaging/sekisho-guard.service` is a systemd unit and `packaging/dev.sekisho.guard.plist` a launchd agent, both for one user.
Set your policy in the file first. The state directory must stay writable for the service only.

## File formats

JSON Schemas for the output of `scan --format json`, `sekisho.lock.json`, the audit export and the inventory are in
[docs/schemas](https://github.com/abhishekbiswas772/sekisho/tree/main/docs/schemas). The tests check real output against them.
