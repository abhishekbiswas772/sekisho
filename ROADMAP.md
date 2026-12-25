# Roadmap

Not built yet. The order is a guess; an issue with a real use case moves an item up.

**Next: easier to adopt**

- Live tests of the Codex and Gemini CLI hooks, and the rest of the Cursor test
- Installing a skill in one step: fetch, scan, lock, install
- Finding the skills already installed in the home directory, plugins included
- Putting the MCP servers of a project behind the proxy without editing its config by hand
- crates.io, PyPI, Homebrew and Docker packages, and an install script
- Fresh blind sets for skills, TypeScript, names and poisoned MCP tools
- An optional local classifier for text, off by default, that can only make a decision stricter
- More personal data: US and UK national IDs, health identifiers, addresses outside India and the US. Names and addresses in `scan`
- Policy packs: a strict coding agent that trusts no local file, financial services, healthcare
- Published JSON Schemas for scan results, the lockfile, the audit export and the inventory

**Then: wider coverage**

- Egress proxy: an allowlist for HTTP and HTTPS that also blocks private and metadata addresses
- A TypeScript SDK with safe sinks, and adapters for common agent frameworks in TypeScript and Python
- An evidence report that maps the audit export, inventory, policy and benchmark results to OWASP, MITRE ATLAS, DPDP, RBI and EU AI Act items
- Expiry, revocation, key rotation and rollback for signed policies, and signed rule updates
- Audit and inventory export for OpenTelemetry and OCSF
- A scan of MCP server code and of saved tool lists before a server is used
- `sekisho status` and an inventory across projects
- `sekisho update` to a chosen version, back to the last one, and with release notes
- GitLab CI, `pre-commit`, editor diagnostics and a watch mode

**Before 1.0**

- A penetration test by an outside company, with a published summary
- Red-team adapters for promptfoo, garak and AgentDojo, with published results
- The Guardian for several local clients: a key for each, read timeouts, TLS and service files
- A quick start in Hindi, a command reference and migration notes

**After 1.0**

- HTTP transport for the MCP proxy, and OAuth with credentials kept from the agent
- Running a skill in a sandbox to see what it does
- Isolation of MCP server processes
- Agent-to-agent (A2A) messages
- Text hidden in images, audio and PDF layout

**Not planned now**

- A hosted console, single sign-on or fleet management
- Native Windows
