# Roadmap

Not built yet. The order is a guess; an issue with a real use case moves an item up.

**Next: easier to adopt**

- Live tests of the Codex and Gemini CLI hooks, and the rest of the Cursor test
- Publishing to crates.io, PyPI, a Homebrew tap and a container registry
- Fresh blind sets for skills, TypeScript, names and poisoned MCP tools
- An optional local classifier for text, off by default, that can only make a decision stricter
- Addresses outside India and the US. Names and addresses in `scan`

**Then: wider coverage**

- Egress proxy: an allowlist for HTTP and HTTPS that also blocks private and metadata addresses
- A TypeScript SDK with safe sinks, and adapters for common agent frameworks in TypeScript and Python
- Inventory, policy and benchmark results in the evidence report, and MITRE ATLAS
- Signed rule updates
- A scan of MCP server code
- An inventory across projects
- Editor diagnostics

**Before 1.0**

- A penetration test by an outside company, with a published summary
- Red-team adapters for promptfoo, garak and AgentDojo, with published results
- The Guardian for several local clients: a key for each, read timeouts and TLS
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
