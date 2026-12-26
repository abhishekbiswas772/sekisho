# Roadmap

Not built yet, or built and not proven. The order is a guess; an issue with a real use case moves an item up.

**Next**

- Better detection of injections that read like an ordinary request. The text rules miss most of them, and the first model that was measured refuses too
  much harmless text to be a default
- Live tests of the Codex and Gemini CLI hooks, and the rest of the Cursor test
- First publication on crates.io, PyPI and npm; the release workflow is ready for them
- Blind sets for skills, TypeScript, names, MCP tools and documents, written by someone who has not read the rules

**Then**

- A first published rule bundle, when an attack appears that cannot wait for a release
- OAuth and A2A against servers that other people wrote

**Before 1.0**

- A penetration test by an outside company, with a published summary

**Not planned now**

- A hosted console, single sign-on or fleet management
- Native Windows. WSL should work like Linux, but nobody has tested it
