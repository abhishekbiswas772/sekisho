# Scanning JavaScript and TypeScript

`sekisho scan js` looks for places where text written by a model reaches a dangerous call, such as `exec` or `innerHTML`.
It parses the code. It never runs, imports or downloads it.

```
sekisho scan js src/
sekisho scan js src/ --format sarif
sekisho scan all            # includes JavaScript and TypeScript
```

It reads `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.mts` and `.cts` files.

## What it looks for

Model output comes from: `openai`, `@anthropic-ai/sdk`, `@google/genai`, the `ai` package and its React hooks, LangChain
models and tools, MCP tool handlers, and `fetch` or `axios` calls to a known model address.

| Rule | Reported when model output reaches |
|---|---|
| SEK-P2X-CMD-101 | `child_process` commands, a program name, or a shell or interpreter script |
| SEK-P2X-CODE-101 | `eval`, `Function`, `vm`, `import()` or `require()` |
| SEK-P2X-SQL-101 | the text of a SQL query |
| SEK-P2X-FILE-101 | the path of a file operation |
| SEK-P2X-URL-101 | the address of a request |
| SEK-P2X-WEB-101 | `innerHTML`, `dangerouslySetInnerHTML` or an HTML response |

It follows values through assignments, destructuring, templates, `await`, `.then`, `.map`, function parameters and results,
class fields, and imports with a relative path such as `./lib`.

These count as safe:

- SQL with bound parameters, and tagged templates such as Prisma's `$queryRaw`
- `execFile` or `spawn` with a fixed program, an argument array and no shell
- a check against a fixed list, an equality check, or a regular expression that covers the whole value, when a failed check leaves
- `path.basename`, or a resolved path checked against its root folder
- a URL with a fixed host, or a hostname checked against a list
- DOMPurify and similar libraries, and `textContent`

## Files that are left out

`node_modules`, build output and tool caches are left out, as in the Python scan.
Minified and bundled files are also left out, because their sources are normally elsewhere and most repositories hold some.
Each one is listed as an "info" finding, which does not fail the scan.
A file can be made to look minified on purpose, so use `--no-skip` in a gate for code you do not trust. It reads these files too.

A file that does not parse, is too large, is nested too deeply or keeps the parser busy for more than 20 seconds gives an
"incomplete" finding. So does code whose calls are too tangled to follow to the end: the source of `npm` itself is one example,
although it calls no model. With no worse finding, the scan then ends with exit code 3.

## Accepting a finding

Put a comment on the line of the dangerous call. It needs an owner and a last day, at most 180 days ahead:

```js
exec(command); // sekisho: ignore[SEK-P2X-CMD-101] owner=platform until=2030-01-31
```

The finding stays in the report with low severity.

## What it misses

- Imports by package name or path alias, such as `@/lib/run`. Only relative imports are followed.
- Code inside `.vue`, `.svelte`, `.astro` and `.html` files.
- Model output that is stored in a database, file or queue and read back later.
- Model libraries it does not know, and wrappers from other packages.
- Prototype changes, `Proxy`, and most code that builds property names at run time.

No finding does not mean the code is safe.

## How it was measured

`benchmarks/p2x_js.txt` holds 47 vulnerable and 48 safe examples, and `sekisho eval` runs them.
They were written together with the rules, so they are development cases, not a blind test.
Expect lower results on other code.
