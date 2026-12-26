# Sekisho for TypeScript and JavaScript

The guard and the safe sinks of [Sekisho](https://github.com/abhishekbiswas772/sekisho), for Node 20 or later. It needs the `sekisho` program
in your `PATH`, or pass `{ binary: "/path/to/sekisho" }`. It has no other dependencies. The package is called
`sekisho-sdk`, because another project owns `sekisho` on npm. It is not published yet; install it from a clone with `npm install ./sekisho/sdk/typescript`.

```js
import { Guard } from "sekisho-sdk";

const guard = new Guard("policy.yaml", "/var/lib/my-agent/sekisho");
const session = await guard.startSession();
const page = await guard.call(session, "docs.search", { q: "refund" }, search); // throws Denied or ApprovalRequired
```

With a framework:

```js
const tools = guard.wrapTools(session, { search: searchTool });             // Vercel AI SDK
const search = tool(guard.wrap(session, "search", run), { name: "search", schema }); // LangChain.js
const search = tool({ name: "search", parameters, execute: guard.wrap(session, "search", run) }); // OpenAI Agents SDK
```

Tools that the model's provider runs, such as hosted web search, never reach your program and cannot be guarded.
If the `sekisho` program ends, every call fails. It never falls back to running a tool without a decision.
