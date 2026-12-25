// The checks run in the `sekisho` program, which this starts and talks to over its stdin and stdout.
// If that program ends for any reason, every call fails, so a tool never runs without a decision.
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

/** The policy refused the action. */
export class Denied extends Error {
  constructor(decision) {
    super(decision.reasons.join("; "));
    this.name = new.target.name;
    this.decision = decision;
  }
}
/** A person must approve `decision.approval_id`; then repeat the identical call. */
export class ApprovalRequired extends Denied {}
/** The value may not reach the sink. */
export class SinkViolation extends Error {
  constructor(message) {
    super(message);
    this.name = "SinkViolation";
  }
}

const bytes = (hex) => new Uint8Array(Buffer.from(hex, "hex"));

export class Guard {
  #child;
  #waiting = new Map();
  #next = 0;
  #ended = null;

  /** `policy` is a file path or a built-in name; `state` holds keys, approvals and the audit log. */
  constructor(policy, state, { binary = "sekisho" } = {}) {
    this.#child = spawn(binary, ["stdio", "--policy", policy, "--state", state], { stdio: ["pipe", "pipe", "pipe"] });
    let said = "";
    this.#child.stderr.on("data", (text) => (said = (said + text).slice(-2000)));
    const end = (why) => {
      this.#ended ??= new Error(`sekisho is not running: ${why}`);
      for (const { reject } of this.#waiting.values()) reject(this.#ended);
      this.#waiting.clear();
    };
    this.#child.on("error", (e) => end(e.message));
    this.#child.on("close", () => end(said.trim() || "it ended"));
    this.#child.stdin.on("error", () => {}); // "close" follows and says why
    createInterface({ input: this.#child.stdout }).on("line", (line) => {
      let answer;
      try {
        answer = JSON.parse(line);
      } catch {
        this.#child.kill();
        return end("it sent an answer that is not JSON");
      }
      const waiting = this.#waiting.get(answer.id);
      this.#waiting.delete(answer.id);
      this.#hold();
      if (!waiting) return;
      if (answer.error === undefined) waiting.resolve(answer.result);
      else waiting.reject(answer.sink ? new SinkViolation(answer.error) : new Error(answer.error));
    });
    this.#hold();
  }

  // An idle guard must not keep the program alive; one that owes an answer must.
  #hold() {
    const act = this.#waiting.size > 0 ? "ref" : "unref";
    for (const part of [this.#child, this.#child.stdin, this.#child.stdout, this.#child.stderr]) part[act]?.();
  }

  #ask(op, fields) {
    if (this.#ended) return Promise.reject(this.#ended);
    return new Promise((resolve, reject) => {
      const id = this.#next++;
      const line = JSON.stringify({ ...fields, op, id }); // throws on a cycle or a BigInt, before anything runs
      this.#waiting.set(id, { resolve, reject });
      this.#hold();
      this.#child.stdin.write(line + "\n");
    });
  }

  close() {
    this.#child.stdin.end();
  }

  /** `tools`, if given, is a ceiling for the whole session. */
  startSession({ session, agent, intent, tools } = {}) {
    return this.#ask("start_session", { session, agent, intent, tools });
  }
  endSession(session) {
    return this.#ask("end_session", { session });
  }
  /** Screen text or JSON. Forward `value` of the decision, never the original. */
  inspect(session, content, channel, { trusted = false } = {}) {
    return this.#ask("inspect", { session, content, channel, trusted });
  }
  /** Decide one exact action. Run `value` of the decision, never the original arguments. */
  authorize(session, tool, args) {
    return this.#ask("authorize", { session, tool, args });
  }
  verifyAudit() {
    return this.#ask("verify_audit", {});
  }
  scan(text, channel = "tool_result") {
    return this.#ask("scan", { text, channel });
  }

  /** Authorize, run `fn(checkedArgs, ...rest)`, and return the screened result. */
  async call(session, tool, args, fn, ...rest) {
    const decision = await this.authorize(session, tool, args);
    if (!decision.allowed) throw decision.disposition === "ask" ? new ApprovalRequired(decision) : new Denied(decision);
    const trusted = decision.trusted_output;
    let result;
    try {
      result = await fn(decision.value, ...rest);
    } catch (error) {
      // The caller gets the error unchanged, but its text still counts as seen.
      await this.inspect(session, String(error), "tool_result", { trusted });
      throw error;
    }
    return (await this.inspect(session, result ?? null, "tool_result", { trusted })).value;
  }

  /** `fn` behind the guard, with the same shape. For LangChain.js `tool(fn, ...)` and `execute` of the OpenAI Agents SDK. */
  wrap(session, tool, fn) {
    return (args, ...rest) => this.call(session, tool, args ?? {}, fn, ...rest);
  }

  /** A copy of a Vercel AI SDK tool set in which each `execute` goes through the guard. */
  wrapTools(session, tools) {
    const guarded = ([name, tool]) => {
      // The model's provider runs such a tool, or the client does: the guard would never see the call.
      if (typeof tool.execute !== "function") throw new Error(`${name} has no execute function, so it cannot be guarded`);
      return [name, { ...tool, execute: this.wrap(session, name, tool.execute.bind(tool)) }];
    };
    return Object.fromEntries(Object.entries(tools).map(guarded));
  }

  // --- safe sinks: they protect only the calls that go through them ---

  /** Returns the SQL to execute in place of the input. Pair it with a read-only role. */
  checkSql(sql, { tables, dialect }) {
    return this.#ask("check_sql", { sql, tables, dialect });
  }
  /** `allow` holds full addresses, or "@domain" for a whole domain. */
  async checkEmail(recipients, subject, allow) {
    await this.#ask("check_email", { recipients, subject, allow });
  }
  safeMarkdown(text, hosts = []) {
    return this.#ask("safe_markdown", { text, hosts });
  }
  safeTerminal(text) {
    return this.#ask("safe_terminal", { text });
  }
  /** GET over https from a listed host, connecting to the address that was checked. */
  async fetch(url, { hosts, timeout, maxBytes } = {}) {
    const { status, body } = await this.#ask("fetch", { url, hosts, timeout, max_bytes: maxBytes });
    return { status, body: bytes(body) };
  }
  /** `allow` maps a program to patterns; every argument must fully match one. No shell is involved. */
  async runCommand(argv, allow, { cwd, timeout, maxOutput } = {}) {
    const { code, output } = await this.#ask("run_command", { argv, allow, cwd, timeout, max_output: maxOutput });
    return { code, output: bytes(output) };
  }
  /** Reads a file below `root`, refusing every symlink. */
  async readFile(root, path) {
    return bytes(await this.#ask("read_file", { root, path }));
  }
  /** Writes a file below `root`. With `create`, an existing file is an error. */
  async writeFile(root, path, content, { create = false } = {}) {
    await this.#ask("write_file", { root, path, content: Buffer.from(content).toString("hex"), create });
  }
}
