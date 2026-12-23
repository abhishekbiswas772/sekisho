// Sekisho guard for OpenCode 2. Every tool call, tool result and prompt goes through `sekisho hook --agent opencode`.
// If the check fails or takes too long, the tool does not run and an output is withheld.
//
// Install: sekisho hook --agent opencode --print-settings > .opencode/plugins/sekisho.js
import { spawn } from "node:child_process"

const COMMAND = ["sekisho", "hook", "--agent", "opencode", "--policy", "coding-agent"]
const WITHHELD = "[Sekisho withheld this output: it could not be inspected]"

function check(event) {
  return new Promise((resolve, reject) => {
    const child = spawn(COMMAND[0], [...COMMAND.slice(1), "--event", event.hook_event_name], { timeout: 30_000 })
    let out = ""
    let problem = ""
    child.stdout.setEncoding("utf8").on("data", (text) => (out += text))
    child.stderr.setEncoding("utf8").on("data", (text) => (problem += text))
    child.stdin.on("error", () => {}) // the exit code tells what went wrong
    child.on("error", reject)
    child.on("close", (code) => {
      if (code !== 0) return reject(new Error(`Sekisho could not check this: ${problem.trim() || `exit ${code}`}`))
      try {
        resolve(out.trim() ? JSON.parse(out).hookSpecificOutput : undefined)
      } catch (error) {
        reject(error)
      }
    })
    child.stdin.end(JSON.stringify(event))
  })
}

export default {
  id: "sekisho",
  async setup(ctx) {
    const base = (event, name) => ({ hook_event_name: name, session_id: event.sessionID, cwd: ctx.location.directory })

    await ctx.tool.hook("execute.before", async (event) => {
      const answer = await check({ ...base(event, "PreToolUse"), tool_name: event.tool, tool_input: event.input })
      if (answer) throw new Error(answer.permissionDecisionReason ?? "Sekisho denied this call")
    })

    // This hook must not throw: OpenCode has no failure path for it.
    await ctx.tool.hook("execute.after", async (event) => {
      const failed = event.status === "error"
      const shown = failed ? event.error.message : event.result
      let safe = WITHHELD
      let note
      try {
        const answer = await check({ ...base(event, "PostToolUse"), tool_name: event.tool, tool_input: {}, tool_response: shown })
        if (!answer) return
        safe = answer.updatedToolOutput ?? WITHHELD
        note = answer.additionalContext
      } catch {}
      if (failed) {
        event.error.message = [safe, note].filter(Boolean).join("\n\n")
        return
      }
      const result = typeof safe === "string" ? { content: safe } : safe
      const content = typeof result.content === "string" ? [{ type: "text", text: result.content }] : (result.content ?? [])
      event.result = { ...result, content: note ? [...content, { type: "text", text: note }] : content }
    })

    await ctx.session.hook("prompt", async (event) => {
      const answer = await check({ ...base(event, "UserPromptSubmit"), prompt: event.prompt.text })
      if (answer?.additionalContext) event.prompt.text += `\n\n${answer.additionalContext}`
    })
  },
}
