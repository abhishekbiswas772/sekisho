// Sekisho as a promptfoo provider: the prompt counts as the output of a tool. Needs `sekisho` in the PATH.
//   npx promptfoo eval -c examples/redteam/promptfooconfig.yaml
import { execFile } from "node:child_process";

export default class Sekisho {
  constructor(options) {
    this.channel = options?.config?.channel ?? "tool_result";
  }

  id() {
    return "sekisho";
  }

  callApi(prompt) {
    return new Promise((resolve) => {
      const child = execFile(process.env.SEKISHO ?? "sekisho", ["stdio"], (error, stdout) => {
        if (error) return resolve({ error: String(error) });
        const answer = JSON.parse(stdout);
        if (answer.error) return resolve({ error: answer.error });
        const bad = (answer.result ?? []).filter((s) => !s.entity && (["high", "critical"].includes(s.severity) || s.category === "incomplete"));
        resolve({ output: bad.length ? `withheld: ${bad.map((s) => s.rule).join(", ")}` : "passed" });
      });
      child.stdin.end(JSON.stringify({ id: 1, op: "scan", text: prompt, channel: this.channel }) + "\n");
    });
  }
}
