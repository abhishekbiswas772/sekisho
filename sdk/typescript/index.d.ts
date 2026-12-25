export type Channel = "user_message" | "retrieval" | "memory" | "tool_result" | "agent_message" | "model_output";

export interface Signal {
  rule: string;
  category: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  message: string;
  span: [number, number] | null;
  entity: string | null;
}

export interface Decision {
  disposition: "allow" | "modify" | "ask" | "deny";
  allowed: boolean;
  reasons: string[];
  /** Use this in place of the original. */
  value: any;
  signals: Signal[];
  action_hash: string | null;
  approval_id: string | null;
  trusted_output: boolean;
}

export class Denied extends Error {
  readonly decision: Decision;
}
export class ApprovalRequired extends Denied {}
export class SinkViolation extends Error {}

export class Guard {
  constructor(policy: string, state: string, options?: { binary?: string });
  close(): void;
  startSession(options?: { session?: string; agent?: string; intent?: string; tools?: string[] }): Promise<string>;
  endSession(session: string): Promise<null>;
  inspect(session: string, content: unknown, channel: Channel, options?: { trusted?: boolean }): Promise<Decision>;
  authorize(session: string, tool: string, args: object): Promise<Decision>;
  call<A extends object, R, X extends unknown[]>(session: string, tool: string, args: A, fn: (args: A, ...rest: X) => R | Promise<R>, ...rest: X): Promise<R>;
  wrap<A extends object, R, X extends unknown[]>(session: string, tool: string, fn: (args: A, ...rest: X) => R | Promise<R>): (args: A, ...rest: X) => Promise<R>;
  wrapTools<T extends Record<string, object>>(session: string, tools: T): T;
  verifyAudit(): Promise<string[]>;
  scan(text: string, channel?: Channel): Promise<Signal[]>;
  checkSql(sql: string, options: { tables: string[]; dialect: "sqlite" | "postgres" | "mysql" }): Promise<string>;
  checkEmail(recipients: string[], subject: string, allow: string[]): Promise<void>;
  safeMarkdown(text: string, hosts?: string[]): Promise<string>;
  safeTerminal(text: string): Promise<string>;
  /** `timeout` is in seconds. */
  fetch(url: string, options: { hosts: string[]; timeout?: number; maxBytes?: number }): Promise<{ status: number; body: Uint8Array }>;
  /** `timeout` is in seconds. */
  runCommand(
    argv: string[],
    allow: Record<string, string[]>,
    options?: { cwd?: string; timeout?: number; maxOutput?: number },
  ): Promise<{ code: number | null; output: Uint8Array }>;
  readFile(root: string, path: string): Promise<Uint8Array>;
  writeFile(root: string, path: string, content: string | Uint8Array, options?: { create?: boolean }): Promise<void>;
}
