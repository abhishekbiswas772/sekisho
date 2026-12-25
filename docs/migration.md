# Moving from 0.3

Most things keep working without a change: policies, lockfiles, pins, approvals, the state directory and the audit log. These need a look:

- **Signed policies.** Version 0.3 cannot read a policy that a newer version signs. Update every machine before you publish a newly signed policy.
  Policies that 0.3 signed still load.
- **New policy keys.** `classifier` is unknown to 0.3, which refuses a policy with a key that it does not know.
- **More personal data is recognised:** US Social Security numbers, UK National Insurance numbers and health identifiers. Under `default: redact`
  they are now redacted, and under `default: block` they are refused. Name a type with `allow` to keep the old behaviour.
- **More addresses are recognised** if your policy turns `postal_address` on.
- **More code is reported.** Arguments of low-level MCP server handlers and MCP resources count as model output. A pipeline can fail on code that
  passed before; review it, or record it in a baseline.
- **Guardian.** A request must arrive within 10 seconds. A request body needs a `Content-Length`. Each answer closes its connection.
- **MCP proxy.** A picture or a sound whose metadata addresses the model is removed.

To go back: `sekisho update --rollback`. The state directory of a newer version can be read by 0.3, apart from what is listed here.
