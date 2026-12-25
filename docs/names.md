# Names and postal addresses

Two data types, `person_name` and `postal_address`, are found by rules. They are off: every built-in policy allows them, and so does
your own policy until it names them. `default: redact` or `default: block` does not turn them on.

```yaml
data:
  default: redact
  person_name: redact
  postal_address: redact
```

`allow`, `redact` and `block` mean the same as for the other data types in [policy.md](policy.md), and a tool can list the types in `allow_data`.

## What is found

- A name after a label for a person, such as `customer_name:`, `Patient name:` or `नाम:`.
- A name after plain `name:`, but only two to four capitalised words that are not words for things (`name: Build and test` is not a name).
- A name after a title (Mr, Mrs, Ms, Dr, Prof, Shri, Smt, श्री, श्रीमती) or after "my name is" and "mera naam".
- An Indian address: a PIN code after a street and a house number, or after one of them and a known city, state or "PIN".
- A US address: a house number and street, then a state and a ZIP code.
- An address in the UK, Ireland, Canada or Australia: a house number and street, then the postal code of that country.
- An address in Germany, Austria or France: street and number in the order of that country, then postal code and town.

## What is not found

- A name in running text without a label or title, a lowercase name after a plain `name:`, and addresses of other countries.
- A name that stands alone in a tool argument. Each argument string is checked by itself, so the key `customer_name` does not count as a label.
- Scans report these types only when asked: `sekisho scan text --people`, or `scan(text, people=True)` in Python.

False alarms happen: a product called `name: Trail Runner` looks like a person. Try the setting on your own data before you use `block`.

The cases in `benchmarks/names.jsonl` were written together with the rules. They guard against regressions and do not measure accuracy on unseen text.
