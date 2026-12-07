# vaelx-audit-core

Core audit record types, `OpenTelemetry` correlation, partial username redaction, query filters, and extensible sink traits.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-audit)

By [x0craft](https://github.com/x0craft).

## Install

```sh
cargo add vaelx-audit-core
```

## What you can do 🧾

**Construct validated `AuditRecord` values without leaking PII.** `AuditRecord::with_user_name` masks email addresses (`wf******@acme.com`) and handles (`al***`) by default while keeping `user_id`, `ip`, `user_agent`, `node`, W3C `OtelContext`, `metadata`, and `dimensions`.

## Licence

[MIT](LICENSE.md)
