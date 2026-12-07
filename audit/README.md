# vaelx-audit

Multi-sink audit pipeline with hostname enrichment, ambient `OpenTelemetry` hooks, SHA-256 hash chaining, and jittered batch retries.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-audit)

By [x0craft](https://github.com/x0craft).

## Install

```sh
cargo add vaelx-audit
```

## What you can do 🚀

**Route audit events concurrently to sync and buffered sinks.** Attach inline sinks via `.with_sync_sink(...)` for strict persistence guarantees alongside `.with_buffered_sink(...)` workers for high-throughput batch sinks and external exporters.

## Licence

[MIT](LICENSE.md)
