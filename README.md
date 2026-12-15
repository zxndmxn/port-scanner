# port-scanner

Fast concurrent TCP port scanner.

**Language:** Go · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- Connect scan with a worker pool, ranges and top-ports
- Banner grab on open ports, timeouts and rate limit
- Text + JSON output

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
