<!--
Copy this file to docs/testing/windows/reports/YYYY-MM-DD-<hostname>.md and fill
it in. Keep every heading. Paste real output; don't summarize away errors.
-->

# Windows test report

- **Date:**
- **Tester / agent:**
- **Skael commit:** <!-- `git rev-parse --short HEAD` -->
- **Branch:**

## Environment

| Field | Value |
|---|---|
| Windows version | <!-- `winver` / build number --> |
| CPU / arch | |
| Rust toolchain | <!-- `rustc --version` --> |
| Wi-Fi adapter (model) | |
| Adapter chipset | |
| Adapter driver version | |
| Npcap version | <!-- or "not installed" --> |

## Results

| Case | Status | Notes |
|---|---|---|
| T0.1 Toolchain | | |
| T0.2 Build | | |
| T0.3 Unit tests | | passed count: |
| T0.4 probe | | |
| T0.5 scan | | |
| T0.6 Planner parity | | |
| T0.7 Lint & format | | |
| P1.1 Npcap device | | |
| P1.2 probe capability | | |
| P1.3 PMKID capture | | |
| P1.4 4-way capture | | |
| P1.5 Store + crack | | |

Status key: `PASS` / `FAIL` / `SKIP` / `BLOCKED`.

## Actual output

Paste the full command output for each case here, under its ID. Keep failures
verbatim — the stack trace or error text is the useful part.

### T0.1
```
```

### T0.2
```
```

### T0.3
```
```

### T0.4
```
```

### T0.5
```
```

### T0.6
```
```

### T0.7
```
```

## Findings

Anything that didn't match "Expected", ordered worst first. One line each: what
you ran, what you expected, what happened.

## Artifacts

List any files attached under `reports/artifacts/` (e.g. `.hc22000` captures,
store JSON), with one line on what each is.
