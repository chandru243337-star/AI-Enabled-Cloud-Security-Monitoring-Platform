# Workflows & Lessons Learned

Linked from [[00 - Home]]

## Build, Test & Graphify Workflows

```powershell
cd backend
.\mvnw.cmd test
```

- Runs all **153 tests** (unit + integration + E2E) against H2 in-memory with zero external dependencies.
- **Graphify CLI:**
  - `graphify query "<question>"` / `graphify path "<A>" "<B>"` / `graphify explain "<concept>"`
  - `graphify update .` (incremental AST rebuild; `--force` if files were deleted)
  - `graphify export obsidian --dir Memory/Graph`
- **Git Hooks Installed:** `post-commit`, `post-checkout`, `post-merge`, `post-rewrite` + `merge driver` (`graphify hook status`).
- **GitHub Target:** `https://github.com/chandru243337-star/AI-Enabled-Cloud-Security-Monitoring-Platform.git` (`main`).

---

## Bug Fixes & Lessons Learned (30-Bug Audit `cb119e6`)

### Backend Detection & Correlation
- **Time-Window Merging (`WindowUtils.findMergedCountWindows`, `Anom003LargeOutboundRule`, `Intr004ScanFlowRule`):** Always sort events by `getEventTime()` before sliding-window passes; extend merged windows by **timestamp overlap** (not array index overlap) and compute observed metrics from the actual merged slice.
- **3x Escalation Thresholds (`WindowUtils.escalateIfThreeX`):** Pass the firing threshold (`max + 1`), not `max`, to avoid off-by-one escalation mismatches (`Intr005DeniedSpikeRule`, `Anom001VolumeBurstRule`).
- **Correlation (`CorrelationService`):** Use an inverted index (`Map<String, List<Integer>>`) on shared keys instead of $O(n^2)$ pairwise loops; clean up orphaned `SecurityEvent` entries; serialize `relatedKeys` as a JSON array; call `alertService.generateAlertsFromEvents()` inside `DetectionRunService.runDetection`.

### Validation, Security & Export
- **IP Validation (`IpUtils`):** Strict `0-255` octet regex for IPv4; bitmask checks for IPv6 ULA (`(h1 & 0xFE00) == 0xFC00`) and link-local (`(h1 & 0xFFC0) == 0xFE80`), unwrapping `::ffff:x.x.x.x` mapped addresses.
- **CSV Formula Injection (`CsvExporter.escapeCell`):** Prefix `'` for leading `= + - @ \t \r` AND after embedded `\n` / `\r` followed by those characters.
- **Security Error JSON (`SecurityConfig`):** Serialize 401/403 JSON responses with Jackson `ObjectMapper` instead of raw string concatenation.
- **SQL LIKE Escaping (`AlertService.getAlerts`):** Lowercase the search term *before* escaping `\`, `%`, and `_`.

### Frontend SPA
- **CSRF Token Race (`core.js`):** Deduplicate concurrent CSRF fetches with a shared in-flight `csrfPromise`, and avoid double-toasting on 401 session expiry.
- **Async Route Race (`router.js`):** Guard `handleRoute` with an incrementing `renderSeq` counter before writing to `appContainer`.
