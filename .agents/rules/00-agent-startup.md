---
trigger: always_on
description: Always load agent.md and Memory vault context at the start of every conversation.
---

# Conversation Startup Rule

Whenever a conversation starts in this workspace:

1. **Load `agent.md` first:** Read `agent.md` at the repository root before making edits or answering project-wide questions.
2. **Load persistent memory:** Check `Memory/05 - Session Log.md` (and `Memory/00 - Home.md` when broader context is needed) to recover recent decisions, bug lessons, and pending work.
3. **Use Graphify before raw scanning:** Follow `.agents/rules/graphify.md` — query `graphify-out/graph.json` via `graphify query` / `path` / `explain` / `section` before broad file reads or greps.
4. **Update memory on completion:** After meaningful code changes, bug fixes, or setup updates, append a concise entry to `Memory/05 - Session Log.md`.
5. **Preserve core safety guards:** Never disable `RESPONSE_SAFE_TEST_MODE=true`, never remove `SAMPLE / SIMULATED` provenance labels, and never commit `.env` or secrets.
