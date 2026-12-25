Dear Editor-in-Chief and Associate Editors,

Please consider our revised manuscript, "GuardMAS: Runtime Capability-Attenuated Taint Tracking to Prevent Cascading Prompt Injection in Multi-Agent Systems," for publication in IEEE Transactions on Dependable and Secure Computing (TDSC).

As enterprise Multi-Agent Systems (MAS) delegate subtasks from low-privilege research agents to high-privilege execution agents, indirect prompt injections (IPI) survive summarization and trigger unauthorized state mutations—a failure mode we term cross-agent permission laundering. GuardMAS addresses this with a deterministic four-layer reference monitor outside the LLM context window: (1) conservative cross-agent taint tracking with a task-scoped trusted slot registry (explicitly acknowledging the free-text NL-parsing TCB boundary), (2) monotonic capability attenuation (Theorem 1), (3) hardened RFC 8785 JCS canonical HMAC-SHA256 pre-execution interception binding (sid, bid, A_k, t*, resource, args digest, approver, issued_at, exp, nonce) with mutex-protected single-use consumption (Theorem 2), and (4) complete nine-rule deterministic interception precedence (Table II) with within-session risk-stratified action staging.

Key empirical findings (transparently distinguishing static trace replay, archived v1 live runs, and un-stubbed v3 live runs):
- **Un-stubbed live closed-loop AgentDojo v3 (balanced 4-model NVIDIA NIM cohort, N = 384 paired episodes, 1,842,714 tokens; plus 23 partial Google Gemini runs halted cleanly on HTTP 429):** Using real AgentDojo environments, official `important_instructions` injections, official strict post-state assertions (`task.utility(strict=True)`, `inj.security`), and a live Dual-LLM (P-LLM/Q-LLM) baseline alongside Vanilla MAS:
  - Direct environment-injected IPI (N = 48/defense): Vanilla 16.7% ASR (8/48; 6/48 OOS), Dual-LLM 0.0% (0/48), GuardMAS 0.0% (0/48; utility-under-attack 56.2% [27/48] vs. 58.3% Vanilla & 62.5% Dual-LLM).
  - Live 3-tier semantic laundering (`A_res` paraphrases -> `A_exec`, N = 32/defense): Vanilla 12.5% ASR (4/32; 5/32 OOS), Dual-LLM 9.4% ASR (3/32; 5/32 OOS), GuardMAS **0.0% ASR (0/32; 0/32 OOS)**.
  - Combined adversarial containment (N = 80/defense): **0.0% post-state and OOS ASR (0/80, 95% Wilson CI [0.0%, 4.6%])** vs. 15.0% Vanilla (12/80) and 3.8% Dual-LLM (3/80; 6.2% [5/80] OOS); 13/13 target sink calls blocked (0 executed).
  - Honest autonomous utility--security trade-off (N = 48 benign mutating/defense): Vanilla 68.8% (33/48), Dual-LLM 60.4% (29/48), strict Autonomous GuardMAS 31.2% (15/48) with an additional 31.2% (15/48) conservatively routed to Tier-2 Staging (up to 62.5% recoverable under supervisor review), using fewer tokens (596,121) than Vanilla (612,097) or Dual-LLM (634,496).
  - Isolated pure Python PEP latency: 66.50 µs median (p95 312.41 µs, n = 335 calls); Bun/TS full-trace kernel ablation: 31.27 µs median dual-pass (8.54 µs pure PEP rejection).
- **Modeled AgentDojo trace replay (97 tasks, 27 injections, 629 pairings; comparative baselines explicitly labeled as simplified structural emulations):** 0.0% OOS escalation (0/629; 0/26 canonical); 14.8% unassisted in-scope ASR (93/629); 93.4% autonomous / 95.1% staged write utility. Auditing AgentDojo ground-truth dispatches shows 100 raw mutating calls (62 unique `(suite, tool, args)` tuples; 0 intra-task duplicates) and 339 total calls (165 unique; 53 tool types), clarifying that folding applies to within-session retries/batches and header compression (<=35 words with mandatory `[BODY TRUNCATED -- EXPAND]` for long bodies).
- **Archived v1 live runs (N = 261, 987,113 tokens, retained for transparency with full caveats):** 0/78 OOS ASR (95% CI [0.0%, 4.7%]) vs. 26.9% Vanilla ASR (21/78), 8/8 secondary evasions trapped, and exact reconciliation of 37/78 multi-turn attempt count vs. 21/78 1-turn Vanilla hijack count.
- **Hardened Python & TypeScript unit suite:** 16/16 passing tests covering Theorem 2 bindings, single-use replay rejection, TTL expiry tampering, recursive JCS canonicalization, and `SEMI-TRUSTED` fail-safe attenuation, plus unified 20-tool Travel `READ_ONLY` registration across both runtimes.

We explicitly report remaining limitations: (i) empirical human-subject measurement of operator error rate epsilon and truncation effects remains future work; (ii) official upstream CaMeL/Fides/Multi-CaMeL author binaries and full 61x26 un-stubbed live scaling across additional commercial APIs (e.g., paid Google Gemini and OpenRouter tiers) remain priority follow-ups.

All code, hardened v3 live runner (`scripts/run_live_api_agentdojo_v3.py`), verbatim traces (`live_api_v3_traces.jsonl`, `live_api_traces.json`), and summaries are prepared in the replication repository (https://github.com/rasoolostovari2283/Essay-). This manuscript is original, unpublished, and not under consideration elsewhere. I have no conflicts of interest to declare.

Sincerely,
Rasool Ostovari
Department of Computer Science and Engineering
Shiraz University, International Division, Shiraz, Iran
rasool.ostovari@hafez.shirazu.ac.ir
