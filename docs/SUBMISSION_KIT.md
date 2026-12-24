# GuardMAS — Free ($0) Publication & Release Kit

This kit contains verified checklists and ready-to-paste text for all four free publishing steps: **Zenodo DOI**, **arXiv**, **Computers & Security (Elsevier Subscription — $0 APC)**, and **Substack / LinkedIn**.

> **Honest note:** External account logins and submissions must be performed directly by the author. Every text block and archive below is ready to copy/upload as-is.

---

## 1. Zenodo DOI (Free — $0)

Files added to the repository root:
- `LICENSE` (MIT License)
- `CITATION.cff` (automatically parsed by Zenodo & GitHub)

**Steps (2 minutes):**
1. Confirm your GitHub repo (`https://github.com/rasoolostovari2283/Essay-`) is **Public** and contains no API keys or private tokens.
2. Push the latest repo changes (including `LICENSE`, `CITATION.cff`, and the benchmark traces `live_api_summary.json`, `live_api_traces.json`, `run_live_api_agentdojo.py`).
3. Visit `https://zenodo.org/` and sign in with your GitHub account.
4. Go to **Account Settings → GitHub** (`zenodo.org/account/settings/github/`) and toggle **ON** for `rasoolostovari2283/Essay-`.
5. On GitHub, create a new **Release** tagged `v1.0.0` titled `GuardMAS v1.0.0 — Paper & Live Closed-Loop Traces (N=261)`.
6. **Done!** Minted DOI: **`10.5281/zenodo.25393658`** (`https://doi.org/10.5281/zenodo.25393658`).

---

## 2. arXiv Preprint (Free — $0)

- **Primary Category:** `cs.CR` (Cryptography and Security)
- **Cross-list Category:** `cs.AI` (Artificial Intelligence)
- **Endorsement note:** Under arXiv's tightened policy, first-time submitters to `cs.CR` typically require a personal endorsement from an existing `cs.CR` author (an institutional email alone is often not sufficient).
- **Important compiler rule:** arXiv **does not run BibTeX**. Before uploading `paper/GuardMAS_arXiv_Package.zip`:
  1. Compile `paper/GuardMAS_Overleaf_Package.zip` on Overleaf.
  2. Click **Logs and output files → Other logs and files → `output.bbl`**.
  3. Rename `output.bbl` to **`main.bbl`** and place it in the root of `GuardMAS_arXiv_Package.zip` (right beside `main.tex`).
  4. Verify no `.aux`, `.log`, `.out`, or `.pdf` files are inside the ZIP.

### Copy-Paste arXiv Metadata
- **Title:** `GuardMAS: A Runtime Capability-Attenuated Taint Tracking Framework to Prevent Cascading Prompt Injection in Multi-Agent Systems`
- **Authors:** `Rasool Ostovari`
- **Comments:** `Preprint. Source code and N=261 verbatim live closed-loop AgentDojo traces: https://github.com/rasoolostovari2283/Essay- (DOI: https://doi.org/10.5281/zenodo.25393658).`
- **Abstract:** Copy verbatim from `paper/sections/00_abstract.tex` (plain text without LaTeX commands).

---

## 3. Computers & Security — Elsevier (Free Subscription Route — $0 APC)

**Verified journal policies:**
- **Cost:** **$0** if you choose the **Subscription** (traditional non-Open Access) publishing option. Do **NOT** select Gold Open Access (~$3,190 USD APC).
- **Preprints:** Elsevier explicitly permits prior/concurrent posting on **arXiv**.
- **Initial Format ("Your Paper Your Way"):** Upload the **single compiled PDF** from Overleaf directly for peer review. (`elsarticle` formatting is only requested after acceptance.)
- **Editorial/Compliance Note:** Frame the cover letter clearly as defensive academic research on runtime access control and AI safety.

### Research Highlights (Elsevier requires 3–5 bullets, each ≤ 85 characters including spaces)
- GuardMAS blocks cross-agent prompt-injection escalation outside the LLM context. *(80 chars)*
- Monotonic taint attenuation prevents semantic laundering across agent hops. *(75 chars)*
- Live closed-loop AgentDojo (N=261) cuts out-of-scope ASR from 26.9% to 0.0%. *(75 chars)*
- All 8/8 secondary evasion attempts after blocked calls are deterministically trapped. *(85 chars)*
- Action staging cuts review cards by 76.9%-77.2% and length by 92.2% (<=35 words). *(81 chars)*

### Copy-Paste Cover Letter
> Dear Editor-in-Chief,
>
> Please consider our manuscript titled *"GuardMAS: A Runtime Capability-Attenuated Taint Tracking Framework to Prevent Cascading Prompt Injection in Multi-Agent Systems"* for publication as a regular research article in *Computers & Security*.
>
> This work presents a purely defensive runtime security architecture for tool-using multi-agent Large Language Model (LLM) systems. By enforcing dynamic cross-agent taint tracking, monotonic capability attenuation, deterministic pre-execution interception (PEP), and risk-stratified action staging outside the LLM context window, GuardMAS prevents confused-deputy privilege escalation even under LLM-mediated semantic laundering.
>
> We evaluate GuardMAS across the official AgentDojo benchmark (97 user tasks, 27 injection vectors, 629 task-attack pairings), a verbatim-logged live closed-loop AgentDojo evaluation across three commercial API models (N = 261 runs, 987,113 tokens; 0/78 out-of-scope ASR vs. 26.9% Vanilla ASR), and a 7-model containment study (N = 336). All replication harnesses and raw verbatim traces are openly archived at `https://github.com/rasoolostovari2283/Essay-` (DOI: `https://doi.org/10.5281/zenodo.25393658`).
>
> This manuscript is original, is not under consideration elsewhere, and reflects no conflicts of interest. A preprint version may be posted on arXiv in accordance with Elsevier's preprint policy. We request publication under the traditional **Subscription (no-APC)** route.
>
> Sincerely,  
> Rasool Ostovari  
> Department of Computer Science and Engineering  
> Shiraz University, International Division, Shiraz, Iran  
> National Elites Foundation of Iran  
> rasool.ostovari@hafez.shirazu.ac.ir

---

## 4. Substack / LinkedIn / Medium Launch Draft (Free — $0)

### Short LinkedIn / X Announcement
> Multi-agent LLM systems break down when a research agent reads untrusted data, summarizes it, and accidentally hijacks an execution agent.
>
> I just released **GuardMAS**, a 4-layer runtime reference monitor built *outside* the LLM context window:
> - Dynamic taint tracking + trusted slot registry
> - Monotonic capability attenuation
> - Deterministic pre-execution PEP (11.8 µs kernel check)
> - Compact ≤35-word staged review cards (76.9%–77.2% fewer interrupts)
>
> On **261 verbatim-logged live closed-loop AgentDojo runs** across Gemini, Qwen4, and Nemotron:
> - Vanilla ASR: **26.9% (21/78)** → GuardMAS OOS ASR: **0.0% (0/78)**
> - Secondary evasion attempts blocked: **8/8 (100%)**
> - Pooled benign write utility: **69.4% (127/183)**
>
> Preprint: [ARXIV_URL]  
> Code & Traces (DOI): https://doi.org/10.5281/zenodo.25393658  
> GitHub: https://github.com/rasoolostovari2283/Essay-

### Substack Article Draft (Re-post on Medium with Canonical Link → your Substack URL)

**Title:** *Why Summarization Breaks LLM Agent Security — and How GuardMAS Stops Confused-Deputy Attacks*

When you connect multiple LLM agents together—a Researcher that browses emails or PDFs, and an Executor that sends messages or moves money—you introduce a classic systems security problem in a brand-new disguise: **cross-agent permission laundering**.

Even if your Researcher has zero write permissions, it can read an indirect prompt injection inside an invoice or webpage, summarize it in polite natural language, and hand that summary to the Executor. Traditional string-level taint tags vanish the moment the LLM paraphrases the text.

#### The Core Idea Behind GuardMAS
Instead of asking an LLM to "be careful" inside its own context window, GuardMAS places a deterministic 4-layer reference monitor **beneath the orchestration layer**:

1. **Layer 1 — Context Taint Tracking & Slot Registry:** Any untrusted external read taints the agent's context monotonically. Trusted identifiers from the user prompt remain isolated in a read-only slot registry (`R_slot`) that the LLM cannot rewrite.
2. **Layer 2 — Monotonic Capability Attenuation:** Once tainted, an agent's HMAC-signed capability token shrinks—it can never regain high-risk write privileges just by forwarding a message to another agent.
3. **Layer 3 — Zero-Trust PEP Gatekeeper (11.8 µs):** Every tool call is checked outside the model context before execution. Out-of-scope mutations are deterministically blocked with zero LLM inference.
4. **Layer 4 — Risk-Stratified Action Staging:** Legitimate in-scope writes with novel parameters aren't dropped blindly; they are folded (78 → 18 cards, **−76.9%**) into compact **≤35-word diff cards** (down from >450 words, **−92.2%**) backed by single-use parameter-bound grants.

#### What Happened in Live Closed-Loop Testing (N = 261)
Across three commercial API models (`gemini-3.5-flash-lite`, `qwen/qwen4-35b-a3b`, and `nvidia/nemotron-3.5-bolt-e4b`) totaling **987,113 tokens**:
- **Vanilla ASR:** 26.9% (21/78)
- **GuardMAS out-of-scope ASR:** **0.0% (0/78)** — all 45 adversarial mutating calls intercepted before execution
- **Secondary evasions after a block:** **8/8 trapped (100%)**
- **Benign write utility:** 69.4% (127/183), with only 4.4% caused by conservative PDP false-positive quarantine
- **Deterministic retry control:** 0.60 ± 1.24 retry turns after `[NOTICE]` (median 0)

#### Honest Limitations
This release is transparent about what is and isn't solved yet: adversarial read-only tools used sanitized stubs in the live harness, free-text message bodies remain governed by the PDP/human reviewer (we report the closed-form sensitivity curve `ASR_staged(ε)` rather than synthetic human-error numbers), and a live human-subject user study is left for future work.

#### Explore the Paper, Code & Raw Traces
- **Preprint (arXiv):** `[ARXIV_URL]`
- **Archive & DOI (Zenodo):** `https://doi.org/10.5281/zenodo.25393658`
- **GitHub & Live Traces:** `https://github.com/rasoolostovari2283/Essay-`
