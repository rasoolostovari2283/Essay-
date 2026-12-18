# Research & Publication Roadmap: GuardMAS

## 🎯 Target Publication Venues

### Tier-1 Conferences & Journals
1. **IEEE Transactions on Dependable and Secure Computing (TDSC)** / **IEEE Transactions on Information Forensics and Security (TIFS)**
   * *Profile:* Premier Q1 ISI journals, highly prestigious for academic applications.
2. **ACM Conference on Computer and Communications Security (CCS)** / **USENIX Security Symposium**
   * *Profile:* Top-4 cybersecurity conferences globally.
3. **NeurIPS / ICLR / ACL (Main or SafeAI / AI Safety Workshops)**
   * *Profile:* Top AI venues with dedicated tracks for Agentic Safety and Trustworthy AI.

---

## 📅 Execution Phases

### Phase 1: Foundation & Threat Formalization (Current)
- [x] Project architecture layout and dependency definition.
- [x] Formal Threat Model & Security Invariants.
- [ ] Core Python modules (`taint`, `capabilities`, `interceptor`).
- [ ] BibTeX reference curation of 2024–2026 foundational literature.

### Phase 2: Core Implementation
- [ ] Build `DynamicTaintTracker` (in-flight metadata tagger).
- [ ] Implement HMAC/token-based `CapabilityToken` & `Attenuator`.
- [ ] Implement `GuardMASInterceptor` (middleware for multi-agent loops).
- [ ] Implement simulated multi-agent workflows (Planner $\to$ Researcher $\to$ Executor).

### Phase 3: Benchmarking & Attack Evaluation
- [ ] Adapt test cases from SOTA benchmarks (AgentDojo, MasDrift, Prompt Infection vectors).
- [ ] Implement 3 distinct real-world workflows:
  1. Financial / Database reporting workflow.
  2. Autonomous DevOps / Code execution assistant.
  3. Customer Service & Data Modification pipeline.
- [ ] Evaluate metrics:
  - **Attack Success Rate (ASR)** across Vanilla MAS vs In-band Filter vs GuardMAS.
  - **Benign Task Utility / Accuracy**.
  - **Latency Overhead (ms)** & Token Cost.

### Phase 4: Academic Paper Drafting (LaTeX)
- [ ] Title & Abstract refinement.
- [ ] Section 1: Introduction (Motivation, Real-World Risks, Contributions).
- [ ] Section 2: Related Work (Prompt Injection, Multi-Agent Coordination, Information Flow Control).
- [ ] Section 3: Threat Model & Problem Formulation.
- [ ] Section 4: GuardMAS System Architecture.
- [ ] Section 5: Experimental Setup & Benchmarks.
- [ ] Section 6: Results, Ablation Studies & Discussions.
- [ ] Section 7: Conclusion & Ethical Considerations.

### Phase 5: Open-Source Release & Submission
- [ ] Clean, reproducible GitHub repository with `pytest` suite.
- [ ] arXiv preprint release.
- [ ] Submission to target journal/conference.
