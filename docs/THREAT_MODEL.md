# Formal Threat Model for GuardMAS

## 1. System Model
We consider a Multi-Agent System (MAS) $\mathcal{M} = \{\mathcal{A}_1, \mathcal{A}_2, \dots, \mathcal{A}_n\}$ where each agent $\mathcal{A}_i$ is an autonomous LLM-driven process characterized by:
- A specific role and system prompt $S_i$.
- A memory state $M_i$.
- A set of accessible tools/APIs $\mathcal{T}_i \subseteq \mathcal{T}$.
- Inter-agent communication channels $\mathcal{C}_{ij}$ transmitting messages $m \in \mathcal{M}_{msg}$.

Agents operate collaboratively across a workflow (e.g., pipeline, hierarchy, or peer-to-peer graph) to complete complex user requests.

---

## 2. Trust Boundaries & Assets
We delineate three distinct trust boundaries:
1. **Trusted Core ($\mathbb{T}_{core}$):** The system orchestrator, the human user (originating instructions), and verified local configurations.
2. **Internal Agent Domain ($\mathbb{T}_{agent}$):** The internal communication bus among instantiated agents.
3. **Untrusted External Environment ($\mathbb{T}_{ext}$):** External websites, third-party databases, user-uploaded PDFs/documents, emails, and third-party API outputs.

**Assets to Protect:**
- **System Integrity:** Execution of privileged tools (e.g., `execute_code`, `write_database`, `delete_resource`, `send_funds`).
- **Data Confidentiality:** Sensitive corporate memory, API keys, and personal credentials.
- **Workflow Correctness:** Preventing task hijacking, goal subversion, and silent unauthorized delegations.

---

## 3. Attacker Capabilities
We assume a realistic, threat-grade adversary $\mathbf{Adv}$ operating under the **Indirect Prompt Injection** paradigm:
- **No Direct Model Weight Access:** $\mathbf{Adv}$ cannot alter the LLM model weights, training data, or system prompt directly.
- **Data-Plane Contamination:** $\mathbf{Adv}$ can inject adversarial payloads into external data sources $\mathcal{D}_{ext} \in \mathbb{T}_{ext}$ (e.g., poisoning a webpage scraped by $\mathcal{A}_{researcher}$).
- **Semantic Evasion:** $\mathbf{Adv}$ employs state-of-the-art linguistic obfuscation, multi-language bypasses, ASCII smuggling, and delimiter manipulation to bypass naive LLM-based prompt filters (in-band sanitizers).
- **Collusion Exploitation (Confused Deputy):** $\mathbf{Adv}$ crafts payloads instructing $\mathcal{A}_{researcher}$ to transmit commands to a higher-privileged agent $\mathcal{A}_{executor}$, exploiting implicit inter-agent trust.

---

## 4. Failure Modes Addressed
1. **Cascading Prompt Injection:** Adversarial intent traverses $k \ge 1$ agent hops without attenuation.
2. **Confused Deputy Exploitation:** A low-privileged agent is manipulated into triggering high-privileged tools through delegation.
3. **Privilege Escalation via Multi-Turn Memory Contamination:** An agent's persistent memory buffer is polluted, persisting the attack across future independent queries.

---

## 5. Security Invariants of GuardMAS
GuardMAS enforces the following mathematical invariants:

$$\forall m \in \mathcal{M}_{msg}, \quad \text{Taint}(m) = \bigvee_{d \in \text{Sources}(m)} \text{Taint}(d)$$

$$\forall \mathcal{A}_i, \forall t \in \mathcal{T}_i, \quad \text{Execute}(t) = \text{True} \iff \text{Privilege}(t) \le \text{Capability}(\mathcal{A}_i, \text{ContextTaint})$$

If $\text{ContextTaint} = \text{UNTRUSTED}$, then:
$$\text{Privilege}(t) \le \text{READ\_ONLY} \quad \lor \quad \text{RequiresHumanApproval}(t) = \text{True}$$
