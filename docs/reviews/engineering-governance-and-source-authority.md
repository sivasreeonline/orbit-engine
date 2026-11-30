# Sky High Engineering Governance and Source Authority

**Effective working instruction:** 2026-11-30  
**Owner authorization:** Explicitly granted by the project owner in the conversation on 2026-11-30.  
**Purpose:** Govern how engineering work reconciles historical decisions, current approved product requirements, and technical improvements.

## 1. Owner-authorized working latitude

The project owner authorizes engineering to cross-check:
- `sivasreeonline/sky-high-research`
- `sivasreeonline/flagship-2-decision-log`

The owner also authorizes the engineering process to improve, challenge, refine, replace, or supersede previous decisions where a better design is justified. Prior decisions are not immutable constraints merely because they are recorded historically.

This latitude is permission to exercise engineering judgment. It is not permission to silently rewrite owner intent, remove important safeguards, or misrepresent a proposal as an approved product decision.

## 2. Source hierarchy and interpretation

Use sources in this order for current product commitments:

1. **Direct, current owner instructions** in the active project context.
2. **Current approved Sky High Blueprint** — canonical current product requirements and architecture.
3. **Canonical historical decision archive** (`flagship-2-decision-log`) — traceable evidence of past owner decisions, their rationale and status. A historical decision can be improved or superseded through an explicit, traceable reconciliation.
4. **Research staging archive** (`sky-high-research`) — discovery, coverage, traceability and synthesis workspace. Its README marks it as unapproved staging; it is not itself an approval source.
5. **Engineering recommendations and experiments** — may improve the design, but remain recommendations until promoted through the appropriate owner/Blueprint/ADR process.

When sources conflict, do not silently select whichever is convenient. Identify the conflict, assess whether a current owner instruction supersedes historical intent, and document the resolution and affected artifacts.

## 3. Required classification for material design statements

Every substantive finding or proposed change should be clearly identified as one of:

- **Owner-confirmed:** directly confirmed by the owner in the current context.
- **Current approved requirement:** contained in the current approved Blueprint or accepted ADR.
- **Historical decision:** recorded in the decision archive, with its recorded status and provenance.
- **Engineering recommendation:** a better or safer technical direction proposed by engineering.
- **Experiment / validation result:** demonstrated by tests, benchmarks or proof-of-concept, with limits stated.
- **Open question:** not yet resolved.

Do not promote research staging or a historical proposal into a current requirement without an explicit promotion/reconciliation step.

## 4. How to improve prior decisions

When a previous design appears suboptimal:
1. Preserve the original decision and citation.
2. Explain the discovered limitation or new constraint.
3. Compare realistic alternatives and trade-offs.
4. Recommend the improved design and state why it is better.
5. Identify compatibility, migration, security, privacy, operational and cost implications.
6. Define verification evidence needed.
7. Record whether the change is owner-confirmed, proposed, or technically validated.
8. Update the canonical Blueprint/ADR only through the authorized approval process; update downstream code after its implementation gate is open.

Do not keep a poor design solely for historical consistency. Do not discard historical rationale that remains useful.

## 5. Cross-repository engineering workflow

For substantive Sky High work:
- Inspect the current Blueprint and relevant ADRs first.
- Cross-check relevant historical decisions and research audit records.
- Inspect the actual implementation repository and its current code/tests.
- Check open PRs, dependencies, CI, security scans and compatibility boundaries.
- Resolve inconsistencies before editing implementation.
- Make coherent, narrowly scoped commits.
- Verify changed behavior with reproducible tests and inspect CI results on the exact head commit.
- Report what is proven, what remains unverified and which scope boundaries were preserved.

## 6. Safety and authorization boundaries

This instruction does not authorize:
- Merging PRs or deploying to production without explicit authorization.
- Creating production migrations or changing production data as a side effect of design review.
- Expanding access to sensitive student evidence, private trainer notes, institutional assessments or identity data.
- Weakening privacy, consent, tenant isolation, auditability, human-review or retention safeguards without a documented better control.
- Treating AI-generated inferences as authoritative facts or deterministic judge outcomes.
- Claiming test success without completed evidence from the relevant commit.

A specific, more restrictive owner instruction for a task takes precedence over this general working latitude.

## 7. PR #216 application

For PR #216 (M1 Execution Persistence):
- Continue to use the Blueprint as current product authority and both archives for historical cross-check and design discovery.
- The latest owner answers and archive reconciliation in the PR are authoritative inputs for the ongoing analysis.
- Treat the six-table persistence design as a candidate until identity, product context, evidence ownership, authorization and retention contracts are reconciled.
- Do not implement production migration/API/queue/runner or merge solely because the owner granted general latitude to improvise.
- Prefer improving the design over preserving an inferior prior choice, while retaining traceable evidence and explicit approval boundaries.
