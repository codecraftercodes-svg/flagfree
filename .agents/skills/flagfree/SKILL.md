---
name: flagfree
description: An AI agent skill for safely retiring obsolete Flagsmith feature flags through evidence-based analysis, explicit approval, code changes, GitHub pull requests and verified post-merge archival.
---

# FlagFree — Safe Feature Flag Retirement Skill

Use this skill to retire obsolete Flagsmith feature flags safely, deterministically, and with an auditable human-in-the-loop workflow.

## Core Safety Mandate

- **Stop on ambiguity or failure**: Stop immediately whenever evidence is ambiguous, incomplete, or any safety check fails. Never guess or proceed silently.
- **No unapproved mutations**: Never modify source code, open pull requests, or archive Flagsmith flags without explicit human approval tied to the exact plan digest.
- **Post-merge archival only**: Never archive a Flagsmith feature flag before its corresponding GitHub pull request has been merged and verified.

## Workflow Instructions

Follow these steps strictly in order:

1. **Discover Flagsmith Features and Source-Code References**
   - Query Flagsmith (read-only) to list candidate feature flags and their environment states.
   - Search the repository to locate all source-code, configuration, and test references for each candidate flag.

2. **Analyze Evidence and Classify Flags**
   - Evaluate usage evidence, environment state, and code references for every discovered flag.
   - Classify each flag strictly as one of: `REMOVE`, `KEEP`, `REVIEW`, or `UNKNOWN`.
   - Treat any flag classified as `REVIEW` or `UNKNOWN` as non-actionable for automated removal; stop or exclude it unless explicitly resolved with clear evidence.

3. **Generate a Structured Cleanup Plan**
   - Produce a structured cleanup plan conforming to the agreed contract schema (see `contracts/`).
   - Include only verified, unambiguous `REMOVE` candidates and their exact planned code changes.

4. **Calculate a SHA-256 Digest of the Canonical Plan**
   - Serialize the cleanup plan deterministically (canonical form) and compute its SHA-256 digest using [guard.py](./scripts/guard.py).

5. **Obtain Explicit Approval Tied to the Exact Digest**
   - Present the cleanup plan and its exact SHA-256 digest to the user for review.
   - Require explicit user approval referencing that exact SHA-256 digest before making any repository changes.

6. **Reject Modified or Stale Plans**
   - Re-verify the plan's canonical SHA-256 digest and repository state before execution via [guard.py](./scripts/guard.py).
   - Reject any plan whose digest does not match the approved digest, or that has become stale relative to the current codebase or Flagsmith state.

7. **Apply Only Approved Changes on a Dedicated Git Branch**
   - Create and switch to a dedicated Git branch for the cleanup.
   - Apply only the exact changes authorized by the approved plan using [apply.py](./scripts/apply.py).

8. **Run Tests and Inspect Diffs**
   - Execute the repository test suite and verification checks using [verify.py](./scripts/verify.py).
   - Inspect `git diff` to confirm only intended flag-removal edits were made. Stop if any test or check fails.

9. **Create a GitHub Pull Request**
   - Push the dedicated branch and create a GitHub pull request summarizing the removed flags, evidence, and plan digest.

10. **Never Archive Before PR Merge**
    - Confirm the corresponding GitHub pull request is merged before initiating any Flagsmith archival action.

11. **Obtain Separate Explicit Approval Before Archival**
    - After the PR is merged, request a separate explicit approval from the user specifically authorizing Flagsmith archival for the merged flags.

12. **Verify the Archived State Through Flagsmith CLI**
    - Execute the approved archival via [archive.py](./scripts/archive.py) and verify the resulting archived state through the Flagsmith CLI.

13. **Maintain an Audit Trail**
    - Record every discovery, classification, digest calculation, approval, execution, PR reference, verification, and archival event using [audit.py](./scripts/audit.py).

14. **Stop on Ambiguity or Safety Check Failure**
    - If any evidence is ambiguous, any digest check fails, any test fails, the PR is unmerged, or CLI verification does not confirm the expected state, halt immediately and record the failure in the audit log.

## References and Scripts

- Safety rules and invariants: [safety-rules.md](./references/safety-rules.md)
- Detailed end-to-end workflow: [workflow.md](./references/workflow.md)
- Execution guard: [guard.py](./scripts/guard.py)
- Plan applier: [apply.py](./scripts/apply.py)
- Test and diff verifier: [verify.py](./scripts/verify.py)
- Post-merge Flagsmith archiver: [archive.py](./scripts/archive.py)
- Audit trail logger: [audit.py](./scripts/audit.py)
