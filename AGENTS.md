# Project Agent Guidelines

These instructions apply to all AI agents, development workers, automation jobs, and remote execution environments working on this repository.

## Remote workers are ephemeral — mandatory persistence policy

**Never leave unique work or project state on a remote worker. Treat every remote host, container, desktop worker, and scratch filesystem as disposable and liable to disappear without warning.**

1. **Git is the source of truth.** All source code, scripts, tests, configurations (without secrets), specifications, plans, research notes, and documentation changes must be committed and pushed to the authoritative GitHub repository as the work progresses. Prefer integration into `main`; do not rely indefinitely on unmerged branches. Never describe an unpushed worker commit as "saved" or "published."
2. **Checkpoint early and continuously.** Push at each coherent, buildable milestone, before risky actions or environment changes, and before the end of every work session. Long-running changes must be divided into recoverable checkpoints. At a minimum, a session must end with the canonical remote commit SHA and a clean/reconciled status, or a prominently reported blocker if publication was not possible.
3. **Persist reproducibility and evidence.** Keep build/test instructions, dependency versions, container setup, lab topology, command lines, verification results, and relevant diagnostic findings in version-controlled documentation or CI. Store large generated artifacts in an approved durable artifact store with a version-controlled URL and checksum. A worker's `/tmp`, local logs, private worktree, session, or shell history is **not** durable storage.
4. **Verify remote state.** After pushing, inspect the GitHub branch/commit and verify the expected files/tree are present. Report exactly which commit was published, which tests actually ran, and which validations remain pending. A successful local build is not proof that code was pushed or that an end-to-end feature works.
5. **Recover from GitHub, never from an assumed worker.** A new session must be able to start on a fresh machine from the remote repository plus documented dependencies and approved secrets management. If a worker disappears with unpushed changes, report that work as unavailable/lost and reconstruct it from persistent sources; do not claim it was preserved or implemented in GitHub.
6. **Protect secrets.** Do not commit credentials, subscriber keys, private network identifiers, access tokens, or confidential lab data. Use approved secret storage; keep only safe configuration templates and references in Git.
7. **Do not defer publication to the end of a long task.** "Finish everything, then push" is prohibited. Checkpoints are part of the work, not optional cleanup.

### Completion gate

No work item may be marked **done** based solely on changes present on an ephemeral worker. Completion requires the intended code and documentation to exist in an identifiable remote commit and to have the applicable verification results recorded. For integration features, distinguish unit/build verification from end-to-end lab validation.

