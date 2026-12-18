# TODO

## Milestone: in-place policy-only upgrades for managed sandboxes

Status: milestone sketch, not specified, not scheduled. Captured 2026-12-18.

Problem: A reviewed catalog revision that changes only network egress policy
currently requires a recreate plus a plan-hash-gated restore of the managed
sandbox. Interactive `policy set` changes apply in place, but they drift:
`verify` flags them, pins never cover them, and a recreate loses them. The
reviewed path is more expensive than the unsafe path, so unreviewed egress
rules accumulate in the live guest policy (one accepted drift exists today).

Idea: a new `ods sandbox` verb (name TBD, e.g. `ods sandbox upgrade --to
<alias>`) that applies a reviewed catalog revision whose delta from the
record's pinned digest is network-policy-only, without a recreate:

1. Classify the delta from the record's pinned catalog digest to the target
   alias; require every non-network-policy template field to be
   byte-identical (the policy section is compared via its semantic hash).
2. Apply via `SetSandboxPolicy` (hot-reload).
3. After exact-instance revalidation, rewrite the record's
   `catalog_digest`/`template_digest`/`plan_hash`.
4. Re-verify.

Constraints:

- Fail closed, like restore: gate on plan-hash or digest acceptance.
- Refuse deltas touching image, filesystem policy (Landlock), guest files,
  binaries, or mise pins. Those genuinely need recreate plus restore.
- No path-specific exceptions; keep the manifest-driven restore model intact.

Open questions:

- OpenShell `policy set` semantics for removals and drain behavior; hot-reload
  edge cases beyond the committed docs (old notes live in git history).
- Verb name and UX; whether the re-pin step reuses the restore review flow.
- Whether this becomes the vehicle for backporting the live unreviewed
  egress rules that already drifted, or those need one recreate plus restore
  regardless.

Motivation in one line: make the reviewed path cheap, or operators bypass it.
