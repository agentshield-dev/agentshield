# Case 1 progress: untrusted coding agent on ECS → Nitro `ISOLATED_SANDBOX`

The plan is in [../ecs-nitro-sandboxes-case1.md](../ecs-nitro-sandboxes-case1.md). Each phase gets a verification doc here when it finishes. Screenshots of UI phases go in `screenshots/`.

The demo runs on the real AgentShield against the live demo cluster: [DEMO.md](../../examples/ecs-nitro-demo/DEMO.md). Order from here: Phase 4, Phase 5, then the demo trigger and `DEMO.md` rewrite from Phase 6; Phase 3 is optional.

What the earlier Nitro Sandboxes POC already learned about ECS Managed Instances and Nitro Sandboxes is in [learnings-from-earlier-poc.md](learnings-from-earlier-poc.md). It is folded into the plan.

Work happens on the `ecs-nitro-case1` branch in the fork, with one commit per phase after review. Keith Mattix's `ecs-nitro` work is imported into this branch (`95b8cdd`), and the plan uses his naming.

| Phase | Status | Verification |
|---|---|---|
| 0. AWS lab spike and design record | Done: Terraform base, `nitro-capacity` helper, fixtures, rollout timing, design record. Demo infra is **up** in the shared account | [phase-0-verify.md](phase-0-verify.md) |
| 1. Playground scenario (storyboard, mock data only, no AWS) | Removed: the demo uses the real AgentShield. The display labels in `ui/src/lib/model.ts` stay | — |
| 2. ECS inventory in the `aws` plugin | Done: clusters, services, capacity providers, task definitions and hosts; ECS CloudTrail events; checked live in both modes. Demo left in `SHARED` | [phase-2-verify.md](phase-2-verify.md) |
| 3. Runtime events through SQS | Optional; after Phases 4, 5 and the demo trigger | — |
| 4. Deterministic posture detector and findings with proposals | Done: real finding with a `workload.require-isolation` proposal for the service, advisory guidance in the UI, invalidated after isolation and raised again after a reset | [phase-4-verify.md](phase-4-verify.md) |
| 5. ECS isolation remediation provider | Done: Preview, Approve and Verify from the live UI; AgentShield registers the `ISOLATED_SANDBOX` revision, rolls the service and verifies it; rollback on failure | [phase-5-verify.md](phase-5-verify.md) |
| 6. Demo infrastructure, harness and rehearsal | Next: the demo trigger and the `DEMO.md` rewrite | — |
| 7. Upstream hardening | Later | — |
