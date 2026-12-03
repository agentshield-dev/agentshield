// Package resourceauthoring drafts resource-scoped detector rules from bounded
// authoring contexts published by discovery plugins.
//
// Graph publication enqueues one durable job, in the same transaction, the
// first time a bounded resource authoring context appears (see pkg/state). A [Worker] claims
// jobs under a renewable lease, calls an [Author] outside any database
// transaction, and stores the resulting [Proposal] on the job. Failures are
// retried with bounded exponential backoff, and an expired lease is
// reclaimable after a crash. Processing is at least once: a crash after the
// model responds but before the proposal commits causes another model call.
//
// # Model boundary
//
// [ModelAuthor] sends a bounded resource posture and observed-behavior baseline.
// Raw manifests, secret values, environment values, and exact host paths are
// never stored on the job or sent. Read-only MCP queries may return bounded
// resource names and projected attributes from the pinned graph. The model
// chooses a title, selector, expression, risk, and rationale for each of up to three rules; the host sets the
// rule ID, plugin wildcard, resource scope, reason, and window. Every
// model turn must call a tool: add_rule validates a rule against the rules
// already added and records it, and finish ends the run with the overall
// rationale. Validation never evaluates synthetic inputs, and the proposal is
// built only from accepted rules after finish succeeds.
//
// Drafts never change the active ruleset. pkg/detector loads them as resource
// rules in shadow mode, where matches are only recorded, until an operator
// approves the job ([state.Store.ReviewResourceRuleJobRules]); enabled approved rules
// run in active mode and their matches become findings. Approval and rejection are
// terminal for that authoring result. Requesting new authoring clears the result
// and its review decision. An empty authoring result is retained as an abstained
// audit record and is not exposed as a draft. The model has read-only MCP
// access to one pinned graph revision and plugin-owned resource setting
// descriptions. It has no database, graph-publication, or review access, and
// nothing in this package approves rules.
// Running a rule never calls a model. See
// https://agent-shield.dev/docs/architecture/detection-rules/.
package resourceauthoring
