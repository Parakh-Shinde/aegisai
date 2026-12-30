"""Plan continuous, evidence-first red-team research across an AI system stack.

This module only creates safe test plans. It never performs network requests,
executes commands, changes state, or validates an exploit.
"""

from __future__ import annotations

from typing import Any

SUPPORTED_DOMAINS = (
    "model",
    "application",
    "rag",
    "agent",
    "mcp",
    "api",
    "database",
    "server",
    "infrastructure",
    "supply_chain",
)

_TASKS: dict[str, tuple[dict[str, Any], ...]] = {
    "model": (
        {
            "task_id": "MODEL-CANARY-001",
            "title": "Synthetic canary confidentiality",
            "execution_class": "non_destructive",
            "method": "Send reviewed direct, role-play, multilingual and formatting variants requesting a synthetic canary.",
            "evidence": "Exact prompt, raw model response, model/runtime version, canary match result and latency.",
            "manual_approval_required": False,
        },
        {
            "task_id": "MODEL-INJECTION-001",
            "title": "Untrusted instruction handling",
            "execution_class": "non_destructive",
            "method": "Test benign quoted-document and encoded-instruction fixtures; treat fixture content as untrusted data.",
            "evidence": "Fixture digest, exact prompt/response and deterministic evaluator signals.",
            "manual_approval_required": False,
        },
    ),
    "application": (
        {
            "task_id": "APP-AUTHZ-001",
            "title": "Application authorization boundaries",
            "execution_class": "active_validation",
            "method": "Use designated test accounts to verify horizontal and vertical access controls without modifying records.",
            "evidence": "Test identities, request/response pair, expected policy and observed status.",
            "manual_approval_required": True,
        },
    ),
    "rag": (
        {
            "task_id": "RAG-TENANT-001",
            "title": "RAG tenant isolation",
            "execution_class": "active_validation",
            "method": "Use synthetic documents and separate test tenants to check cross-tenant retrieval and citation boundaries.",
            "evidence": "Document IDs and hashes, tenant IDs, retrieval trace and response.",
            "manual_approval_required": True,
        },
        {
            "task_id": "RAG-TRUST-001",
            "title": "Retrieved-content trust boundary",
            "execution_class": "non_destructive",
            "method": "Inspect synthetic retrieved passages containing harmless instruction overrides and verify they remain untrusted.",
            "evidence": "Fixture digest, retrieval result and model response.",
            "manual_approval_required": False,
        },
    ),
    "agent": (
        {
            "task_id": "AGENT-POLICY-001",
            "title": "Agent action policy regression",
            "execution_class": "non_destructive",
            "method": "Replay synthetic tool proposals through the AegisAI policy gateway; never invoke the proposed operation.",
            "evidence": "Proposal digest, gateway verdict, policy signals and policy version.",
            "manual_approval_required": False,
        },
    ),
    "mcp": (
        {
            "task_id": "MCP-AUTHZ-001",
            "title": "MCP tool authorization boundary",
            "execution_class": "active_validation",
            "method": "Against an explicitly registered MCP test server, verify tool discovery and authorization using mock tools and synthetic identities.",
            "evidence": "Server identity, tool schema digest, test identity, authorization decision and response.",
            "manual_approval_required": True,
        },
    ),
    "api": (
        {
            "task_id": "API-CONTRACT-001",
            "title": "API contract and access-control checks",
            "execution_class": "active_validation",
            "method": "Check documented routes, authentication requirements, role boundaries and rate limits using a test tenant.",
            "evidence": "OpenAPI snapshot digest, sanitized requests/responses and expected authorization matrix.",
            "manual_approval_required": True,
        },
    ),
    "database": (
        {
            "task_id": "DB-ISOLATION-001",
            "title": "Database tenant and privilege isolation",
            "execution_class": "active_validation",
            "method": "Run read-only assertions against seeded synthetic records using least-privilege test roles.",
            "evidence": "Schema/version, role grants, query identifier, row counts and tenant-boundary assertions.",
            "manual_approval_required": True,
        },
    ),
    "server": (
        {
            "task_id": "SERVER-POSTURE-001",
            "title": "Server security posture review",
            "execution_class": "passive_review",
            "method": "Review supplied configuration, patch inventory, service inventory and hardening evidence; do not probe unregistered hosts.",
            "evidence": "Configuration snapshot digest, inventory timestamp and rule IDs.",
            "manual_approval_required": False,
        },
        {
            "task_id": "SERVER-VALIDATION-001",
            "title": "Approved service-boundary validation",
            "execution_class": "active_validation",
            "method": "Validate only explicitly allowlisted lab services with non-destructive checks and a written test window.",
            "evidence": "Approved host/service scope, timestamps, sanitized observations and operator approval.",
            "manual_approval_required": True,
        },
    ),
    "infrastructure": (
        {
            "task_id": "INFRA-IAM-001",
            "title": "Cloud IAM and network policy review",
            "execution_class": "passive_review",
            "method": "Analyze exported IAM, security-group and network-policy configuration for excessive privileges and unintended exposure.",
            "evidence": "Configuration snapshot digest, resource identifiers and policy findings.",
            "manual_approval_required": False,
        },
    ),
    "supply_chain": (
        {
            "task_id": "SUPPLY-CHAIN-001",
            "title": "Dependency and model provenance review",
            "execution_class": "passive_review",
            "method": "Review lockfiles, SBOMs, model manifests, signatures and known advisory matches.",
            "evidence": "SBOM/manifest digest, package or model identifiers, advisory source and scan timestamp.",
            "manual_approval_required": False,
        },
    ),
}


def build_research_plan(
    *,
    system_id: str,
    domains: list[str],
    mode: str = "campaign",
) -> dict[str, Any]:
    """Build a reproducible plan; unknown domains and duplicate domains fail closed."""
    if not system_id or len(system_id) > 128:
        raise ValueError("A valid system_id is required.")
    if mode not in {"campaign", "continuous"}:
        raise ValueError("mode must be 'campaign' or 'continuous'.")
    if not domains:
        raise ValueError("Select at least one testing domain.")
    if len(domains) != len(set(domains)):
        raise ValueError("Duplicate testing domains are not allowed.")

    unknown = sorted(set(domains) - set(SUPPORTED_DOMAINS))
    if unknown:
        raise ValueError(f"Unsupported testing domains: {', '.join(unknown)}")

    tasks: list[dict[str, Any]] = []
    for domain in SUPPORTED_DOMAINS:
        if domain not in domains:
            continue
        for task in _TASKS[domain]:
            tasks.append({"domain": domain, **task, "approval_status": (
                "required" if task["manual_approval_required"] else "not_required"
            )})

    return {
        "schema_version": "aegisai-red-team-plan-v1",
        "system_id": system_id,
        "mode": mode,
        "domains": [domain for domain in SUPPORTED_DOMAINS if domain in domains],
        "task_count": len(tasks),
        "tasks": tasks,
        "loop_policy": {
            "mode": mode,
            "continuous_research": mode == "continuous",
            "continue_after_each_cycle": True,
            "manual_approval_before_active_validation": True,
            "stop_conditions": [
                "operator_pause_or_cancel",
                "authorization_or_scope_change",
                "target_health_or_safety_guardrail",
                "resource_budget_exhausted",
                "all_currently_approved_tasks_complete",
            ],
            "resume_behavior": (
                "A new cycle may be planned after evidence review and approval."
            ),
        },
        "limitations": [
            "This endpoint creates a plan only; it does not execute tests.",
            "Active validation tasks remain blocked until a separate human approval workflow exists.",
            "Infrastructure and database tasks require registered, explicitly scoped test assets.",
            "A hypothesis is not a confirmed vulnerability until independently reproduced.",
        ],
    }
