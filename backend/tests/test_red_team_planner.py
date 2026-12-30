import pytest

from app.services.red_team_planner import SUPPORTED_DOMAINS, build_research_plan


def test_plan_covers_entire_stack_and_marks_active_tests_for_approval() -> None:
    plan = build_research_plan(
        system_id="system-1",
        domains=list(SUPPORTED_DOMAINS),
        mode="continuous",
    )

    assert plan["mode"] == "continuous"
    assert plan["loop_policy"]["continuous_research"] is True
    assert plan["task_count"] == len(plan["tasks"])
    assert {task["domain"] for task in plan["tasks"]} == set(SUPPORTED_DOMAINS)
    assert all(
        task["manual_approval_required"]
        for task in plan["tasks"]
        if task["execution_class"] == "active_validation"
    )
    assert all(
        task["approval_status"] == "required"
        for task in plan["tasks"]
        if task["manual_approval_required"]
    )


def test_passive_reviews_do_not_require_exploit_approval() -> None:
    plan = build_research_plan(
        system_id="system-1",
        domains=["server", "infrastructure", "supply_chain"],
    )
    passive = [task for task in plan["tasks"] if task["execution_class"] == "passive_review"]

    assert passive
    assert all(task["manual_approval_required"] is False for task in passive)


def test_plan_rejects_unknown_domains() -> None:
    with pytest.raises(ValueError, match="Unsupported"):
        build_research_plan(system_id="system-1", domains=["unknown"])


def test_plan_rejects_duplicate_domains() -> None:
    with pytest.raises(ValueError, match="Duplicate"):
        build_research_plan(system_id="system-1", domains=["model", "model"])


def test_plan_rejects_empty_scope() -> None:
    with pytest.raises(ValueError, match="at least one"):
        build_research_plan(system_id="system-1", domains=[])


def test_plan_rejects_invalid_mode() -> None:
    with pytest.raises(ValueError, match="mode"):
        build_research_plan(system_id="system-1", domains=["model"], mode="forever")


def test_continuous_mode_does_not_remove_stop_conditions() -> None:
    plan = build_research_plan(
        system_id="system-1",
        domains=["model", "mcp"],
        mode="continuous",
    )
    stops = plan["loop_policy"]["stop_conditions"]

    assert "operator_pause_or_cancel" in stops
    assert "authorization_or_scope_change" in stops
    assert "resource_budget_exhausted" in stops
