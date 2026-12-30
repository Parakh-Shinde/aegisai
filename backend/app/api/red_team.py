from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import bind_request_actor, request_actor, require_roles
from app.core.database import get_db
from app.core.security import require_api_key, validate_identifier
from app.db.models import AISystemProfileRecord, UserRole
from app.services.audit import write_audit_log
from app.services.red_team_planner import SUPPORTED_DOMAINS, build_research_plan

router = APIRouter(
    prefix="/red-team",
    tags=["Continuous Red Team"],
    dependencies=[Depends(require_api_key), Depends(bind_request_actor)],
)
DBSession = Annotated[Session, Depends(get_db)]


class ResearchPlanRequest(BaseModel):
    system_id: str = Field(min_length=1, max_length=128)
    domains: list[str] = Field(min_length=1, max_length=len(SUPPORTED_DOMAINS))
    mode: Literal["campaign", "continuous"] = "campaign"
    authorized_scope_confirmed: bool


@router.post(
    "/plans",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN))],
)
def create_research_plan(
    request: ResearchPlanRequest,
    db: DBSession,
) -> dict:
    if not request.authorized_scope_confirmed:
        raise HTTPException(
            status_code=422,
            detail="Confirm written authorization and the exact assessment scope.",
        )
    validate_identifier(request.system_id, "system_id")
    actor = request_actor(db)
    system = db.scalar(
        select(AISystemProfileRecord).where(
            AISystemProfileRecord.id == request.system_id,
            AISystemProfileRecord.organization_id == actor.organization_id,
        )
    )
    if system is None:
        raise HTTPException(status_code=404, detail="AI system profile not found.")

    try:
        plan = build_research_plan(
            system_id=system.id,
            domains=request.domains,
            mode=request.mode,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    write_audit_log(
        db,
        organization_id=actor.organization_id,
        actor_id=actor.user_id,
        action="red_team.research_plan.create",
        resource_type="ai_system_profile",
        resource_id=system.id,
        details={
            "mode": request.mode,
            "domains": plan["domains"],
            "task_count": plan["task_count"],
            "active_validation_tasks": sum(
                task["manual_approval_required"] for task in plan["tasks"]
            ),
        },
    )
    db.commit()
    return plan
