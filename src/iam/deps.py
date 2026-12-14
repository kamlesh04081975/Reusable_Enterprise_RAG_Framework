"""FastAPI dependencies for authentication and authorisation (RBAC + ABAC)."""

from __future__ import annotations

from typing import Annotated, Callable, Optional

from fastapi import Depends, HTTPException, Request
from src.iam.abac import get_abac_engine
from src.iam.permissions import Permission
from src.iam.principal import Principal
from src.iam.service import write_audit


def get_principal(request: Request) -> Principal:
    principal = getattr(request.state, "principal", None)
    if principal is None:
        raise HTTPException(status_code=401, detail="Authentication required", headers={"WWW-Authenticate": "Bearer"})
    return principal


def get_optional_principal(request: Request) -> Optional[Principal]:
    return getattr(request.state, "principal", None)


PrincipalDep = Annotated[Principal, Depends(get_principal)]


def authorize(
    principal: Principal,
    permission: Permission | str,
    *,
    subscription: Optional[str] = None,
    resource: Optional[dict] = None,
    request: Optional[Request] = None,
    audit_allow: bool = False,
) -> None:
    """RBAC then ABAC. Raises 403 (and audits) on deny."""
    perm = permission.value if isinstance(permission, Permission) else permission
    sub = subscription.upper() if subscription else None
    request_id = getattr(getattr(request, "state", None), "request_id", "") if request else ""
    res = dict(resource or {})
    if sub:
        res.setdefault("subscription", sub)
        view = principal.subscriptions.get(sub)
        if view:
            for k, v in (view.features or {}).items():
                res.setdefault(f"feature_{k}", v)
    elif principal.primary_subscription:
        view = principal.subscriptions.get(principal.primary_subscription)
        if view:
            for k, v in (view.features or {}).items():
                res.setdefault(f"feature_{k}", v)
    if principal.is_main_admin:
        for k in ("feature_web_search", "feature_agentic", "feature_hitl"):
            res.setdefault(k, True)

    if not principal.has(perm, sub):
        reason = f"missing permission {perm}" + (f" in subscription {sub}" if sub else "")
        write_audit(action=perm, decision="deny", principal=principal, resource=str(res), reason=reason, request_id=request_id, subscription_code=sub)
        raise HTTPException(status_code=403, detail=f"Forbidden: {reason}")

    decision = get_abac_engine().evaluate(principal, perm, res)
    if not decision.allowed:
        write_audit(
            action=perm,
            decision="deny",
            principal=principal,
            resource=str(res),
            reason=decision.reason,
            request_id=request_id,
            subscription_code=sub,
            details={"policy": decision.policy_id},
        )
        raise HTTPException(status_code=403, detail=f"Forbidden by policy: {decision.reason}")
    if audit_allow:
        write_audit(action=perm, decision="allow", principal=principal, resource=str(res), request_id=request_id, subscription_code=sub)


def require(permission: Permission | str) -> Callable[..., Principal]:
    """Dependency factory: requires ``permission`` in *any* subscription (or globally).

    Endpoints acting on a specific subscription must additionally call ``authorize(...,
    subscription=code)`` with the target code from the request.
    """

    def _dep(request: Request, principal: PrincipalDep) -> Principal:
        authorize(principal, permission, request=request)
        return principal

    return _dep
