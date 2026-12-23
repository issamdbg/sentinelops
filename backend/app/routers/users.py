"""User administration (admin only)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..deps import global_rate_limit, require_role
from ..models import Role, User
from ..schemas import Page, UserCreate, UserRead, UserUpdate
from ..security import hash_password
from .common import page_count, set_link_header, write_audit

router = APIRouter(prefix="/users", tags=["users"], dependencies=[Depends(global_rate_limit)])


@router.get("", response_model=Page[UserRead])
async def list_users(
    request: Request,
    response: Response,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    search: str | None = Query(default=None, max_length=100),
    _: User = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> Page[UserRead]:
    query = select(User)
    if search:
        pattern = f"%{search.lower()}%"
        query = query.where(
            or_(func.lower(User.email).like(pattern), func.lower(User.full_name).like(pattern))
        )
    total = (
        await session.execute(select(func.count()).select_from(query.subquery()))
    ).scalar_one()
    pages = page_count(total, page_size)
    rows = (
        await session.execute(
            query.order_by(User.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
        )
    ).scalars().all()
    set_link_header(response, request, page=page, page_size=page_size, total=total, pages=pages)
    return Page(
        items=[UserRead.model_validate(user) for user in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.post("", response_model=UserRead, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreate,
    request: Request,
    actor: User = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> UserRead:
    email = str(payload.email).lower()
    existing = (
        await session.execute(select(User).where(func.lower(User.email) == email))
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="a user with this email already exists"
        )
    user = User(
        email=email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=payload.role.value,
        is_active=True,
    )
    session.add(user)
    await session.flush()
    await write_audit(
        session,
        request,
        actor,
        action="user.create",
        entity_type="user",
        entity_id=user.id,
        diff={"email": user.email, "role": user.role},
    )
    await session.commit()
    await session.refresh(user)
    return UserRead.model_validate(user)


@router.get("/{user_id}", response_model=UserRead)
async def get_user(
    user_id: str,
    _: User = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> UserRead:
    user = await session.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="user not found")
    return UserRead.model_validate(user)


@router.patch("/{user_id}", response_model=UserRead)
async def update_user(
    user_id: str,
    payload: UserUpdate,
    request: Request,
    actor: User = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> UserRead:
    user = await session.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="user not found")
    changes = payload.model_dump(exclude_unset=True)
    if user.id == actor.id:
        if changes.get("is_active") is False:
            raise HTTPException(status_code=422, detail="you cannot deactivate your own account")
        if "role" in changes and changes["role"] != Role.ADMIN:
            raise HTTPException(status_code=422, detail="you cannot demote your own account")
    before = {"full_name": user.full_name, "role": user.role, "is_active": user.is_active}
    for field_name, value in changes.items():
        if hasattr(value, "value"):
            value = value.value
        setattr(user, field_name, value)
    after = {"full_name": user.full_name, "role": user.role, "is_active": user.is_active}
    diff = {"before": before, "after": after}
    await write_audit(
        session, request, actor, action="user.update", entity_type="user", entity_id=user.id, diff=diff
    )
    await session.commit()
    await session.refresh(user)
    return UserRead.model_validate(user)
