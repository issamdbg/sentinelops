"""Asset inventory CRUD (soft delete, private IP validation, per-asset ingestion keys)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..deps import global_rate_limit, require_role
from ..models import Asset, User, utcnow
from ..schemas import (
    AssetApiKeyResponse,
    AssetCreate,
    AssetOptions,
    AssetRead,
    AssetUpdate,
    Page,
)
from ..security import random_api_key
from .common import (
    finding_counts_for_assets,
    page_count,
    set_link_header,
    write_audit,
)

router = APIRouter(prefix="/assets", tags=["assets"], dependencies=[Depends(global_rate_limit)])


def _asset_read(asset: Asset, counts: tuple[int, int] = (0, 0)) -> AssetRead:
    model = AssetRead.model_validate(asset)
    return model.model_copy(update={"open_findings": counts[0], "critical_findings": counts[1]})


async def _get_asset(session: AsyncSession, asset_id: str) -> Asset:
    asset = await session.get(Asset, asset_id)
    if not asset or asset.is_deleted:
        raise HTTPException(status_code=404, detail="asset not found")
    return asset


async def _validate_owner(session: AsyncSession, owner_id: str | None) -> None:
    if owner_id is None:
        return
    owner = await session.get(User, owner_id)
    if not owner:
        raise HTTPException(status_code=422, detail="owner_id does not match an existing user")


@router.get("", response_model=Page[AssetRead])
async def list_assets(
    request: Request,
    response: Response,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    search: str | None = Query(default=None, max_length=100),
    criticality: str | None = Query(default=None),
    tag: str | None = Query(default=None, max_length=32),
    include_deleted: bool = Query(default=False),
    _: User = Depends(require_role("admin", "analyst", "viewer")),
    session: AsyncSession = Depends(get_session),
) -> Page[AssetRead]:
    query = select(Asset)
    if not include_deleted:
        query = query.where(Asset.is_deleted.is_(False))
    if search:
        pattern = f"%{search.strip().lower()}%"
        query = query.where(
            or_(
                func.lower(Asset.hostname).like(pattern),
                func.lower(Asset.ip).like(pattern),
                func.lower(Asset.os).like(pattern),
            )
        )
    if criticality:
        query = query.where(Asset.criticality == criticality.lower())
    rows = (
        await session.execute(query.order_by(Asset.created_at.desc(), Asset.hostname))
    ).scalars().all()
    if tag:
        wanted = tag.strip().lower()
        rows = [row for row in rows if wanted in [str(item).lower() for item in (row.tags or [])]]
    total = len(rows)
    pages = page_count(total, page_size)
    page_rows = rows[(page - 1) * page_size : page * page_size]
    counts = await finding_counts_for_assets(session, [row.id for row in page_rows])
    set_link_header(response, request, page=page, page_size=page_size, total=total, pages=pages)
    return Page(
        items=[_asset_read(row, counts.get(row.id, (0, 0))) for row in page_rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get("/options", response_model=AssetOptions)
async def asset_options(
    _: User = Depends(require_role("admin", "analyst", "viewer")),
    session: AsyncSession = Depends(get_session),
) -> AssetOptions:
    rows = (
        await session.execute(
            select(Asset).where(Asset.is_deleted.is_(False)).order_by(Asset.hostname)
        )
    ).scalars().all()
    return AssetOptions(assets=[{"id": row.id, "hostname": row.hostname} for row in rows])


@router.post("", response_model=AssetRead, status_code=status.HTTP_201_CREATED)
async def create_asset(
    payload: AssetCreate,
    request: Request,
    actor: User = Depends(require_role("admin", "analyst")),
    session: AsyncSession = Depends(get_session),
) -> AssetRead:
    await _validate_owner(session, payload.owner_id)
    asset = Asset(
        hostname=payload.hostname,
        ip=payload.ip,
        os=payload.os,
        criticality=payload.criticality.value,
        owner_id=payload.owner_id,
        tags=payload.tags,
    )
    session.add(asset)
    await session.flush()
    await write_audit(
        session, request, actor, action="asset.create", entity_type="asset", entity_id=asset.id,
        diff={"hostname": asset.hostname, "ip": asset.ip, "criticality": asset.criticality},
    )
    await session.commit()
    await session.refresh(asset)
    return _asset_read(asset)


@router.get("/{asset_id}", response_model=AssetRead)
async def get_asset(
    asset_id: str,
    _: User = Depends(require_role("admin", "analyst", "viewer")),
    session: AsyncSession = Depends(get_session),
) -> AssetRead:
    asset = await _get_asset(session, asset_id)
    counts = await finding_counts_for_assets(session, [asset.id])
    return _asset_read(asset, counts.get(asset.id, (0, 0)))


@router.patch("/{asset_id}", response_model=AssetRead)
async def update_asset(
    asset_id: str,
    payload: AssetUpdate,
    request: Request,
    actor: User = Depends(require_role("admin", "analyst")),
    session: AsyncSession = Depends(get_session),
) -> AssetRead:
    asset = await _get_asset(session, asset_id)
    changes = payload.model_dump(exclude_unset=True)
    if "owner_id" in changes:
        await _validate_owner(session, changes["owner_id"])
    before = {
        "hostname": asset.hostname,
        "ip": asset.ip,
        "os": asset.os,
        "criticality": asset.criticality,
        "owner_id": asset.owner_id,
        "tags": list(asset.tags or []),
    }
    for field_name, value in changes.items():
        if hasattr(value, "value"):
            value = value.value
        setattr(asset, field_name, value)
    after = {
        "hostname": asset.hostname,
        "ip": asset.ip,
        "os": asset.os,
        "criticality": asset.criticality,
        "owner_id": asset.owner_id,
        "tags": list(asset.tags or []),
    }
    await write_audit(
        session, request, actor, action="asset.update", entity_type="asset", entity_id=asset.id,
        diff={"before": before, "after": after},
    )
    await session.commit()
    await session.refresh(asset)
    counts = await finding_counts_for_assets(session, [asset.id])
    return _asset_read(asset, counts.get(asset.id, (0, 0)))


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(
    asset_id: str,
    request: Request,
    actor: User = Depends(require_role("admin", "analyst")),
    session: AsyncSession = Depends(get_session),
) -> Response:
    asset = await _get_asset(session, asset_id)
    asset.is_deleted = True
    asset.api_key_hash = None
    asset.updated_at = utcnow()
    await write_audit(
        session, request, actor, action="asset.soft_delete", entity_type="asset", entity_id=asset.id,
        diff={"hostname": asset.hostname, "soft_deleted": True},
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{asset_id}/api-key", response_model=AssetApiKeyResponse)
async def rotate_asset_api_key(
    asset_id: str,
    request: Request,
    actor: User = Depends(require_role("admin", "analyst")),
    session: AsyncSession = Depends(get_session),
) -> AssetApiKeyResponse:
    asset = await _get_asset(session, asset_id)
    raw_key, key_hash, prefix = random_api_key()
    now = utcnow()
    asset.api_key_hash = key_hash
    asset.api_key_prefix = prefix
    asset.api_key_created_at = now
    asset.api_key_last_used_at = None
    asset.updated_at = now
    await write_audit(
        session, request, actor, action="asset.api_key_rotate", entity_type="asset", entity_id=asset.id,
        diff={"prefix": prefix},
    )
    await session.commit()
    return AssetApiKeyResponse(
        asset_id=asset.id, api_key=raw_key, prefix=prefix, created_at=now
    )


@router.delete("/{asset_id}/api-key", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_asset_api_key(
    asset_id: str,
    request: Request,
    actor: User = Depends(require_role("admin", "analyst")),
    session: AsyncSession = Depends(get_session),
) -> Response:
    asset = await _get_asset(session, asset_id)
    asset.api_key_hash = None
    asset.api_key_prefix = None
    asset.api_key_created_at = None
    asset.api_key_last_used_at = None
    asset.updated_at = utcnow()
    await write_audit(
        session, request, actor, action="asset.api_key_revoke", entity_type="asset", entity_id=asset.id,
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
