"use client";

import {
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useState,
} from "react";
import { useSearchParams } from "next/navigation";
import {
  FilterX,
  KeyRound,
  Loader2,
  Pencil,
  Plus,
  Search,
  Server,
  ShieldOff,
  Trash2,
} from "lucide-react";

import { Badge, CriticalityBadge } from "@/components/Badge";
import { Button } from "@/components/Button";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { EmptyState, ErrorBanner } from "@/components/Feedback";
import { inputClass, selectClass } from "@/components/FormField";
import { PageHeader } from "@/components/PageHeader";
import { Pagination } from "@/components/Pagination";
import { TableSkeleton } from "@/components/Skeleton";
import { TBody, TD, TH, THead, TR, Table } from "@/components/Table";
import { useToast } from "@/components/Toast";
import { apiFetch, describeApiError, type QueryParams } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";
import { formatDate, formatDateTime } from "@/lib/format";
import { canManageAssets, isAdmin } from "@/lib/roles";
import type {
  AssetApiKeyResponse,
  AssetRead,
  Criticality,
  Page,
  User,
} from "@/lib/types";

import { ApiKeyModal } from "./ApiKeyModal";
import { AssetFormModal } from "./AssetFormModal";

const PAGE_SIZE = 20;
const CRITICALITIES: Criticality[] = ["low", "medium", "high", "critical"];
const CRITICALITY_LABEL: Record<Criticality, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

function shortId(value: string): string {
  return value.length > 10 ? `${value.slice(0, 8)}…` : value;
}

function FilterLabel({ htmlFor, children }: { htmlFor: string; children: string }) {
  return (
    <label
      htmlFor={htmlFor}
      className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-400"
    >
      {children}
    </label>
  );
}

function AssetsFallback() {
  return (
    <>
      <PageHeader
        eyebrow="Inventory"
        title="Assets"
        description="Loading the asset inventory…"
      />
      <TableSkeleton rows={6} columns={8} />
    </>
  );
}

function AssetsView() {
  const searchParams = useSearchParams();
  const { user } = useAuth();
  const { toast } = useToast();
  const role = user?.role;
  const canMutate = canManageAssets(role);
  const admin = isAdmin(role);
  const initialSearch = searchParams.get("search") ?? "";

  // Filters
  const [searchInput, setSearchInput] = useState(initialSearch);
  const [debouncedSearch, setDebouncedSearch] = useState(initialSearch);
  const [criticality, setCriticality] = useState<"" | Criticality>("");
  const [tagInput, setTagInput] = useState("");
  const [debouncedTag, setDebouncedTag] = useState("");
  const [page, setPage] = useState(1);
  const [reloadKey, setReloadKey] = useState(0);

  // Data. `loadedKey` records which request the state reflects so `loading`
  // and `error` are derived during render rather than reset inside effects.
  const [data, setData] = useState<Page<AssetRead> | null>(null);
  const [loadedKey, setLoadedKey] = useState<string | null>(null);
  const [failure, setFailure] = useState<{ key: string; message: string } | null>(null);
  const [users, setUsers] = useState<User[]>([]);

  // Dialogs & action state
  const [formState, setFormState] = useState<
    { mode: "create" } | { mode: "edit"; asset: AssetRead } | null
  >(null);
  const [keyState, setKeyState] = useState<{
    asset: AssetRead;
    keyData: AssetApiKeyResponse;
  } | null>(null);
  const [keyBusyId, setKeyBusyId] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<AssetRead | null>(null);
  const [revokingKey, setRevokingKey] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<AssetRead | null>(null);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(searchInput), 300);
    return () => clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedTag(tagInput), 300);
    return () => clearTimeout(timer);
  }, [tagInput]);

  // Only administrators may list users (for the owner selector / owner labels).
  useEffect(() => {
    if (!admin) return;
    let active = true;
    apiFetch<Page<User>>("/users", { query: { page: 1, page_size: 100 } })
      .then((response) => {
        if (active) setUsers(response.items);
      })
      .catch(() => {
        // Non-fatal: the inventory still works without owner labels.
      });
    return () => {
      active = false;
    };
  }, [admin]);

  const usersById = useMemo(() => new Map(users.map((item) => [item.id, item])), [users]);

  const filters = useMemo<QueryParams>(
    () => ({
      search: debouncedSearch.trim() || undefined,
      criticality: criticality || undefined,
      tag: debouncedTag.trim() || undefined,
    }),
    [debouncedSearch, criticality, debouncedTag],
  );
  const requestKey = useMemo(
    () => JSON.stringify({ filters, page, reloadKey }),
    [filters, page, reloadKey],
  );
  const loading = loadedKey !== requestKey;
  const error = failure?.key === requestKey ? failure.message : null;

  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    apiFetch<Page<AssetRead>>("/assets", {
      query: { ...filters, page, page_size: PAGE_SIZE },
      signal: controller.signal,
    })
      .then((response) => {
        if (!active) return;
        setData(response);
        setFailure(null);
        setLoadedKey(requestKey);
        if (response.pages >= 1 && page > response.pages) {
          setPage(response.pages);
        }
      })
      .catch((caught: unknown) => {
        if (!active || controller.signal.aborted) return;
        setFailure({ key: requestKey, message: describeApiError(caught) });
        setLoadedKey(requestKey);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [filters, page, requestKey]);

  const reload = useCallback(() => setReloadKey((current) => current + 1), []);

  const hasFilters = Boolean(searchInput.trim() || criticality || tagInput.trim());

  const clearFilters = () => {
    setSearchInput("");
    setDebouncedSearch("");
    setCriticality("");
    setTagInput("");
    setDebouncedTag("");
    setPage(1);
  };

  const ownerLabel = (asset: AssetRead): string => {
    if (!asset.owner_id) return "Unassigned";
    if (admin) {
      const owner = usersById.get(asset.owner_id);
      if (owner) return owner.full_name ? `${owner.full_name} (${owner.email})` : owner.email;
    }
    return shortId(asset.owner_id);
  };

  const handleIssueKey = async (asset: AssetRead) => {
    if (keyBusyId) return;
    setKeyBusyId(asset.id);
    try {
      const issued = await apiFetch<AssetApiKeyResponse>(`/assets/${asset.id}/api-key`, {
        method: "POST",
      });
      setKeyState({ asset, keyData: issued });
      reload();
    } catch (caught) {
      toast({
        title: "Could not issue API key",
        message: describeApiError(caught),
        tone: "error",
      });
    } finally {
      setKeyBusyId(null);
    }
  };

  const handleRevokeKey = async () => {
    if (!revokeTarget || revokingKey) return;
    setRevokingKey(true);
    try {
      await apiFetch<void>(`/assets/${revokeTarget.id}/api-key`, { method: "DELETE" });
      toast({
        title: "API key revoked",
        message: `Ingestion keys for ${revokeTarget.hostname} can no longer authenticate.`,
        tone: "success",
      });
      setRevokeTarget(null);
      reload();
    } catch (caught) {
      toast({ title: "Revoke failed", message: describeApiError(caught), tone: "error" });
    } finally {
      setRevokingKey(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget || deleting) return;
    setDeleting(true);
    try {
      await apiFetch<void>(`/assets/${deleteTarget.id}`, { method: "DELETE" });
      toast({
        title: "Asset deleted",
        message: `${deleteTarget.hostname} was soft-deleted and its API key revoked.`,
        tone: "success",
      });
      setDeleteTarget(null);
      if (data && data.items.length === 1 && page > 1) {
        setPage(page - 1);
      } else {
        reload();
      }
    } catch (caught) {
      toast({ title: "Delete failed", message: describeApiError(caught), tone: "error" });
    } finally {
      setDeleting(false);
    }
  };

  const handleSaved = (asset: AssetRead, mode: "create" | "edit") => {
    setFormState(null);
    toast({
      title: mode === "create" ? "Asset registered" : "Asset updated",
      message:
        mode === "create"
          ? `${asset.hostname} (${asset.ip}) is now part of the inventory.`
          : `Saved changes to ${asset.hostname}.`,
      tone: "success",
    });
    if (mode === "create" && page !== 1) setPage(1);
    else reload();
  };

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const columnCount = canMutate ? 10 : 9;

  return (
    <>
      <PageHeader
        eyebrow="Inventory"
        title="Assets"
        description="Register internal hosts, assign ownership, track open findings and manage per-asset ingestion API keys."
        actions={
          canMutate ? (
            <Button onClick={() => setFormState({ mode: "create" })}>
              <Plus className="h-4 w-4" aria-hidden="true" />
              Register asset
            </Button>
          ) : (
            <Badge tone="neutral">Read-only role</Badge>
          )
        }
      />

      {/* Filters */}
      <section aria-label="Asset filters" className="panel mb-5 p-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div>
            <FilterLabel htmlFor="assets-search">Search</FilterLabel>
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
                aria-hidden="true"
              />
              <input
                id="assets-search"
                type="search"
                value={searchInput}
                onChange={(event) => {
                  setSearchInput(event.target.value);
                  setPage(1);
                }}
                maxLength={100}
                placeholder="Hostname, IP or OS…"
                className={`${inputClass} pl-9`}
              />
            </div>
          </div>
          <div>
            <FilterLabel htmlFor="assets-criticality">Criticality</FilterLabel>
            <select
              id="assets-criticality"
              value={criticality}
              onChange={(event) => {
                setCriticality(event.target.value as "" | Criticality);
                setPage(1);
              }}
              className={selectClass}
            >
              <option value="">All criticalities</option>
              {CRITICALITIES.map((item) => (
                <option key={item} value={item}>
                  {CRITICALITY_LABEL[item]}
                </option>
              ))}
            </select>
          </div>
          <div>
            <FilterLabel htmlFor="assets-tag">Tag</FilterLabel>
            <input
              id="assets-tag"
              value={tagInput}
              onChange={(event) => {
                setTagInput(event.target.value);
                setPage(1);
              }}
              maxLength={32}
              placeholder="e.g. production"
              className={inputClass}
            />
          </div>
          <div className="flex items-end">
            <Button
              variant="ghost"
              onClick={clearFilters}
              disabled={!hasFilters}
              className="w-full justify-center border border-slate-800 sm:w-auto"
            >
              <FilterX className="h-4 w-4" aria-hidden="true" />
              Clear filters
            </Button>
          </div>
        </div>
      </section>

      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 px-1">
        <p className="flex items-center gap-2 text-sm text-slate-400">
          <Server className="h-4 w-4 text-slate-500" aria-hidden="true" />
          {loading && !data ? (
            "Loading assets…"
          ) : (
            <>
              <span className="font-semibold text-slate-200">{total.toLocaleString("en-US")}</span>
              {total === 1 ? "asset" : "assets"}
              {data && data.pages > 1 ? ` · page ${data.page} of ${data.pages}` : ""}
            </>
          )}
        </p>
        {hasFilters ? <Badge tone="accent">Filters active</Badge> : null}
      </div>

      {loading ? (
        <TableSkeleton rows={6} columns={columnCount} />
      ) : error ? (
        <ErrorBanner title="Could not load assets" message={error} onRetry={reload} />
      ) : items.length === 0 ? (
        <div className="panel">
          {hasFilters ? (
            <EmptyState
              icon={<FilterX className="h-5 w-5" aria-hidden="true" />}
              title="No assets match these filters"
              description="Adjust the search, criticality or tag filter, or clear them to list the whole inventory."
              action={
                <Button variant="secondary" onClick={clearFilters}>
                  Clear filters
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={<Server className="h-5 w-5" aria-hidden="true" />}
              title="No assets registered yet"
              description={
                canMutate
                  ? "Register your first internal host so findings, alerts and ingestion API keys can be attached to it."
                  : "No assets are in scope yet. Ask an analyst or administrator to register internal hosts."
              }
              action={
                canMutate ? (
                  <Button onClick={() => setFormState({ mode: "create" })}>
                    <Plus className="h-4 w-4" aria-hidden="true" />
                    Register asset
                  </Button>
                ) : undefined
              }
            />
          )}
        </div>
      ) : (
        <>
          <Table>
            <THead>
              <tr>
                <TH>Hostname</TH>
                <TH>IP address</TH>
                <TH>OS</TH>
                <TH>Criticality</TH>
                <TH>Owner</TH>
                <TH>Tags</TH>
                <TH align="right">Open findings</TH>
                <TH>API key prefix</TH>
                <TH>Created</TH>
                {canMutate ? (
                  <TH align="right">
                    <span className="sr-only">Actions</span>
                    <span aria-hidden="true">Actions</span>
                  </TH>
                ) : null}
              </tr>
            </THead>
            <TBody>
              {items.map((asset) => {
                const keyBusy = keyBusyId === asset.id;
                const hasKey = Boolean(asset.api_key_prefix);
                const visibleTags = asset.tags.slice(0, 3);
                const extraTags = asset.tags.length - visibleTags.length;
                return (
                  <TR key={asset.id}>
                    <TD>
                      <span className="font-mono text-sm font-medium text-slate-100">
                        {asset.hostname}
                      </span>
                    </TD>
                    <TD>
                      <span className="font-mono text-xs text-slate-300">{asset.ip}</span>
                    </TD>
                    <TD>
                      <span className="text-xs text-slate-300">{asset.os}</span>
                    </TD>
                    <TD>
                      <CriticalityBadge criticality={asset.criticality} />
                    </TD>
                    <TD className="max-w-[13rem]">
                      <span
                        className="block truncate text-xs text-slate-300"
                        title={asset.owner_id ?? "No owner assigned"}
                      >
                        {ownerLabel(asset)}
                      </span>
                    </TD>
                    <TD>
                      {asset.tags.length > 0 ? (
                        <div className="flex flex-wrap items-center gap-1">
                          {visibleTags.map((tag) => (
                            <span
                              key={tag}
                              className="rounded border border-slate-700/80 bg-slate-800/60 px-1.5 py-0.5 text-[10px] font-medium text-slate-300"
                            >
                              {tag}
                            </span>
                          ))}
                          {extraTags > 0 ? (
                            <span
                              className="rounded border border-slate-700/80 bg-slate-900 px-1.5 py-0.5 text-[10px] text-slate-400"
                              title={asset.tags.slice(3).join(", ")}
                            >
                              +{extraTags}
                            </span>
                          ) : null}
                        </div>
                      ) : (
                        <span className="text-xs text-slate-600">—</span>
                      )}
                    </TD>
                    <TD align="right">
                      <span className="inline-flex items-baseline gap-1.5">
                        <span className="font-mono text-sm font-semibold text-slate-100">
                          {asset.open_findings}
                        </span>
                        {asset.critical_findings > 0 ? (
                          <span className="text-[11px] font-medium text-rose-300">
                            {asset.critical_findings} crit
                          </span>
                        ) : null}
                      </span>
                    </TD>
                    <TD>
                      {asset.api_key_prefix ? (
                        <span className="inline-flex items-center gap-1.5">
                          <Badge tone="cyan" className="font-mono">
                            {asset.api_key_prefix}…
                          </Badge>
                        </span>
                      ) : (
                        <span className="text-xs text-slate-500">No key</span>
                      )}
                    </TD>
                    <TD>
                      <span
                        className="whitespace-nowrap text-xs text-slate-300"
                        title={formatDateTime(asset.created_at)}
                      >
                        {formatDate(asset.created_at)}
                      </span>
                    </TD>
                    {canMutate ? (
                      <TD align="right">
                        <div className="flex items-center justify-end gap-0.5">
                          <button
                            type="button"
                            onClick={() => setFormState({ mode: "edit", asset })}
                            aria-label={`Edit ${asset.hostname}`}
                            title="Edit asset"
                            className="rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80"
                          >
                            <Pencil className="h-4 w-4" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleIssueKey(asset)}
                            disabled={keyBusy || (keyBusyId !== null && !keyBusy)}
                            aria-label={`${hasKey ? "Rotate" : "Generate"} API key for ${asset.hostname}`}
                            title={hasKey ? "Rotate API key" : "Generate API key"}
                            className="rounded-lg p-1.5 text-cyan-300 transition-colors hover:bg-cyan-500/10 hover:text-cyan-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80 disabled:cursor-not-allowed disabled:opacity-40"
                          >
                            {keyBusy ? (
                              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                            ) : (
                              <KeyRound className="h-4 w-4" aria-hidden="true" />
                            )}
                          </button>
                          {hasKey ? (
                            <button
                              type="button"
                              onClick={() => setRevokeTarget(asset)}
                              aria-label={`Revoke API key for ${asset.hostname}`}
                              title="Revoke API key"
                              className="rounded-lg p-1.5 text-amber-300 transition-colors hover:bg-amber-500/10 hover:text-amber-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80"
                            >
                              <ShieldOff className="h-4 w-4" aria-hidden="true" />
                            </button>
                          ) : null}
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(asset)}
                            aria-label={`Delete ${asset.hostname}`}
                            title="Delete asset"
                            className="rounded-lg p-1.5 text-rose-300 transition-colors hover:bg-rose-500/10 hover:text-rose-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/80"
                          >
                            <Trash2 className="h-4 w-4" aria-hidden="true" />
                          </button>
                        </div>
                      </TD>
                    ) : null}
                  </TR>
                );
              })}
            </TBody>
          </Table>

          <div className="mt-4">
            <Pagination
              page={data?.page ?? page}
              pages={data?.pages ?? 1}
              total={total}
              pageSize={data?.page_size ?? PAGE_SIZE}
              onPageChange={(next) => {
                setPage(next);
                if (typeof window !== "undefined") {
                  window.scrollTo({ top: 0, behavior: "smooth" });
                }
              }}
              itemLabel="assets"
            />
          </div>
        </>
      )}

      {formState ? (
        <AssetFormModal
          asset={formState.mode === "edit" ? formState.asset : undefined}
          users={users}
          canAssignOwner={admin}
          onClose={() => setFormState(null)}
          onSaved={handleSaved}
        />
      ) : null}

      {keyState ? (
        <ApiKeyModal
          asset={keyState.asset}
          keyData={keyState.keyData}
          onClose={() => setKeyState(null)}
        />
      ) : null}

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        title="Revoke asset API key?"
        description={
          <>
            The ingestion key with prefix{" "}
            <code className="font-mono text-cyan-200">{revokeTarget?.api_key_prefix}…</code> for{" "}
            <span className="font-medium text-slate-100">{revokeTarget?.hostname}</span> will stop
            working immediately. Log and scan ingestion authenticating with this key will be
            rejected with 401.
          </>
        }
        confirmLabel="Revoke key"
        loading={revokingKey}
        onConfirm={() => void handleRevokeKey()}
        onClose={() => {
          if (!revokingKey) setRevokeTarget(null);
        }}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete this asset?"
        description={
          <>
            <span className="font-medium text-slate-100">{deleteTarget?.hostname}</span> will be
            soft-deleted and its API key revoked. It disappears from the inventory, finding
            filters and exports; the record is retained for audit purposes.
          </>
        }
        confirmLabel="Delete asset"
        loading={deleting}
        onConfirm={() => void handleDelete()}
        onClose={() => {
          if (!deleting) setDeleteTarget(null);
        }}
      />
    </>
  );
}

export default function AssetsPage() {
  return (
    <Suspense fallback={<AssetsFallback />}>
      <AssetsView />
    </Suspense>
  );
}
