"use client";

import { useParams } from "next/navigation";

export function useOrgId(): number {
  const p = useParams<{ orgId: string }>();
  return Number(p?.orgId);
}

export type ApiResult<T = Record<string, unknown>> = { ok: boolean; status: number; data: T & { error?: string; message?: string; ok?: boolean } };

export async function api<T = Record<string, unknown>>(url: string, method: "GET" | "POST" | "PATCH" | "PUT" | "DELETE" = "GET", body?: unknown): Promise<ApiResult<T>> {
  try {
    const res = await fetch(url, {
      method,
      headers: body !== undefined ? { "content-type": "application/json" } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    let data: Record<string, unknown> = {};
    try { data = await res.json(); } catch { data = {}; }
    return { ok: res.ok, status: res.status, data: data as T & { error?: string } };
  } catch {
    return { ok: false, status: 0, data: { error: "Network error. Check your connection and try again." } as T & { error?: string } };
  }
}

export function fmtDate(s: string | null | undefined): string {
  if (!s) return "—";
  return s.slice(0, 16).replace("T", " ");
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}
