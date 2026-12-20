import { all, get, run, nowIso, parseJson } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { addFindingHistory } from "@/lib/worker";
import { hasPermission } from "@/lib/rbac";

type Params = { params: Promise<{ orgId: string; id: string }> };

export async function GET(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    await requireOrg(req, orgId, "findings.read");
    const f = get<Record<string, unknown>>("SELECT * FROM findings WHERE id = ? AND org_id = ?", Number(p.id), orgId);
    if (!f) throw new ApiError(404, "Finding not found.");
    return {
      finding: { ...f, remediation_steps: parseJson(f.remediation_steps_json as string, []), references: parseJson(f.references_json as string, []) },
      evidence: all("SELECT id, kind, label, data_json, created_at FROM finding_evidence WHERE finding_id = ? ORDER BY id DESC", f.id),
      comments: all("SELECT c.id, c.body, c.created_at, u.name AS user_name FROM finding_comments c LEFT JOIN users u ON u.id = c.user_id WHERE c.finding_id = ? ORDER BY c.id ASC", f.id),
      history: all("SELECT h.id, h.action, h.detail, h.created_at, u.name AS user_name FROM finding_history h LEFT JOIN users u ON u.id = h.user_id WHERE h.finding_id = ? ORDER BY h.id DESC LIMIT 50", f.id),
      verifications: all("SELECT v.id, v.method, v.result, v.notes, v.created_at, u.name AS verified_by_name FROM finding_verifications v LEFT JOIN users u ON u.id = v.verified_by WHERE v.finding_id = ? ORDER BY v.id DESC", f.id),
      tasks: all("SELECT t.*, u.name AS assignee_name FROM remediation_tasks t LEFT JOIN users u ON u.id = t.assignee_user_id WHERE t.finding_id = ? ORDER BY t.id DESC", f.id),
      acceptances: all("SELECT * FROM risk_acceptances WHERE finding_id = ? ORDER BY id DESC", f.id),
      members: all<{ id: number; name: string }>("SELECT u.id, u.name FROM organization_memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = ? AND m.status = 'active' ORDER BY u.name", orgId),
    };
  });
}

export async function PATCH(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "findings.read");
    const id = Number(p.id);
    const f = get<{ id: number; status: string; title: string; asset_label: string | null; category: string }>("SELECT id, status, title, asset_label, category FROM findings WHERE id = ? AND org_id = ?", id, orgId);
    if (!f) throw new ApiError(404, "Finding not found.");
    const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
    const action = String(body.action || "");
    const now = nowIso();
    const canWrite = hasPermission(ctx.role, "findings.write");

    if (action === "comment") {
      const text = String(body.body || "").trim();
      if (text.length < 2 || text.length > 4000) throw new ApiError(400, "Comment must be 2–4000 characters.");
      run("INSERT INTO finding_comments (finding_id, org_id, user_id, body, created_at) VALUES (?, ?, ?, ?, ?)", id, orgId, ctx.user!.id, text, now);
      addFindingHistory(id, orgId, ctx.user!.id, "comment", text.slice(0, 200));
      return { ok: true };
    }

    if (action === "assign") {
      if (!ctx.can("remediation.assign") && !canWrite) throw new ApiError(403, "Assigning findings requires remediation.assign permission.");
      const ownerId = body.ownerUserId === null || body.ownerUserId === "" ? null : Number(body.ownerUserId);
      if (ownerId !== null) {
        const member = get<{ id: number }>("SELECT user_id AS id FROM organization_memberships WHERE org_id = ? AND user_id = ? AND status = 'active'", orgId, ownerId);
        if (!member) throw new ApiError(400, "Assignee must be an active member of the organization.");
      }
      run("UPDATE findings SET owner_user_id = ?, updated_at = ? WHERE id = ?", ownerId, now, id);
      addFindingHistory(id, orgId, ctx.user!.id, "assigned", ownerId ? `Assigned to user #${ownerId}` : "Assignment cleared");
      return { ok: true };
    }

    if (action === "status") {
      if (!canWrite) throw new ApiError(403, "Changing finding status requires findings.write permission.");
      const status = String(body.status || "");
      const allowed = ["new", "open", "acknowledged", "in_progress", "mitigated", "resolved", "reopened", "false_positive"];
      if (!allowed.includes(status)) throw new ApiError(400, status === "accepted_risk" ? "Use the risk acceptance action with a justification." : "Invalid status.");
      run("UPDATE findings SET status = ?, resolved_at = ?, updated_at = ? WHERE id = ?", status, status === "resolved" || status === "mitigated" ? now : status === "reopened" ? null : null, now, id);
      if (status === "resolved" || status === "mitigated") run("UPDATE findings SET resolved_at = ? WHERE id = ?", now, id);
      addFindingHistory(id, orgId, ctx.user!.id, `status:${status}`, `Status changed from ${f.status} to ${status}`);
      audit(orgId, ctx.user!.id, "finding.status", "finding", id, { from: f.status, to: status }, ctx.ip);
      return { ok: true };
    }

    if (action === "risk_accept") {
      if (!ctx.can("findings.accept_risk")) throw new ApiError(403, "Risk acceptance requires the Security Administrator or Owner role.");
      const justification = String(body.justification || "").trim();
      if (justification.length < 10) throw new ApiError(400, "A written justification (at least 10 characters) is required to accept risk.");
      let expiresAt: string | null = null;
      if (body.expiresAt) {
        const t = Date.parse(String(body.expiresAt));
        if (Number.isNaN(t) || t < Date.now()) throw new ApiError(400, "Expiry date must be in the future.");
        expiresAt = new Date(t).toISOString();
      }
      run("INSERT INTO risk_acceptances (finding_id, org_id, requested_by, approved_by, justification, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", id, orgId, ctx.user!.id, ctx.user!.id, justification, expiresAt, now);
      run("UPDATE findings SET status = 'accepted_risk', updated_at = ? WHERE id = ?", now, id);
      addFindingHistory(id, orgId, ctx.user!.id, "risk_accepted", `Risk accepted by ${ctx.user!.name}: ${justification.slice(0, 200)}${expiresAt ? ` (expires ${expiresAt.slice(0, 10)})` : ""}`);
      audit(orgId, ctx.user!.id, "finding.risk_accepted", "finding", id, { expiresAt }, ctx.ip);
      return { ok: true };
    }

    if (action === "revoke_acceptance") {
      if (!ctx.can("findings.accept_risk")) throw new ApiError(403, "Permission denied.");
      run("UPDATE risk_acceptances SET revoked_at = ? WHERE finding_id = ? AND revoked_at IS NULL", now, id);
      run("UPDATE findings SET status = 'reopened', updated_at = ? WHERE id = ?", now, id);
      addFindingHistory(id, orgId, ctx.user!.id, "risk_acceptance_revoked", "Risk acceptance revoked");
      return { ok: true };
    }

    if (action === "verify") {
      if (!canWrite) throw new ApiError(403, "Recording verification requires findings.write permission.");
      const result = String(body.result || "");
      const notes = String(body.notes || "").trim().slice(0, 2000);
      if (!["confirmed_fixed", "still_present", "remediated"].includes(result)) throw new ApiError(400, "Invalid verification result.");
      run("INSERT INTO finding_verifications (finding_id, org_id, verified_by, method, result, notes, created_at) VALUES (?, ?, ?, 'manual', ?, ?, ?)", id, orgId, ctx.user!.id, result, notes || null, now);
      const nextStatus = result === "confirmed_fixed" ? "resolved" : result === "remediated" ? "mitigated" : "open";
      run("UPDATE findings SET status = ?, resolved_at = ?, updated_at = ? WHERE id = ?", nextStatus, result === "confirmed_fixed" ? now : null, now, id);
      addFindingHistory(id, orgId, ctx.user!.id, "verified", `Verification: ${result}${notes ? ` — ${notes.slice(0, 200)}` : ""}`);
      audit(orgId, ctx.user!.id, "finding.verified", "finding", id, { result }, ctx.ip);
      return { ok: true };
    }

    if (action === "task") {
      if (!ctx.can("remediation.assign")) throw new ApiError(403, "Creating remediation tasks requires remediation.assign permission.");
      const title = String(body.title || "").trim() || `Remediate: ${f.title}`;
      const priority = ["low", "medium", "high", "critical"].includes(String(body.priority)) ? String(body.priority) : "medium";
      let dueDate: string | null = null;
      if (body.dueDate) {
        const d = String(body.dueDate).slice(0, 10);
        if (!/^\d{4}-\d{2}-\d{2}$/.test(d)) throw new ApiError(400, "Due date must use YYYY-MM-DD.");
        dueDate = d;
      }
      let assignee: number | null = body.assigneeUserId ? Number(body.assigneeUserId) : null;
      if (assignee) {
        const member = get<{ id: number }>("SELECT user_id AS id FROM organization_memberships WHERE org_id = ? AND user_id = ? AND status = 'active'", orgId, assignee);
        if (!member) throw new ApiError(400, "Assignee must be an active member of the organization.");
      } else assignee = null;
      const r = run("INSERT INTO remediation_tasks (org_id, finding_id, title, description, assignee_user_id, team, priority, due_date, status, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)", orgId, id, title.slice(0, 200), String(body.description || "").slice(0, 3000) || null, assignee, String(body.team || "").slice(0, 100) || null, priority, dueDate, ctx.user!.id, now);
      if (["new", "open"].includes(f.status)) run("UPDATE findings SET status = 'in_progress', updated_at = ? WHERE id = ?", now, id);
      addFindingHistory(id, orgId, ctx.user!.id, "task_created", `Remediation task #${r.lastInsertRowid} created: ${title.slice(0, 150)}`);
      audit(orgId, ctx.user!.id, "remediation.task_created", "remediation_task", r.lastInsertRowid, { findingId: id }, ctx.ip);
      return { ok: true, taskId: r.lastInsertRowid };
    }

    throw new ApiError(400, "Unknown action.");
  });
}
