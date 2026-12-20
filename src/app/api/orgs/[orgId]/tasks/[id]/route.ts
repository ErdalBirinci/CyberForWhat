import { get, run, nowIso } from "@/lib/db";
import { ApiError, requireOrg, withApi } from "@/lib/api";
import { audit } from "@/lib/audit";
import { addFindingHistory } from "@/lib/worker";

type Params = { params: Promise<{ orgId: string; id: string }> };

export async function PATCH(req: Request, { params }: Params) {
  return withApi(async () => {
    const p = await params;
    const orgId = Number(p.orgId);
    const ctx = await requireOrg(req, orgId, "findings.read");
    if (!ctx.can("remediation.assign") && !ctx.can("findings.write")) throw new ApiError(403, "Permission denied.");
    const task = get<{ id: number; finding_id: number | null; status: string; title: string }>("SELECT id, finding_id, status, title FROM remediation_tasks WHERE id = ? AND org_id = ?", Number(p.id), orgId);
    if (!task) throw new ApiError(404, "Task not found.");
    const body = (await req.json().catch(() => ({}))) as { status?: string; dueDate?: string; assigneeUserId?: number | null };
    const now = nowIso();
    if (body.status && ["open", "in_progress", "done", "cancelled"].includes(body.status)) {
      run("UPDATE remediation_tasks SET status = ?, completed_at = ? WHERE id = ?", body.status, body.status === "done" ? now : null, task.id);
      if (task.finding_id) addFindingHistory(task.finding_id, orgId, ctx.user!.id, "task_updated", `Task #${task.id} marked ${body.status}`);
      audit(orgId, ctx.user!.id, "remediation.task_updated", "remediation_task", task.id, { status: body.status }, ctx.ip);
    }
    if (body.assigneeUserId !== undefined) {
      const a = body.assigneeUserId ? Number(body.assigneeUserId) : null;
      if (a && !get("SELECT id FROM organization_memberships WHERE org_id = ? AND user_id = ? AND status = 'active'", orgId, a)) throw new ApiError(400, "Assignee must be an active member.");
      run("UPDATE remediation_tasks SET assignee_user_id = ? WHERE id = ?", a, task.id);
    }
    if (body.dueDate && /^\d{4}-\d{2}-\d{2}$/.test(body.dueDate)) run("UPDATE remediation_tasks SET due_date = ? WHERE id = ?", body.dueDate, task.id);
    return { ok: true };
  });
}
