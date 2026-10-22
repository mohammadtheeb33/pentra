"use client";

import * as Dialog from "@radix-ui/react-dialog";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useAuth } from "@/components/auth-provider";
import { api } from "@/lib/api";
import type { ResponseAction } from "@/types/operator";

type Command = "approve" | "reject" | "rollback";

export function ResponseActions({ response }: { response: ResponseAction }) {
  const { operator } = useAuth();
  const queryClient = useQueryClient();
  const [command, setCommand] = useState<Command | null>(null);
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string | null>(null);
  const permissions = operator?.permissions ?? [];
  const canApprove = response.status === "pending_approval" && response.requested_by !== operator?.id && permissions.includes(response.action_type === "isolate" ? "responses:approve_isolation" : "responses:approve");
  const canReject = response.status === "pending_approval" && permissions.includes("responses:reject");
  const canRollback = ["successful", "failed", "rollback_failed"].includes(response.status) && response.impact === "high" && !response.dry_run && permissions.includes(response.status === "rollback_failed" ? "responses:emergency_rollback" : "responses:rollback");
  const mutation = useMutation({
    mutationFn: (action: Command) => api<{ id: string; status: string }>(`/responses/${response.id}/${action}`, { method: "POST", body: { reason } }),
    retry: false,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["responses"] });
      await queryClient.invalidateQueries({ queryKey: ["response"] });
      await queryClient.invalidateQueries({ queryKey: ["threat"] });
      await queryClient.invalidateQueries({ queryKey: ["audit"] });
      setCommand(null); setReason(""); setError(null);
    },
    onError: cause => setError(cause instanceof Error ? cause.message : "The action was refused."),
  });

  if (!canApprove && !canReject && !canRollback) return null;
  const open = (action: Command) => { setCommand(action); setReason(""); setError(null); };
  return <>
    <div className="graph-controls">{canApprove && <button className="button primary" onClick={() => open("approve")}>Approve</button>}{canReject && <button className="button secondary" onClick={() => open("reject")}>Reject</button>}{canRollback && <button className="button danger" onClick={() => open("rollback")}>Request rollback</button>}</div>
    <Dialog.Root open={command !== null} onOpenChange={value => { if (!value && !mutation.isPending) setCommand(null); }}>
      <Dialog.Portal><Dialog.Overlay className="dialog-overlay" /><Dialog.Content className="dialog-content"><Dialog.Title>{command === "approve" ? "Approve response" : command === "reject" ? "Reject response" : "Request rollback"}</Dialog.Title><Dialog.Description asChild><div className="dialog-description"><p><strong>Action:</strong> {response.action_type}<br /><strong>Target:</strong> {response.target_type} {response.target_id}<br /><strong>Mode:</strong> {response.dry_run ? "Dry run · no external mutation" : response.lab_mode ? "Live lab" : "Lab mode off"}<br /><strong>Current state:</strong> {response.status}</p><p>Approval records an operator decision. The Phase 4 engine will independently check eligibility, allowlist, lab mode and safety gates before any execution.</p></div></Dialog.Description><label>Reason<textarea rows={3} minLength={10} maxLength={1000} value={reason} onChange={event => setReason(event.target.value)} placeholder="Explain the operational decision (10–1000 characters)" /></label>{error && <p role="alert" className="notice error">{error}</p>}<div className="dialog-actions"><button className="button secondary" disabled={mutation.isPending} onClick={() => setCommand(null)}>Cancel</button><button className={command === "approve" ? "button primary" : "button danger"} disabled={mutation.isPending || reason.trim().length < 10} onClick={() => command && mutation.mutate(command)}>{mutation.isPending ? "Recording…" : command === "approve" ? "Record approval" : command === "reject" ? "Record rejection" : "Request rollback"}</button></div></Dialog.Content></Dialog.Portal>
    </Dialog.Root>
  </>;
}
