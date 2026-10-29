"use client";

import * as Dialog from "@radix-ui/react-dialog";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useAuth } from "@/components/auth-provider";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import type { ResponseAction } from "@/types/operator";

type Command = "approve" | "reject" | "rollback";

export function ResponseActions({ response }: { response: ResponseAction }) {
  const { t } = useI18n();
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
    onError: cause => setError(cause instanceof Error ? cause.message : t("The action was refused.")),
  });

  if (!canApprove && !canReject && !canRollback) return null;
  const open = (action: Command) => { setCommand(action); setReason(""); setError(null); };
  return <>
    <div className="graph-controls">{canApprove && <button className="button primary" onClick={() => open("approve")}>{t("Approve")}</button>}{canReject && <button className="button secondary" onClick={() => open("reject")}>{t("Reject")}</button>}{canRollback && <button className="button danger" onClick={() => open("rollback")}>{t("Request rollback")}</button>}</div>
    <Dialog.Root open={command !== null} onOpenChange={value => { if (!value && !mutation.isPending) setCommand(null); }}>
      <Dialog.Portal><Dialog.Overlay className="dialog-overlay" /><Dialog.Content className="dialog-content"><Dialog.Title>{command === "approve" ? t("Approve response") : command === "reject" ? t("Reject response") : t("Request rollback")}</Dialog.Title><Dialog.Description asChild><div className="dialog-description"><p><strong>{t("Action:")}</strong> {response.action_type}<br /><strong>{t("Target:")}</strong> {response.target_type} {response.target_id}<br /><strong>{t("Mode:")}</strong> {response.dry_run ? t("Dry run · no external mutation") : response.lab_mode ? t("Live lab") : t("Lab mode off")}<br /><strong>{t("Current state:")}</strong> {response.status}</p><p>{t("Approval records an operator decision. The Phase 4 engine will independently check eligibility, allowlist, lab mode and safety gates before any execution.")}</p></div></Dialog.Description><label>{t("Reason")}<textarea rows={3} minLength={10} maxLength={1000} value={reason} onChange={event => setReason(event.target.value)} placeholder={t("Explain the operational decision (10–1000 characters)")} /></label>{error && <p role="alert" className="notice error">{error}</p>}<div className="dialog-actions"><button className="button secondary" disabled={mutation.isPending} onClick={() => setCommand(null)}>{t("Cancel")}</button><button className={command === "approve" ? "button primary" : "button danger"} disabled={mutation.isPending || reason.trim().length < 10} onClick={() => command && mutation.mutate(command)}>{mutation.isPending ? t("Recording…") : command === "approve" ? t("Record approval") : command === "reject" ? t("Record rejection") : t("Request rollback")}</button></div></Dialog.Content></Dialog.Portal>
    </Dialog.Root>
  </>;
}
