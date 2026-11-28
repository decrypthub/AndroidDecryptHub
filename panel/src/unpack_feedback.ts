/** Present the actual unpack receipt, never infer success from HTTP 200 or a dump notification. */
export interface UnpackReply {
  ok?: boolean; error?: string; code?: string; package?: string; runId?: string; failed?: number;
  included?: Array<{ name?: string; sha256?: string }>;
  bundle?: { sha256?: string; size?: number } | null;
  processes?: Array<{ process?: string; pid?: number; error?: string; failed?: number }>;
  _operation?: { id?: string; state?: string; mayHaveExecuted?: boolean };
}
export interface UnpackFeedback {
  kind: 'success' | 'partial' | 'error' | 'unknown';
  message: string; details: string[]; restartAllowed: boolean;
}
export function unpackFeedback(reply: UnpackReply): UnpackFeedback {
  const processes = Array.isArray(reply.processes) ? reply.processes : [];
  const details = processes.flatMap(p => p.error
    ? [`${p.process || '目标进程'}${p.pid ? ` (${p.pid})` : ''}：${p.error}`]
    : Number(p.failed) > 0 ? [`${p.process || '目标进程'}：${p.failed} 项 DEX 导出失败`] : []);
  const evidence = [reply.code, reply.error, ...details].filter(Boolean).join('\n');
  if (reply._operation?.state === 'unknown' || /\bUNKNOWN_EXECUTION\b/.test(evidence)) {
    if (reply._operation?.id) details.push(`原操作：${reply._operation.id}`);
    return { kind: 'unknown', message: '脱壳结果未确认，请先核对记录与原操作回执，勿重复提交。', details, restartAllowed: false };
  }
  const count = Array.isArray(reply.included) ? reply.included.length : 0;
  if (reply.ok === true && count > 0 && reply.bundle?.sha256) {
    const failures = Math.max(Number(reply.failed) || 0, processes.reduce((n, p) => n + (Number(p.failed) || 0), 0));
    return { kind: failures ? 'partial' : 'success', message: `已导出 ${count} 个 DEX 并打包${failures ? `；${failures} 项失败，见下方原因` : '，可在下方下载'}。`, details, restartAllowed: false };
  }
  const controller = evidence.match(/\b(CONTROLLER_BUSY|CONTROLLER_EXPIRED|CONTROLLER_REQUIRED|STALE_CONTROL)\b/)?.[1];
  if (controller) return {
    kind: 'error', message: `运行时控制权不可用（${controller}），本次没有生成 DEX 包。`,
    details: [...details, '确认没有其他任务占用后，可显式重启此 APP 再脱壳；不会自动抢占控制权或重放原操作。'], restartAllowed: true,
  };
  if (reply.ok === true) return { kind: 'unknown', message: '响应未提供可下载的 DEX 包，不能确认脱壳成功；请核对记录。', details, restartAllowed: false };
  return { kind: 'error', message: `脱壳失败：${reply.error || reply.code || '未返回有效结果'}`, details, restartAllowed: false };
}
