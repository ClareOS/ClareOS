import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  HelpCircle,
  Loader2,
  RefreshCw,
  Sparkles,
  Stethoscope,
  X,
} from 'lucide-react';
import { apiFetch, formatDateTime } from '../../lib/api';
import type { ErrorDoctorDiagnosis, IncidentAiExplanationResult } from '../../types/api';
import type { NavTab } from '../layout/navigation';
import { Button } from '../ui/Button';
import { FeedbackBanner } from '../ui/FeedbackBanner';

interface ErrorDoctorDrawerProps {
  open: boolean;
  onClose: () => void;
  incidentId?: string | null;
  projectId?: string | null;
  canUseAi?: boolean;
  onNavigateTab?: (tab: NavTab) => void;
  onOpenApplication?: (projectId: string) => void;
  onOpenDeployments?: (projectId: string) => void;
  onOpenLogs?: (projectId: string) => void;
}

function checkStatusIcon(status: 'ok' | 'warning' | 'error' | 'unavailable') {
  switch (status) {
    case 'ok':
      return <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" aria-hidden="true" />;
    case 'warning':
      return <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" aria-hidden="true" />;
    case 'error':
      return <AlertCircle className="w-3.5 h-3.5 text-rose-600 dark:text-rose-400 shrink-0" aria-hidden="true" />;
    default:
      return <HelpCircle className="w-3.5 h-3.5 text-zinc-500 dark:text-zinc-400 shrink-0" aria-hidden="true" />;
  }
}

export function ErrorDoctorDrawer({
  open,
  onClose,
  incidentId,
  projectId,
  canUseAi = true,
  onNavigateTab,
  onOpenApplication,
  onOpenDeployments,
  onOpenLogs,
}: ErrorDoctorDrawerProps) {
  const [diagnosis, setDiagnosis] = useState<ErrorDoctorDiagnosis | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [aiResult, setAiResult] = useState<IncidentAiExplanationResult | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);

  const loadDiagnosis = useCallback(async () => {
    if (!open || (!incidentId && !projectId)) return;
    setLoading(true);
    setError(null);
    setAiResult(null);
    setAiError(null);
    try {
      const url = incidentId
        ? `/api/monitoring/incidents/${encodeURIComponent(incidentId)}/diagnose`
        : `/api/sites-apps/${encodeURIComponent(projectId!)}/diagnose`;
      const res = await apiFetch<{ diagnosis: ErrorDoctorDiagnosis }>(url);
      setDiagnosis(res.diagnosis);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate diagnostics.');
    } finally {
      setLoading(false);
    }
  }, [open, incidentId, projectId]);

  useEffect(() => {
    if (open) {
      loadDiagnosis().catch(() => undefined);
    }
  }, [open, loadDiagnosis]);

  const handleRequestAiExplanation = async () => {
    if (!incidentId) return;
    setAiLoading(true);
    setAiError(null);
    try {
      const res = await apiFetch<IncidentAiExplanationResult>(
        `/api/monitoring/incidents/${encodeURIComponent(incidentId)}/ai-explain`,
        { method: 'POST', body: JSON.stringify({}) }
      );
      setAiResult(res);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Advisory AI explainer request failed.');
    } finally {
      setAiLoading(false);
    }
  };

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Error Doctor Diagnostics"
      className="fixed inset-0 z-50 flex justify-end"
    >
      <div className="fixed inset-0 bg-zinc-950/60 backdrop-blur-[2px]" onClick={onClose} />
      <aside className="relative z-10 w-full max-w-2xl bg-white dark:bg-zinc-950 border-l border-zinc-200 dark:border-zinc-800 flex flex-col h-full shadow-popover">
        {/* Header */}
        <div className="px-5 py-4 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-orange-500/10 text-orange-600 dark:text-orange-400 flex items-center justify-center shrink-0">
              <Stethoscope className="w-4 h-4" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                Error Doctor Diagnostics
              </h2>
              <p className="text-xs text-zinc-500 dark:text-zinc-400 truncate">
                {diagnosis?.projectName
                  ? `${diagnosis.projectName} · Deterministic evidence analysis`
                  : 'Deterministic cross-subsystem evidence correlation'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <Button variant="outline" size="xs" onClick={loadDiagnosis} disabled={loading}>
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>Refresh</span>
            </Button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close Error Doctor"
              className="p-1.5 rounded-lg hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-5 text-xs">
          {loading && !diagnosis ? (
            <div className="py-14 flex items-center justify-center gap-2 text-zinc-500">
              <Loader2 className="w-4 h-4 animate-spin text-orange-600 dark:text-orange-400" aria-hidden="true" />
              <span>Correlating health checks, deployments, domains, and security posture...</span>
            </div>
          ) : error ? (
            <FeedbackBanner
              variant="error"
              title="Diagnostics unavailable"
              message={error}
              action={
                <Button variant="outline" size="xs" onClick={loadDiagnosis}>
                  Retry
                </Button>
              }
            />
          ) : diagnosis ? (
            <>
              {/* Plain-language Summary */}
              <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/60 p-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                    {diagnosis.headline}
                  </span>
                  <span className="font-mono text-[11px] uppercase tracking-wide px-2 py-0.5 rounded bg-zinc-200/80 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300">
                    {diagnosis.overallStatus}
                  </span>
                </div>
                <p className="text-zinc-700 dark:text-zinc-300 leading-relaxed">
                  {diagnosis.plainLanguageSummary}
                </p>
                <div className="text-[11px] text-zinc-500 dark:text-zinc-400 flex flex-wrap gap-x-3 gap-y-1 pt-1">
                  <span>Generated {formatDateTime(diagnosis.generatedAt)}</span>
                  <span>· Audit evidence: {diagnosis.auditIncluded ? 'Included' : 'Withheld (audit.read required)'}</span>
                  <span>· Security posture: {diagnosis.securityIncluded ? 'Included' : 'Withheld (security.manage required)'}</span>
                </div>
              </div>

              {/* Advisory AI Explainer (only on incidents; strictly optional & labeled) */}
              {incidentId && (
                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-zinc-950 dark:text-zinc-50 flex items-center gap-1.5">
                        <Sparkles className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400" aria-hidden="true" />
                        <span>Advisory AI Explanation (Optional)</span>
                      </div>
                      <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
                        Uses sanitized, secret-redacted incident telemetry only. Advisory — verify with recorded evidence below.
                      </p>
                    </div>
                    {canUseAi && (
                      <Button
                        variant="outline"
                        size="xs"
                        loading={aiLoading}
                        onClick={handleRequestAiExplanation}
                      >
                        <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{aiResult ? 'Regenerate AI Summary' : 'Explain with AI'}</span>
                      </Button>
                    )}
                  </div>

                  {aiError && (
                    <FeedbackBanner variant="warning" message={aiError} onDismiss={() => setAiError(null)} />
                  )}

                  {aiResult && !aiResult.available && (
                    <FeedbackBanner
                      variant="info"
                      title="AI explanation unavailable"
                      message={
                        aiResult.reason ||
                        'Gemini API key or organization AI features are not configured. Deterministic diagnostics remain fully functional.'
                      }
                    />
                  )}

                  {aiResult?.available && aiResult.explanation && (
                    <div className="rounded-lg bg-orange-50/60 dark:bg-orange-950/20 border border-orange-200/80 dark:border-orange-900/50 p-3.5 space-y-2.5">
                      <div className="flex items-center justify-between text-[11px] text-orange-800 dark:text-orange-300 font-medium">
                        <span>Advisory AI Assessment · Not an authoritative root cause</span>
                        {aiResult.model && <span className="font-mono">{aiResult.model}</span>}
                      </div>
                      <p className="text-zinc-800 dark:text-zinc-200">{aiResult.explanation.summary}</p>
                      {aiResult.explanation.likelyCauses.length > 0 && (
                        <div>
                          <div className="font-semibold text-zinc-900 dark:text-zinc-100 mb-1">Possible Causes</div>
                          <ul className="list-disc pl-4 space-y-0.5 text-zinc-700 dark:text-zinc-300">
                            {aiResult.explanation.likelyCauses.map((c, idx) => (
                              <li key={idx}>{c}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {aiResult.explanation.nextInvestigationSteps.length > 0 && (
                        <div>
                          <div className="font-semibold text-zinc-900 dark:text-zinc-100 mb-1">Next Investigation Steps</div>
                          <ul className="list-disc pl-4 space-y-0.5 text-zinc-700 dark:text-zinc-300">
                            {aiResult.explanation.nextInvestigationSteps.map((s, idx) => (
                              <li key={idx}>{s}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {aiResult.explanation.cautions.length > 0 && (
                        <div className="text-[11px] text-amber-800 dark:text-amber-300">
                          Cautions: {aiResult.explanation.cautions.join(' · ')}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {/* System Checks */}
              <div className="space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                  Subsystem Health Checks
                </h3>
                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {diagnosis.systemChecks.map((chk) => (
                    <div key={chk.key} className="p-3 flex items-start gap-2.5">
                      <div className="mt-0.5">{checkStatusIcon(chk.status)}</div>
                      <div className="min-w-0">
                        <div className="font-medium text-zinc-950 dark:text-zinc-50">{chk.label}</div>
                        <div className="text-zinc-600 dark:text-zinc-400 mt-0.5">{chk.detail}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Ranked Hypotheses (Clearly labeled as hypotheses) */}
              <div className="space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                  Hypotheses (Inferred from Recorded Evidence)
                </h3>
                {diagnosis.hypotheses.length === 0 ? (
                  <p className="text-zinc-500 dark:text-zinc-400">
                    No active failure hypotheses detected across inspected subsystems.
                  </p>
                ) : (
                  <div className="space-y-2.5">
                    {diagnosis.hypotheses.map((hyp, idx) => (
                      <div
                        key={idx}
                        className="rounded-xl border border-zinc-200 dark:border-zinc-800 p-3.5 space-y-1.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-zinc-950 dark:text-zinc-50">{hyp.title}</span>
                          <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300">
                            {hyp.confidence} confidence hypothesis
                          </span>
                        </div>
                        <p className="text-zinc-600 dark:text-zinc-300">{hyp.reasoning}</p>
                        {hyp.supportingEvidence.length > 0 && (
                          <div className="text-[11px] text-zinc-500 dark:text-zinc-400 pt-1">
                            Evidence: {hyp.supportingEvidence.join(' · ')}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Recorded Evidence Timeline */}
              <div className="space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                  Recorded Evidence ({diagnosis.evidence.length})
                </h3>
                {diagnosis.evidence.length === 0 ? (
                  <p className="text-zinc-500 dark:text-zinc-400">No recent failure evidence recorded.</p>
                ) : (
                  <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-100 dark:divide-zinc-800/80">
                    {diagnosis.evidence.map((ev) => (
                      <div key={ev.id} className="p-3 space-y-0.5">
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className={`font-medium ${
                              ev.severity === 'error'
                                ? 'text-rose-700 dark:text-rose-300'
                                : ev.severity === 'warning'
                                  ? 'text-amber-700 dark:text-amber-300'
                                  : 'text-zinc-900 dark:text-zinc-100'
                            }`}
                          >
                            [{ev.source}] {ev.fact}
                          </span>
                          <span className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400 shrink-0">
                            {formatDateTime(ev.timestamp)}
                          </span>
                        </div>
                        {ev.detail && <div className="text-zinc-600 dark:text-zinc-400">{ev.detail}</div>}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Recommended Actions */}
              {diagnosis.recommendedActions.length > 0 && (
                <div className="space-y-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                    Recommended Recovery Actions
                  </h3>
                  <div className="space-y-2">
                    {diagnosis.recommendedActions.map((act, idx) => (
                      <div
                        key={idx}
                        className="rounded-xl border border-zinc-200 dark:border-zinc-800 p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                      >
                        <div>
                          <div className="font-semibold text-zinc-950 dark:text-zinc-50">{act.title}</div>
                          <div className="text-zinc-600 dark:text-zinc-400 mt-0.5">{act.instruction}</div>
                        </div>
                        {(onNavigateTab || onOpenApplication || onOpenDeployments || onOpenLogs) && (
                          <Button
                            variant="outline"
                            size="xs"
                            className="shrink-0"
                            onClick={() => {
                              const pid = diagnosis.projectId || projectId;
                              if (act.targetTab === 'sites_apps' && pid && onOpenApplication) {
                                onOpenApplication(pid);
                              } else if (act.targetTab === 'deployments' && pid && onOpenDeployments) {
                                onOpenDeployments(pid);
                              } else if (act.targetTab === 'monitoring' && pid && onOpenLogs) {
                                onOpenLogs(pid);
                              } else if (onNavigateTab) {
                                onNavigateTab(act.targetTab);
                              }
                              onClose();
                            }}
                          >
                            <span>Open</span>
                            <ArrowRight className="w-3 h-3" aria-hidden="true" />
                          </Button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <p className="text-[11px] text-zinc-500 dark:text-zinc-400 border-t border-zinc-200 dark:border-zinc-800 pt-3">
                {diagnosis.advisoryNotice}
              </p>
            </>
          ) : null}
        </div>
      </aside>
    </div>
  );
}
