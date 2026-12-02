import { useEffect, useMemo, useState } from 'react';
import { Play, ShieldCheck } from 'lucide-react';
import { apiFetch } from '../../lib/api';
import type {
  AiGatewayProviderMeta,
  AiProviderCredentialPublic,
  ManagedAiGatewayItem,
  WorkersAiModelItem,
} from '../../types/api';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Textarea } from '../ui/FormControls';
import { useToast } from '../ui/ToastProvider';

interface AiPlaygroundSectionProps {
  accountId: string;
  models: WorkersAiModelItem[];
  gateways: ManagedAiGatewayItem[];
  providers: AiGatewayProviderMeta[];
  credentials: AiProviderCredentialPublic[];
  initialModel?: string;
}

const MAX_BYTES = 32_768;

const DEFAULT_TEMPLATES: Record<string, { model: string; payload: string }> = {
  'workers-ai': {
    model: '@cf/meta/llama-3.1-8b-instruct',
    payload:
      '{\n  "messages": [\n    { "role": "user", "content": "Summarize Cloudflare Workers edge benefits in two concise sentences." }\n  ]\n}',
  },
  openai: {
    model: 'gpt-4o-mini',
    payload:
      '{\n  "messages": [\n    { "role": "user", "content": "Summarize Cloudflare AI Gateway benefits in two concise sentences." }\n  ]\n}',
  },
  anthropic: {
    model: 'claude-3-5-haiku-latest',
    payload:
      '{\n  "max_tokens": 256,\n  "messages": [\n    { "role": "user", "content": "Summarize Cloudflare AI Gateway benefits in two concise sentences." }\n  ]\n}',
  },
  'google-ai-studio': {
    model: 'gemini-2.5-flash',
    payload:
      '{\n  "contents": [\n    { "role": "user", "parts": [{ "text": "Summarize Cloudflare AI Gateway benefits in two concise sentences." }] }\n  ]\n}',
  },
};

export function AiPlaygroundSection({
  accountId,
  models,
  gateways,
  providers,
  credentials,
  initialModel,
}: AiPlaygroundSectionProps) {
  const toast = useToast();
  const [gatewayId, setGatewayId] = useState('');
  const [provider, setProvider] = useState<AiGatewayProviderMeta['id']>('workers-ai');
  const [credentialId, setCredentialId] = useState('');
  const [model, setModel] = useState(initialModel || models[0]?.name || '@cf/meta/llama-3.1-8b-instruct');
  const [timeoutSec, setTimeoutSec] = useState('20');
  const [inputJson, setInputJson] = useState(DEFAULT_TEMPLATES['workers-ai'].payload);

  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [output, setOutput] = useState<{
    routeMode: string;
    model: string;
    provider: string;
    gatewayId: string | null;
    latencyMs: number;
    cacheStatus: string | null;
    usage: { promptTokens: number | null; completionTokens: number | null; totalTokens: number | null } | null;
    result: unknown;
  } | null>(null);

  useEffect(() => {
    if (initialModel) {
      setProvider('workers-ai');
      setModel(initialModel);
    }
  }, [initialModel]);

  useEffect(() => {
    setGatewayId('');
    setCredentialId('');
    setOutput(null);
    setError(null);
  }, [accountId]);

  const payloadBytes = useMemo(() => new TextEncoder().encode(inputJson).byteLength, [inputJson]);
  const matchingCreds = credentials.filter((c) => c.provider === provider);

  const applyTemplate = (targetProvider: AiGatewayProviderMeta['id']) => {
    const tpl = DEFAULT_TEMPLATES[targetProvider] || DEFAULT_TEMPLATES.openai;
    setModel(targetProvider === 'workers-ai' ? models[0]?.name || tpl.model : tpl.model);
    setInputJson(tpl.payload);
  };

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!accountId || !model.trim()) return;
    if (payloadBytes > MAX_BYTES) {
      setError(`Input payload exceeds ${MAX_BYTES} bytes limit.`);
      return;
    }

    let parsedInput: Record<string, unknown>;
    try {
      parsedInput = JSON.parse(inputJson) as Record<string, unknown>;
    } catch {
      setError('Input payload must be valid JSON.');
      return;
    }

    setRunning(true);
    setError(null);
    try {
      const res = await apiFetch<{
        routeMode: string;
        model: string;
        provider: string;
        gatewayId: string | null;
        latencyMs: number;
        cacheStatus: string | null;
        usage: { promptTokens: number | null; completionTokens: number | null; totalTokens: number | null } | null;
        result: unknown;
      }>(`/api/ai/cloudflare/${accountId}/playground/run`, {
        method: 'POST',
        body: JSON.stringify({
          gatewayId: gatewayId.trim() || undefined,
          provider,
          credentialId: credentialId || undefined,
          model: model.trim(),
          input: parsedInput,
          timeoutMs: (Number(timeoutSec) || 20) * 1000,
        }),
      });
      setOutput(res);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Playground execution failed';
      setError(msg);
      toast.error(msg);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      <FeedbackBanner
        variant="info"
        message="Controlled AI Playground: requests require explicit user submission, enforce organization daily quotas & rate limits, apply AbortController timeouts, and never expose provider keys or auth headers."
      />

      {error && <FeedbackBanner variant="error" message={error} onDismiss={() => setError(null)} />}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Card padding="md" className="lg:col-span-6 space-y-4">
          <form onSubmit={handleRun} className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <FormField label="Routing Mode / Gateway">
                <Select
                  aria-label="Playground target gateway"
                  value={gatewayId}
                  onChange={(e) => setGatewayId(e.target.value)}
                >
                  <option value="">Direct Cloudflare Workers AI</option>
                  {gateways.map((gw) => (
                    <option key={gw.id} value={gw.id}>
                      Via Gateway: {gw.id}
                    </option>
                  ))}
                </Select>
              </FormField>

              <FormField label="Provider">
                <Select
                  aria-label="Playground provider"
                  value={provider}
                  onChange={(e) => {
                    const next = e.target.value as AiGatewayProviderMeta['id'];
                    setProvider(next);
                    setCredentialId('');
                    setOutput(null);
                  }}
                >
                  {providers
                    .filter((p) =>
                      ['workers-ai', 'openai', 'anthropic', 'google-ai-studio', 'groq', 'mistral', 'perplexity'].includes(
                        p.id
                      )
                    )
                    .map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.displayName}
                      </option>
                    ))}
                </Select>
              </FormField>
            </div>

            {provider !== 'workers-ai' && (
              <FormField label="Encrypted Credential">
                <Select value={credentialId} onChange={(e) => setCredentialId(e.target.value)}>
                  <option value="">Auto-select matching encrypted credential ({matchingCreds.length})</option>
                  {matchingCreds.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.label} ({c.lastVerifyStatus})
                    </option>
                  ))}
                </Select>
              </FormField>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
              <FormField label="Model Identifier" className="sm:col-span-9">
                <Input
                  type="text"
                  required
                  mono
                  aria-label="Playground model identifier"
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  placeholder={provider === 'workers-ai' ? '@cf/meta/llama-3.1-8b-instruct' : 'gpt-4o-mini'}
                />
              </FormField>

              <FormField label="Timeout" className="sm:col-span-3">
                <Select value={timeoutSec} onChange={(e) => setTimeoutSec(e.target.value)}>
                  <option value="5">5s</option>
                  <option value="10">10s</option>
                  <option value="20">20s</option>
                  <option value="30">30s</option>
                </Select>
              </FormField>
            </div>

            {provider === 'workers-ai' && models.length > 0 && (
              <FormField label="Quick Pick from Live Workers AI Catalog">
                <Select
                  value=""
                  onChange={(e) => {
                    if (e.target.value) setModel(e.target.value);
                  }}
                >
                  <option value="">Choose discovered model...</option>
                  {models.slice(0, 40).map((m) => (
                    <option key={m.name} value={m.name}>
                      {m.name} ({m.task?.name || 'AI'})
                    </option>
                  ))}
                </Select>
              </FormField>
            )}

            <FormField
              label={`Request JSON Payload (${payloadBytes.toLocaleString()} / ${MAX_BYTES.toLocaleString()} bytes)`}
            >
              <div className="flex justify-end mb-1">
                <Button type="button" variant="ghost" size="xs" onClick={() => applyTemplate(provider)}>
                  Load sample template
                </Button>
              </div>
              <Textarea
                rows={8}
                mono
                required
                aria-label="Playground JSON request"
                value={inputJson}
                onChange={(e) => setInputJson(e.target.value)}
              />
            </FormField>

            <div className="flex items-center justify-between pt-1">
              <span className="inline-flex items-center gap-1.5 text-[11px] text-zinc-500">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
                Audited &amp; quota-protected
              </span>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                loading={running}
                disabled={payloadBytes > MAX_BYTES}
              >
                <Play className="w-3.5 h-3.5" />
                <span>Run Test Inference</span>
              </Button>
            </div>
          </form>
        </Card>

        <Card padding="md" className="lg:col-span-6 space-y-3">
          <h2 className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
            Execution Result &amp; Telemetry
          </h2>
          {!output ? (
            <div className="py-12 text-center text-zinc-500 dark:text-zinc-400">
              Click "Run Test Inference" to execute a single controlled request and inspect response latency and usage metadata.
            </div>
          ) : (
            <div className="space-y-3">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                <div className="p-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950">
                  <div className="text-[10px] text-zinc-500">Route Mode</div>
                  <div className="font-mono font-medium truncate">{output.routeMode}</div>
                </div>
                <div className="p-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950">
                  <div className="text-[10px] text-zinc-500">Latency</div>
                  <div className="font-mono tabular-nums font-medium">{output.latencyMs}ms</div>
                </div>
                <div className="p-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950">
                  <div className="text-[10px] text-zinc-500">Cache Header</div>
                  <div className="font-mono font-medium">{output.cacheStatus || 'N/A'}</div>
                </div>
                <div className="p-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950">
                  <div className="text-[10px] text-zinc-500">Tokens</div>
                  <div className="font-mono tabular-nums font-medium">
                    {output.usage?.totalTokens ??
                      (output.usage ? `${output.usage.promptTokens ?? 0}/${output.usage.completionTokens ?? 0}` : 'Not reported')}
                  </div>
                </div>
              </div>

              <pre className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] whitespace-pre-wrap break-all max-h-96 overflow-y-auto">
                {JSON.stringify(output.result, null, 2)}
              </pre>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
