import type {
  TemplateApplicationType,
  TemplateBlueprint,
  TemplateCategory,
} from '../../types/api';

export interface BuiltinTemplateSeed {
  id: string;
  slug: string;
  name: string;
  description: string;
  category: TemplateCategory;
  applicationType: TemplateApplicationType;
  previewCompatible: boolean;
  changelog: string;
  blueprint: TemplateBlueprint;
}

export const BUILTIN_TEMPLATES: BuiltinTemplateSeed[] = [
  {
    id: 'tpl-builtin-rest-api-d1',
    slug: 'rest-api-d1',
    name: 'REST API Worker + D1',
    description:
      'Production-ready Cloudflare Worker API backed by a dedicated D1 SQLite database, health probe endpoint, and isolated bearer secret declaration.',
    category: 'api',
    applicationType: 'worker-api',
    previewCompatible: true,
    changelog: 'Initial ClareOS built-in REST API + D1 blueprint.',
    blueprint: {
      category: 'api',
      applicationType: 'worker-api',
      compatibility: {
        runtime: 'cloudflare-workers',
        framework: 'TypeScript Edge API',
        minCompatibilityDate: '2025-01-01',
        previewCompatible: true,
        previewNotes: 'Supports isolated preview Worker scripts and preview-owned D1 databases.',
        requiredCapabilities: ['workers', 'd1'],
      },
      runtime: {
        mainModule: 'src/index.ts',
        compatibilityDate: '2026-01-01',
        compatibilityFlags: ['nodejs_compat'],
        observabilityEnabled: true,
      },
      wrangler: {
        format: 'toml',
        build: null,
        assets: null,
        queuesConsumers: [],
        durableObjects: [],
        migrations: [],
        services: [],
        preservedUnknown: {},
      },
      resources: [
        {
          bindingName: 'DB',
          bindingType: 'd1',
          defaultNameTemplate: '{{slug}}-db',
          parameterKey: 'd1_database_name',
          description: 'Dedicated Cloudflare D1 SQLite database for API persistence.',
          required: true,
        },
      ],
      envVars: [
        {
          name: 'APP_ENV',
          defaultValue: 'production',
          parameterKey: 'app_env',
          description: 'Non-sensitive environment label exposed to the Worker.',
          required: true,
        },
        {
          name: 'API_PREFIX',
          defaultValue: '/api',
          parameterKey: 'api_prefix',
          description: 'Base path prefix for API routes.',
          required: true,
        },
      ],
      secretDeclarations: [
        {
          name: 'API_BEARER_SECRET',
          description: 'Bearer signing or admin API secret (supplied separately per application).',
          required: true,
          placeholderHint: 'Generate a strong 32+ character random secret',
        },
      ],
      routing: {
        mode: 'workers_dev',
        supportsWorkersDev: true,
        notes: 'Deploys immediately to workers.dev; optionally attach a custom domain after creation.',
      },
      deploymentSettings: {
        defaultEnvironment: 'production',
        deployMode: 'create-new',
        autoCreateInitialRevision: true,
        healthCheckPath: '/health',
      },
      gitReference: null,
      parameters: [
        {
          key: 'app_name',
          label: 'Application Name',
          description: 'Human-readable name for your API Worker project.',
          type: 'string',
          required: true,
          defaultValue: 'Customer API',
          minLength: 2,
          maxLength: 80,
          target: 'app_name',
        },
        {
          key: 'd1_database_name',
          label: 'D1 Database Name',
          description: 'Cloudflare D1 database name to provision or link.',
          type: 'resource_name',
          required: true,
          defaultValue: '{{slug}}-db',
          pattern: '^[a-z0-9][a-z0-9-_]{1,62}$',
          target: 'resource_name',
        },
        {
          key: 'api_prefix',
          label: 'API Route Prefix',
          description: 'Path prefix for JSON routes (must start with /).',
          type: 'string',
          required: true,
          defaultValue: '/api',
          pattern: '^\\/[a-zA-Z0-9/_-]*$',
          target: 'var',
        },
        {
          key: 'app_env',
          label: 'Runtime Label',
          description: 'Logical deployment tier label.',
          type: 'select',
          required: true,
          defaultValue: 'production',
          allowedValues: ['production', 'staging', 'development'],
          target: 'var',
        },
      ],
      starterFiles: [
        {
          filePath: 'src/index.ts',
          contentText: `export interface Env {
  DB: D1Database;
  API_PREFIX: string;
  APP_ENV: string;
  API_BEARER_SECRET?: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const prefix = env.API_PREFIX || '{{api_prefix}}';

    if (url.pathname === '/health') {
      return Response.json({
        ok: true,
        service: '{{app_name}}',
        env: env.APP_ENV || '{{app_env}}',
        timestamp: new Date().toISOString(),
      });
    }

    if (url.pathname.startsWith(prefix)) {
      const authHeader = request.headers.get('Authorization') || '';
      if (env.API_BEARER_SECRET && authHeader !== \`Bearer \${env.API_BEARER_SECRET}\`) {
        return Response.json({ error: 'Unauthorized' }, { status: 401 });
      }
      const probe = await env.DB.prepare('SELECT 1 AS ok').first<{ ok: number }>();
      return Response.json({
        service: '{{app_name}}',
        prefix,
        dbReady: probe?.ok === 1,
        path: url.pathname,
      });
    }

    return Response.json({
      service: '{{app_name}}',
      endpoints: ['/health', prefix],
    });
  },
};
`,
        },
      ],
      setupInstructions:
        '1. Review your D1 database name.\n2. Supply a unique API_BEARER_SECRET when creating the app.\n3. Verify /health returns HTTP 200 after deployment.',
    },
  },
  {
    id: 'tpl-builtin-asset-portal-r2-kv',
    slug: 'asset-portal-r2-kv',
    name: 'Asset & Document Portal (R2 + KV)',
    description:
      'Edge portal combining R2 object storage, KV session/cache state, and static asset handling with signed token verification.',
    category: 'full-stack',
    applicationType: 'full-stack-app',
    previewCompatible: true,
    changelog: 'Initial ClareOS Asset & Document Portal blueprint.',
    blueprint: {
      category: 'full-stack',
      applicationType: 'full-stack-app',
      compatibility: {
        runtime: 'cloudflare-workers',
        framework: 'Workers + Assets + R2 + KV',
        minCompatibilityDate: '2025-01-01',
        previewCompatible: true,
        previewNotes: 'Isolated R2 bucket and KV namespace created per preview unless explicitly shared.',
        requiredCapabilities: ['workers', 'r2', 'kv'],
      },
      runtime: {
        mainModule: 'src/index.ts',
        compatibilityDate: '2026-01-01',
        compatibilityFlags: ['nodejs_compat'],
        observabilityEnabled: true,
      },
      wrangler: {
        format: 'toml',
        build: null,
        assets: {
          directory: './public',
          binding: 'ASSETS',
          not_found_handling: 'single-page-application',
        },
        queuesConsumers: [],
        durableObjects: [],
        migrations: [],
        services: [],
        preservedUnknown: {},
      },
      resources: [
        {
          bindingName: 'FILES_BUCKET',
          bindingType: 'r2_bucket',
          defaultNameTemplate: '{{slug}}-files',
          parameterKey: 'r2_bucket_name',
          description: 'Cloudflare R2 bucket for uploaded documents and media.',
          required: true,
        },
        {
          bindingName: 'CACHE_KV',
          bindingType: 'kv_namespace',
          defaultNameTemplate: '{{slug}}-cache',
          parameterKey: 'kv_namespace_title',
          description: 'Cloudflare KV namespace for short-lived metadata and cache entries.',
          required: true,
        },
      ],
      envVars: [
        {
          name: 'PORTAL_TITLE',
          defaultValue: 'Edge Document Portal',
          parameterKey: 'portal_title',
          description: 'Public portal display title.',
          required: true,
        },
      ],
      secretDeclarations: [
        {
          name: 'PORTAL_SIGNING_KEY',
          description: 'HMAC signing key used for pre-signed asset download tokens.',
          required: true,
          placeholderHint: 'Provide a unique HMAC secret for this portal instance',
        },
      ],
      routing: {
        mode: 'workers_dev',
        supportsWorkersDev: true,
        notes: 'Supports custom domain mapping or workers.dev preview URLs.',
      },
      deploymentSettings: {
        defaultEnvironment: 'production',
        deployMode: 'create-new',
        autoCreateInitialRevision: true,
        healthCheckPath: '/api/status',
      },
      gitReference: null,
      parameters: [
        {
          key: 'app_name',
          label: 'Application Name',
          type: 'string',
          required: true,
          defaultValue: 'Asset Portal',
          minLength: 2,
          maxLength: 80,
          target: 'app_name',
        },
        {
          key: 'r2_bucket_name',
          label: 'R2 Bucket Name',
          type: 'resource_name',
          required: true,
          defaultValue: '{{slug}}-files',
          pattern: '^[a-z0-9][a-z0-9-]{1,62}$',
          target: 'resource_name',
        },
        {
          key: 'kv_namespace_title',
          label: 'KV Namespace Title',
          type: 'resource_name',
          required: true,
          defaultValue: '{{slug}}-cache',
          pattern: '^[a-zA-Z0-9][a-zA-Z0-9_-]{1,62}$',
          target: 'resource_name',
        },
        {
          key: 'portal_title',
          label: 'Portal Title',
          type: 'string',
          required: true,
          defaultValue: 'Edge Document Portal',
          target: 'var',
        },
      ],
      starterFiles: [
        {
          filePath: 'src/index.ts',
          contentText: `export interface Env {
  FILES_BUCKET: R2Bucket;
  CACHE_KV: KVNamespace;
  PORTAL_TITLE: string;
  PORTAL_SIGNING_KEY?: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/api/status') {
      const list = await env.FILES_BUCKET.list({ limit: 5 });
      return Response.json({
        ok: true,
        title: env.PORTAL_TITLE || '{{portal_title}}',
        objectCountSample: list.objects.length,
        signingConfigured: Boolean(env.PORTAL_SIGNING_KEY),
      });
    }
    return new Response(
      \`<!doctype html><html><body><h1>\${env.PORTAL_TITLE || '{{portal_title}}'}</h1><p>Ready on Cloudflare Workers.</p></body></html>\`,
      { headers: { 'content-type': 'text/html; charset=utf-8' } }
    );
  },
};
`,
        },
      ],
      setupInstructions:
        '1. Provision or select dedicated R2 and KV resources.\n2. Provide PORTAL_SIGNING_KEY separately.\n3. Upload static assets or connect a Git repository with ./public assets.',
    },
  },
  {
    id: 'tpl-builtin-queue-worker',
    slug: 'async-queue-worker',
    name: 'Async Queue Producer & Consumer',
    description:
      'Event-driven Worker blueprint with Cloudflare Queue producer + consumer bindings and configurable batching/retries.',
    category: 'async-workers',
    applicationType: 'queue-worker',
    previewCompatible: true,
    changelog: 'Initial ClareOS Queue Producer & Consumer blueprint.',
    blueprint: {
      category: 'async-workers',
      applicationType: 'queue-worker',
      compatibility: {
        runtime: 'cloudflare-workers',
        framework: 'Cloudflare Queues Worker',
        minCompatibilityDate: '2025-01-01',
        previewCompatible: true,
        previewNotes: 'Provisions an isolated preview queue when preview environments are created.',
        requiredCapabilities: ['workers', 'queues', 'kv'],
      },
      runtime: {
        mainModule: 'src/index.ts',
        compatibilityDate: '2026-01-01',
        compatibilityFlags: ['nodejs_compat'],
        observabilityEnabled: true,
      },
      wrangler: {
        format: 'toml',
        build: null,
        assets: null,
        queuesConsumers: [
          {
            queue: '{{queue_name}}',
            max_batch_size: 10,
            max_batch_timeout: 5,
            max_retries: 3,
          },
        ],
        durableObjects: [],
        migrations: [],
        services: [],
        preservedUnknown: {},
      },
      resources: [
        {
          bindingName: 'JOBS_QUEUE',
          bindingType: 'queue',
          defaultNameTemplate: '{{slug}}-jobs',
          parameterKey: 'queue_name',
          description: 'Cloudflare Queue for asynchronous background jobs.',
          required: true,
        },
        {
          bindingName: 'JOB_STATUS_KV',
          bindingType: 'kv_namespace',
          defaultNameTemplate: '{{slug}}-job-state',
          parameterKey: 'kv_state_title',
          description: 'KV namespace tracking processed message status.',
          required: true,
        },
      ],
      envVars: [
        {
          name: 'QUEUE_CONSUMER_LABEL',
          defaultValue: 'default-worker',
          parameterKey: 'consumer_label',
          description: 'Consumer tag logged with processed batches.',
          required: true,
        },
      ],
      secretDeclarations: [
        {
          name: 'INGEST_TOKEN',
          description: 'Shared bearer token protecting the job enqueue HTTP endpoint.',
          required: true,
          placeholderHint: 'Enter a unique bearer token for enqueue callers',
        },
      ],
      routing: {
        mode: 'workers_dev',
        supportsWorkersDev: true,
        notes: 'Exposes HTTP enqueue + health endpoints while consuming queued batches.',
      },
      deploymentSettings: {
        defaultEnvironment: 'production',
        deployMode: 'create-new',
        autoCreateInitialRevision: true,
        healthCheckPath: '/health',
      },
      gitReference: null,
      parameters: [
        {
          key: 'app_name',
          label: 'Application Name',
          type: 'string',
          required: true,
          defaultValue: 'Async Jobs Worker',
          minLength: 2,
          maxLength: 80,
          target: 'app_name',
        },
        {
          key: 'queue_name',
          label: 'Queue Name',
          type: 'resource_name',
          required: true,
          defaultValue: '{{slug}}-jobs',
          pattern: '^[a-z0-9][a-z0-9-]{1,62}$',
          target: 'resource_name',
        },
        {
          key: 'kv_state_title',
          label: 'Job Status KV Title',
          type: 'resource_name',
          required: true,
          defaultValue: '{{slug}}-job-state',
          pattern: '^[a-zA-Z0-9][a-zA-Z0-9_-]{1,62}$',
          target: 'resource_name',
        },
        {
          key: 'consumer_label',
          label: 'Consumer Label',
          type: 'string',
          required: true,
          defaultValue: 'default-worker',
          target: 'var',
        },
      ],
      starterFiles: [
        {
          filePath: 'src/index.ts',
          contentText: `export interface Env {
  JOBS_QUEUE: Queue;
  JOB_STATUS_KV: KVNamespace;
  QUEUE_CONSUMER_LABEL: string;
  INGEST_TOKEN?: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/health') {
      return Response.json({ ok: true, service: '{{app_name}}', consumer: env.QUEUE_CONSUMER_LABEL });
    }
    if (request.method === 'POST' && url.pathname === '/enqueue') {
      if (env.INGEST_TOKEN && request.headers.get('Authorization') !== \`Bearer \${env.INGEST_TOKEN}\`) {
        return Response.json({ error: 'Unauthorized' }, { status: 401 });
      }
      const payload = await request.json().catch(() => ({}));
      await env.JOBS_QUEUE.send({ receivedAt: new Date().toISOString(), payload });
      return Response.json({ queued: true }, { status: 202 });
    }
    return Response.json({ service: '{{app_name}}', queue: '{{queue_name}}' });
  },
  async queue(batch: MessageBatch, env: Env): Promise<void> {
    for (const msg of batch.messages) {
      await env.JOB_STATUS_KV.put(\`job:\${msg.id}\`, JSON.stringify({ consumer: env.QUEUE_CONSUMER_LABEL, ackedAt: new Date().toISOString() }), {
        expirationTtl: 86400,
      });
      msg.ack();
    }
  },
};
`,
        },
      ],
      setupInstructions:
        '1. Confirm unique queue and KV names.\n2. Provide INGEST_TOKEN before deploying.\n3. After deployment, sync queue consumer settings in Bindings/Wrangler if customized.',
    },
  },
  {
    id: 'tpl-builtin-scheduled-webhook',
    slug: 'scheduled-cron-webhook',
    name: 'Scheduled Cron & Webhook Worker',
    description:
      'Scheduled task runner and outbound webhook dispatcher using KV state tracking and preserved Wrangler cron triggers.',
    category: 'automation',
    applicationType: 'scheduled-worker',
    previewCompatible: true,
    changelog: 'Initial ClareOS Scheduled Cron & Webhook blueprint.',
    blueprint: {
      category: 'automation',
      applicationType: 'scheduled-worker',
      compatibility: {
        runtime: 'cloudflare-workers',
        framework: 'Cloudflare Cron Triggers',
        minCompatibilityDate: '2025-01-01',
        previewCompatible: true,
        previewNotes: 'Preserves cron trigger configuration cleanly across preview & production.',
        requiredCapabilities: ['workers', 'kv'],
      },
      runtime: {
        mainModule: 'src/index.ts',
        compatibilityDate: '2026-01-01',
        compatibilityFlags: ['nodejs_compat'],
        observabilityEnabled: true,
      },
      wrangler: {
        format: 'toml',
        build: null,
        assets: null,
        queuesConsumers: [],
        durableObjects: [],
        migrations: [],
        services: [],
        preservedUnknown: {
          triggers: { crons: ['*/15 * * * *'] },
        },
      },
      resources: [
        {
          bindingName: 'RUN_LOG_KV',
          bindingType: 'kv_namespace',
          defaultNameTemplate: '{{slug}}-runs',
          parameterKey: 'kv_runs_title',
          description: 'Stores last cron execution metadata.',
          required: true,
        },
      ],
      envVars: [
        {
          name: 'TASK_NAME',
          defaultValue: 'periodic-sync',
          parameterKey: 'task_name',
          description: 'Identifier emitted in cron run summaries.',
          required: true,
        },
      ],
      secretDeclarations: [
        {
          name: 'WEBHOOK_SIGNING_SECRET',
          description: 'HMAC signing secret used when dispatching or verifying webhook payloads.',
          required: true,
        },
      ],
      routing: {
        mode: 'workers_dev',
        supportsWorkersDev: true,
        notes: 'Exposes status endpoint at / and runs scheduled handler on cron schedule.',
      },
      deploymentSettings: {
        defaultEnvironment: 'production',
        deployMode: 'create-new',
        autoCreateInitialRevision: true,
        healthCheckPath: '/',
      },
      gitReference: null,
      parameters: [
        {
          key: 'app_name',
          label: 'Application Name',
          type: 'string',
          required: true,
          defaultValue: 'Scheduled Sync Worker',
          minLength: 2,
          maxLength: 80,
          target: 'app_name',
        },
        {
          key: 'kv_runs_title',
          label: 'Run Log KV Title',
          type: 'resource_name',
          required: true,
          defaultValue: '{{slug}}-runs',
          pattern: '^[a-zA-Z0-9][a-zA-Z0-9_-]{1,62}$',
          target: 'resource_name',
        },
        {
          key: 'task_name',
          label: 'Scheduled Task Name',
          type: 'string',
          required: true,
          defaultValue: 'periodic-sync',
          target: 'var',
        },
      ],
      starterFiles: [
        {
          filePath: 'src/index.ts',
          contentText: `export interface Env {
  RUN_LOG_KV: KVNamespace;
  TASK_NAME: string;
  WEBHOOK_SIGNING_SECRET?: string;
}

export default {
  async fetch(_request: Request, env: Env): Promise<Response> {
    const lastRun = await env.RUN_LOG_KV.get('last_run');
    return Response.json({
      ok: true,
      service: '{{app_name}}',
      task: env.TASK_NAME || '{{task_name}}',
      secretConfigured: Boolean(env.WEBHOOK_SIGNING_SECRET),
      lastRun: lastRun ? JSON.parse(lastRun) : null,
    });
  },
  async scheduled(controller: ScheduledController, env: Env): Promise<void> {
    await env.RUN_LOG_KV.put(
      'last_run',
      JSON.stringify({ cron: controller.cron, scheduledTime: controller.scheduledTime, task: env.TASK_NAME })
    );
  },
};
`,
        },
      ],
      setupInstructions:
        '1. Review preserved cron schedule (*/15 * * * *) in Wrangler configuration.\n2. Supply WEBHOOK_SIGNING_SECRET separately.\n3. Deploy and confirm status endpoint responds HTTP 200.',
    },
  },
  {
    id: 'tpl-builtin-stateless-microservice',
    slug: 'stateless-edge-microservice',
    name: 'Stateless Edge Microservice',
    description:
      'Minimal zero-binding Cloudflare Worker microservice with structured JSON routing, health check, and instant preview support.',
    category: 'api',
    applicationType: 'worker-api',
    previewCompatible: true,
    changelog: 'Initial ClareOS Stateless Edge Microservice blueprint.',
    blueprint: {
      category: 'api',
      applicationType: 'worker-api',
      compatibility: {
        runtime: 'cloudflare-workers',
        framework: 'TypeScript Edge Worker',
        minCompatibilityDate: '2025-01-01',
        previewCompatible: true,
        previewNotes: 'No external storage bindings required; ready for instant preview deployments.',
        requiredCapabilities: ['workers'],
      },
      runtime: {
        mainModule: 'src/index.ts',
        compatibilityDate: '2026-01-01',
        compatibilityFlags: [],
        observabilityEnabled: true,
      },
      wrangler: {
        format: 'toml',
        build: null,
        assets: null,
        queuesConsumers: [],
        durableObjects: [],
        migrations: [],
        services: [],
        preservedUnknown: {},
      },
      resources: [],
      envVars: [
        {
          name: 'SERVICE_BANNER',
          defaultValue: 'ClareOS Edge Microservice',
          parameterKey: 'service_banner',
          description: 'Banner text returned on the root JSON response.',
          required: true,
        },
      ],
      secretDeclarations: [],
      routing: {
        mode: 'workers_dev',
        supportsWorkersDev: true,
        notes: 'Uses workers.dev out of the box.',
      },
      deploymentSettings: {
        defaultEnvironment: 'production',
        deployMode: 'create-new',
        autoCreateInitialRevision: true,
        healthCheckPath: '/health',
      },
      gitReference: null,
      parameters: [
        {
          key: 'app_name',
          label: 'Application Name',
          type: 'string',
          required: true,
          defaultValue: 'Edge Microservice',
          minLength: 2,
          maxLength: 80,
          target: 'app_name',
        },
        {
          key: 'service_banner',
          label: 'Service Banner',
          type: 'string',
          required: true,
          defaultValue: 'ClareOS Edge Microservice',
          target: 'var',
        },
      ],
      starterFiles: [
        {
          filePath: 'src/index.ts',
          contentText: `export interface Env {
  SERVICE_BANNER: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/health') {
      return Response.json({ ok: true, service: '{{app_name}}' });
    }
    return Response.json({
      service: '{{app_name}}',
      banner: env.SERVICE_BANNER || '{{service_banner}}',
      path: url.pathname,
      timestamp: new Date().toISOString(),
    });
  },
};
`,
        },
      ],
      setupInstructions:
        '1. Customize Application Name and Service Banner.\n2. Deploy directly to any connected Cloudflare account or spin up a Preview Environment.',
    },
  },
];
