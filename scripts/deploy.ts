import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { redactSecrets } from '../src/worker/crypto';
import { REQUIRED_MIGRATIONS } from '../src/worker/d1-bootstrap';
import { type CloudflareAuthVerificationResult } from './deployment/auth';
import { hasSyncableConfigInputs } from './deployment/config-manifest';
import {
  inspectWranglerConfig,
  type LiveEnvironmentResolutionResult,
  resolveAndVerifyLiveEnvironment,
  resolveAndVerifyLiveEnvironmentAsync,
  syncWranglerTomlFromRemote,
} from './deployment/configuration';
import { extractDeployedWorkerUrl, verifyLiveHealthEndpoint } from './deployment/health-check';
import {
  computePendingMigrations,
  createStage5ProofFile,
  parseWranglerD1TableNames,
  runD1HistoryQuery,
  runD1SchemaIntegrityAudit,
  validateD1MigrationTableState,
  validatePostMigrationSchemaState,
  validateWranglerD1MigrationHistory,
} from './deployment/migrations';
import { provisionAndVerifyRequiredSecrets } from './deployment/resources';
import {
  createInitialDeploymentState,
  type DeploymentStateRecord,
  type DeployStepKey,
  getDeployStateFilePath,
  loadDeploymentState,
  reconcileDeploymentStateWithLive,
  saveDeploymentState,
} from './deployment/state';
import {
  type CliRunnerFn,
  type DeployCliOptions,
  type DeployEnvironment,
  type DeployPlanStep,
  type DeployStageStatuses,
  parseDeployArgs,
  resolveCliInvocation,
  validateDatabaseBindingTarget,
  validateEnvironmentIsolation,
  validateExplicitResourceIds,
  validateProductionWorkflowAuthorization,
  verifyProductionBuildExists,
  type WranglerEnvironmentConfig,
} from './deployment/validation';

export function resolveUnifiedDeployOptions(argv: string[]): DeployCliOptions {
  const parsed = parseDeployArgs(argv);
  const hasExplicitAutoCreate = argv.includes('--auto-create') || argv.includes('--no-auto-create');
  const hasExplicitAutoSecrets = argv.includes('--auto-secrets') || argv.includes('--no-auto-secrets');
  const hasExplicitApprove = argv.includes('--approve-migrations');
  const hasExplicitMode = argv.some((a) => a === '--mode' || a.startsWith('--mode='));
  const hasExplicitSkipBuild = argv.includes('--skip-build');

  const mode = hasExplicitMode ? parsed.mode : 'install';
  return {
    ...parsed,
    mode,
    skipBuild: hasExplicitSkipBuild ? parsed.skipBuild : true,
    approveMigrations: hasExplicitApprove ? parsed.approveMigrations : !parsed.skipMigrate && mode !== 'prepare',
    autoCreate: hasExplicitAutoCreate ? parsed.autoCreate : mode === 'install',
    autoSecrets: hasExplicitAutoSecrets ? parsed.autoSecrets : mode === 'install',
  };
}

export function buildDeployPlan(opts: DeployCliOptions): DeployPlanStep[] {
  const envArgs = opts.env === 'production' ? [] : ['--env', opts.env];
  const steps: DeployPlanStep[] = [];

  steps.push(
    {
      id: 'verify-lint',
      label: 'Run TypeScript strict typecheck',
      command: ['bun', 'run', 'lint'],
      requiredInModes: ['install', 'upgrade', 'repair', 'prepare'],
    },
    {
      id: 'verify-migrations',
      label: `Verify ${REQUIRED_MIGRATIONS.length} local D1 SQL migrations match bootstrap & SQL safety rules`,
      command: ['bun', 'run', 'migrations:check'],
      requiredInModes: ['install', 'upgrade', 'repair', 'migrate', 'prepare'],
    }
  );

  if (!opts.skipBuild) {
    steps.push({
      id: 'build-bundle',
      label: 'Build production frontend & Worker bundle with fail-closed artifact checks',
      command: ['bun', 'run', 'build'],
      requiredInModes: ['install', 'upgrade', 'repair', 'prepare'],
    });
  }

  steps.push(
    {
      id: 'wrangler-whoami',
      label: 'Verify authenticated Cloudflare Wrangler session and account ownership',
      command: ['bunx', '--no-install', 'wrangler', 'whoami'],
      requiredInModes: ['install', 'upgrade', 'repair', 'migrate', 'prepare'],
    },
    {
      id: 'inspect-secrets',
      label: `Authenticate, discover Cloudflare resources, and prepare ephemeral bindings (${opts.env})`,
      command: ['bunx', '--no-install', 'wrangler', 'secret', 'list', '--format', 'json', ...envArgs],
      requiredInModes: ['install', 'upgrade', 'repair', 'migrate', 'prepare'],
    }
  );

  if (!opts.dryRun) {
    steps.push({
      id: 'wrangler-dry-run',
      label: `Validate Worker bundle & bindings via Wrangler dry-run (${opts.env})`,
      command: [
        'bunx',
        '--no-install',
        'wrangler',
        'deploy',
        '--dry-run',
        ...envArgs,
        '--outdir',
        path.join(os.tmpdir(), 'clareos-wrangler-dry-run'),
      ],
      requiredInModes: ['install', 'upgrade', 'repair', 'prepare'],
    });
  }

  if (!opts.skipMigrate) {
    steps.push({
      id: 'check-pending-migrations',
      label: `Inspect applied vs pending D1 migrations on ${opts.databaseName} (${opts.env})`,
      command: [
        'bunx',
        '--no-install',
        'wrangler',
        'd1',
        'execute',
        opts.databaseName,
        '--remote',
        '--json',
        '--command',
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY name;",
        ...envArgs,
      ],
      requiredInModes: ['install', 'upgrade', 'repair', 'migrate', 'prepare'],
    });
    steps.push({
      id: 'apply-d1-migrations',
      label: `Apply pending remote D1 migrations to ${opts.databaseName} (${opts.env})`,
      command: ['bunx', '--no-install', 'wrangler', 'd1', 'migrations', 'apply', opts.databaseName, '--remote', '-y', ...envArgs],
      requiredInModes: ['install', 'upgrade', 'repair', 'migrate'],
    });
  }

  steps.push({
    id: 'verify-d1-schema-post-migration',
    label: `Verify complete D1 schema and ${REQUIRED_MIGRATIONS.length}/${REQUIRED_MIGRATIONS.length} migration history on ${opts.databaseName} (${opts.env})`,
    command: [
      'bunx',
      '--no-install',
      'wrangler',
      'd1',
      'execute',
      opts.databaseName,
      '--remote',
      '--json',
      '--command',
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY name;",
      ...envArgs,
    ],
    requiredInModes: ['install', 'upgrade', 'repair', 'migrate'],
  });

  steps.push({
    id: 'deploy-worker',
    label: `Deploy ClareOS Worker (${opts.env})`,
    command: opts.dryRun
      ? [
          'bunx',
          '--no-install',
          'wrangler',
          'deploy',
          '--dry-run',
          ...envArgs,
          '--outdir',
          path.join(os.tmpdir(), 'clareos-wrangler-dry-run'),
        ]
      : ['bunx', '--no-install', 'wrangler', 'deploy', ...envArgs],
    requiredInModes: ['install', 'upgrade', 'repair'],
  });

  if (opts.mode === 'reset') {
    steps.push({
      id: 'reset-local-state',
      label: 'Clear local development SQLite/KV artifacts under .data/',
      command: [
        'node',
        '-e',
        "require('fs').rmSync('.data', { recursive: true, force: true }); console.log('Cleared .data/');",
      ],
      requiredInModes: ['reset'],
    });
  }

  return steps.filter((s) => s.requiredInModes.includes(opts.mode));
}

function withResolvedConfigArgs(command: string[], resolvedConfigPath: string | null): string[] {
  if (!resolvedConfigPath) return command;
  if ((command[0] === 'bunx' && command.includes('wrangler')) || command[0] === 'wrangler') {
    return [...command, '--config', resolvedConfigPath];
  }
  return command;
}

function resolveStepCommandForDatabase(
  step: DeployPlanStep,
  effectiveDatabaseName?: string | null,
  originalDatabaseName?: string
): string[] {
  if (
    !effectiveDatabaseName ||
    !originalDatabaseName ||
    effectiveDatabaseName === originalDatabaseName ||
    (step.id !== 'check-pending-migrations' &&
      step.id !== 'apply-d1-migrations' &&
      step.id !== 'verify-d1-schema-post-migration')
  ) {
    return step.command;
  }
  return step.command.map((arg) => (arg === originalDatabaseName ? effectiveDatabaseName : arg));
}

function runStep(
  step: DeployPlanStep,
  dryRun: boolean,
  resolvedConfigPath: string | null,
  approveMigrations: boolean,
  runCli?: CliRunnerFn,
  stepEnv?: Record<string, string | undefined>,
  databaseOverride?: { effectiveDatabaseName?: string | null; originalDatabaseName?: string }
): { output: string; stage5Verified?: { appliedCount: number; tableCount: number } } {
  if (step.id === 'apply-d1-migrations' && !dryRun && !approveMigrations) {
    throw new Error('Blocked remote D1 migration: explicit migration approval is required.');
  }

  const targetCommand = resolveStepCommandForDatabase(
    step,
    databaseOverride?.effectiveDatabaseName,
    databaseOverride?.originalDatabaseName
  );
  const effectiveCommand = withResolvedConfigArgs(targetCommand, resolvedConfigPath);
  const resolved = resolveCliInvocation(effectiveCommand[0], effectiveCommand.slice(1));
  const cmdStr = [resolved.cmd, ...resolved.args].join(' ');
  console.log(`\n==> [${step.id}] ${step.label}`);
  console.log(`    $ ${cmdStr}`);

  if (dryRun && step.id === 'inspect-secrets') {
    console.log('    (skipped remote inspection in --dry-run)');
    return { output: '' };
  }

  if (
    dryRun &&
    (step.id === 'wrangler-whoami' ||
      step.id === 'check-pending-migrations' ||
      step.id === 'apply-d1-migrations' ||
      step.id === 'verify-d1-schema-post-migration')
  ) {
    console.log('    (skipped remote call in --dry-run)');
    return { output: '' };
  }

  if (step.id === 'inspect-secrets') {
    return { output: '' };
  }

  const cliExec: CliRunnerFn =
    runCli ??
    ((command, args) => {
      const inv = resolveCliInvocation(command, args);
      const captureOutput =
        (step.id === 'deploy-worker' ||
          step.id === 'check-pending-migrations' ||
          step.id === 'apply-d1-migrations' ||
          step.id === 'verify-d1-schema-post-migration') &&
        !dryRun;
      const res = spawnSync(inv.cmd, inv.args, {
        stdio: captureOutput ? ['inherit', 'pipe', 'pipe'] : 'inherit',
        encoding: captureOutput ? 'utf8' : undefined,
        env: stepEnv ? { ...process.env, ...stepEnv } : process.env,
        shell: false,
      });
      return {
        status: res.status,
        stdout: typeof res.stdout === 'string' ? res.stdout : '',
        stderr: typeof res.stderr === 'string' ? res.stderr : '',
      };
    });

  const result = cliExec(effectiveCommand[0], effectiveCommand.slice(1));
  const out = result.stdout || '';
  const err = result.stderr || '';

  if (step.id === 'deploy-worker' || step.id === 'apply-d1-migrations') {
    if (out) process.stdout.write(redactSecrets(out));
    if (err) process.stderr.write(redactSecrets(err));
  } else if (err) {
    process.stderr.write(redactSecrets(err));
  }

  const captured = step.id === 'deploy-worker' ? `${out}\n${err}`.trim() : out.trim();

  if (step.id === 'wrangler-dry-run' || (dryRun && step.id === 'deploy-worker')) {
    fs.rmSync(path.join(os.tmpdir(), 'clareos-wrangler-dry-run'), { recursive: true, force: true });
  }

  if (result.status !== 0) {
    if (step.id === 'wrangler-whoami') {
      const cleanErr = redactSecrets((err || out).trim().slice(0, 400));
      throw new Error(
        `Not authenticated with Cloudflare (${cleanErr || 'wrangler whoami failed'}). Connect Git in Cloudflare Workers Builds or run \`wrangler login\`, then re-run \`npm run deploy\`.`
      );
    }
    throw new Error(
      `Step "${step.id}" failed with exit code ${result.status ?? 'unknown'}${err ? `: ${redactSecrets(err.trim().slice(0, 400))}` : ''}`
    );
  }

  if (step.id === 'check-pending-migrations') {
    const tables = parseWranglerD1TableNames(captured);
    const migrationTableState = validateD1MigrationTableState(tables);

    if (migrationTableState.fresh) {
      console.log(
        `    [pending-migrations] Fresh database: 0/${REQUIRED_MIGRATIONS.length} applied; ${REQUIRED_MIGRATIONS.length} pending (${REQUIRED_MIGRATIONS[0]} .. ${REQUIRED_MIGRATIONS[REQUIRED_MIGRATIONS.length - 1]}).`
      );
      return { output: captured };
    }

    const historyOutput = runD1HistoryQuery(effectiveCommand, cliExec);
    const appliedMigrations = validateWranglerD1MigrationHistory(historyOutput);
    const { pending } = computePendingMigrations(appliedMigrations);
    console.log(
      `    [pending-migrations] ${appliedMigrations.length}/${REQUIRED_MIGRATIONS.length} applied in canonical order; ${pending.length} pending${pending.length > 0 ? ` (${pending.join(', ')})` : ' (up to date)'}.`
    );
  }

  if (step.id === 'verify-d1-schema-post-migration') {
    const tables = parseWranglerD1TableNames(captured);
    if (!tables.includes('d1_migrations')) {
      validatePostMigrationSchemaState({ tables });
    }
    const historyOutput = runD1HistoryQuery(effectiveCommand, cliExec);
    const audit = runD1SchemaIntegrityAudit(effectiveCommand, cliExec);
    const verified = validatePostMigrationSchemaState({
      tables,
      migrationHistoryOutput: historyOutput,
      indexes: audit.indexes,
      tableColumns: audit.tableColumns,
      foreignKeyViolations: audit.foreignKeyViolations,
    });
    const indexNote =
      verified.indexCount !== undefined ? `, ${verified.indexCount} indexes, and FK constraints` : '';
    console.log(
      `    [schema-verify] Confirmed ${verified.appliedCount}/${REQUIRED_MIGRATIONS.length} applied migrations, ${verified.tableCount} tables${indexNote}; 0 pending. Worker deploy unlocked.`
    );
    return { output: captured, stage5Verified: verified };
  }

  return { output: captured };
}

export interface DeployExecutionResult {
  accountId: string | null;
  deployedWorkerUrl: string | null;
  verifiedHealthUrl: string | null;
  resolvedConfig: WranglerEnvironmentConfig;
  stages: DeployStageStatuses;
}

export async function executeDeployPlan(params: {
  opts: DeployCliOptions;
  plan: DeployPlanStep[];
  targetEnvConfig: WranglerEnvironmentConfig;
  resolveEnvironmentFn: () =>
    | (Omit<LiveEnvironmentResolutionResult, 'auth'> & {
        auth?: CloudflareAuthVerificationResult;
      })
    | Promise<
        Omit<LiveEnvironmentResolutionResult, 'auth'> & {
          auth?: CloudflareAuthVerificationResult;
        }
      >;
  runCli?: CliRunnerFn;
  provisionSecretsFn?: typeof provisionAndVerifyRequiredSecrets;
  verifyHealthFn?: (baseUrl: string) => Promise<void>;
  envVars?: Record<string, string | undefined>;
  stateFilePath?: string;
}): Promise<DeployExecutionResult> {
  const { opts, plan, targetEnvConfig, resolveEnvironmentFn, runCli } = params;
  const envVars = params.envVars ?? process.env;
  const authCheck = validateProductionWorkflowAuthorization(opts, envVars);
  if (!authCheck.valid) {
    throw new Error(authCheck.errors.join('\n'));
  }

  const provisionSecretsFn = params.provisionSecretsFn ?? provisionAndVerifyRequiredSecrets;
  const verifyHealthFn = params.verifyHealthFn ?? ((url: string) => verifyLiveHealthEndpoint(url));

  const stages: DeployStageStatuses = {
    authAndDiscovery: opts.dryRun ? 'skipped' : 'pending',
    migrations: opts.skipMigrate || !plan.some((s) => s.id === 'apply-d1-migrations') ? 'skipped' : 'pending',
    stage5SchemaVerification: !plan.some((s) => s.id === 'verify-d1-schema-post-migration') ? 'skipped' : 'pending',
    workerDeploy: !plan.some((s) => s.id === 'deploy-worker') ? 'skipped' : 'pending',
    secretProvisioning: 'skipped',
    healthCheck: opts.dryRun || !plan.some((s) => s.id === 'deploy-worker') ? 'skipped' : 'pending',
  };

  const statePath = !opts.dryRun ? params.stateFilePath : undefined;
  const priorState = statePath ? loadDeploymentState(statePath) : null;
  const stateRecord: DeploymentStateRecord =
    priorState && priorState.env === opts.env
      ? {
          ...priorState,
          workerName: targetEnvConfig.workerName || priorState.workerName,
          databaseName: targetEnvConfig.databaseName || opts.databaseName,
          lastError: null,
        }
      : createInitialDeploymentState({
          env: opts.env,
          workerName: targetEnvConfig.workerName,
          databaseName: opts.databaseName,
        });

  const recordMilestone = (step: DeployStepKey, errorMsg?: string | null) => {
    stateRecord.lastStep = step;
    if (errorMsg) {
      stateRecord.lastError = errorMsg;
    } else if (!stateRecord.completedSteps.includes(step)) {
      stateRecord.completedSteps.push(step);
      stateRecord.lastError = null;
    }
    if (statePath) {
      saveDeploymentState(statePath, stateRecord);
    }
  };

  let liveContext:
    | (Omit<ReturnType<typeof resolveAndVerifyLiveEnvironment>, 'auth'> & { auth?: CloudflareAuthVerificationResult })
    | null = null;
  let deployedWorkerUrl: string | null = null;
  let verifiedHealthUrl: string | null = null;
  let stage5Proof: { appliedCount: number; tableCount: number } | null = null;
  let stage5ProofPath: string | null = null;

  try {
    for (let idx = 0; idx < plan.length; idx++) {
      const step = plan[idx];
      if (step.id === 'inspect-secrets' && !opts.dryRun) {
        console.log(`\n==> [${idx + 1}/${plan.length}] [${step.id}] ${step.label}`);
        try {
          liveContext = await resolveEnvironmentFn();
          stages.authAndDiscovery = 'passed';

          if (statePath && liveContext.auth?.accountId) {
            const reconciliation = reconcileDeploymentStateWithLive(priorState, {
              env: opts.env,
              accountId: liveContext.auth.accountId,
              d1Databases: liveContext.d1Databases,
              kvNamespaces: liveContext.kvNamespaces,
            });
            if (reconciliation.discardedReason) {
              console.log(`[deploy-state] Discarded stale saved state: ${reconciliation.discardedReason}`);
              stateRecord.completedSteps = [];
            } else if (reconciliation.resumed && priorState?.lastStep) {
              console.log(
                `[deploy-state] Reconciled prior deployment state (lastStep=${priorState.lastStep}, D1=${reconciliation.verifiedDatabaseId || 'pending'}).`
              );
            }
          }

          stateRecord.accountId = liveContext.auth?.accountId ?? stateRecord.accountId;
          stateRecord.workerName = liveContext.resolvedConfig.workerName ?? stateRecord.workerName;
          stateRecord.databaseName = liveContext.resolvedConfig.databaseName ?? stateRecord.databaseName;
          stateRecord.databaseId = liveContext.resolvedConfig.databaseId ?? stateRecord.databaseId;
          stateRecord.kvNamespaceId = liveContext.resolvedConfig.kvNamespaceId ?? stateRecord.kvNamespaceId;
          stateRecord.r2FallbackActive = !liveContext.resolvedConfig.r2Enabled;
          recordMilestone('auth_and_discovery');
        } catch (err) {
          stages.authAndDiscovery = 'failed';
          recordMilestone('auth_and_discovery', err instanceof Error ? err.message : String(err));
          throw err;
        }
        continue;
      }

      const stepEnv: Record<string, string | undefined> = {
        CLOUDFLARE_ENV: '',
        CLAREOS_DEPLOY_ENV: opts.env,
      };
      const verifiedAccountId = liveContext?.auth?.accountId ?? envVars.CLOUDFLARE_ACCOUNT_ID?.trim();
      if (verifiedAccountId) {
        stepEnv.CLOUDFLARE_ACCOUNT_ID = verifiedAccountId;
      }
      if (envVars.CLOUDFLARE_API_TOKEN) {
        stepEnv.CLOUDFLARE_API_TOKEN = envVars.CLOUDFLARE_API_TOKEN;
      }

      if (step.id === 'wrangler-dry-run' || (opts.dryRun && step.id === 'deploy-worker')) {
        stepEnv.CLAREOS_WRANGLER_DRY_RUN = '1';
      } else if (step.id === 'deploy-worker' && !opts.dryRun) {
        if (!stage5Proof || stage5Proof.appliedCount < REQUIRED_MIGRATIONS.length) {
          stages.workerDeploy = 'failed';
          throw new Error(
            'Blocked Worker deploy: Stage 5 post-migration D1 schema verification has not succeeded.'
          );
        }
        const proof = createStage5ProofFile({
          appliedCount: stage5Proof.appliedCount,
          tableCount: stage5Proof.tableCount,
          env: opts.env,
          databaseName: liveContext?.resolvedConfig.databaseName ?? targetEnvConfig.databaseName,
        });
        stage5ProofPath = proof.path;
        stepEnv.CLAREOS_STAGE5_PROOF_FILE = proof.path;
        stepEnv.CLAREOS_STAGE5_PROOF_TOKEN = proof.token;
      }

      try {
        const stepRes = runStep(
          step,
          opts.dryRun,
          liveContext?.resolvedConfigPath ?? null,
          opts.approveMigrations,
          runCli,
          stepEnv,
          {
            effectiveDatabaseName: liveContext?.resolvedConfig.databaseName,
            originalDatabaseName: opts.databaseName,
          }
        );
        if (step.id === 'apply-d1-migrations' && !opts.dryRun) {
          stages.migrations = 'passed';
          recordMilestone('migrations');
        }
        if (stepRes.stage5Verified) {
          stage5Proof = stepRes.stage5Verified;
          stages.stage5SchemaVerification = 'passed';
          recordMilestone('verification');
        }
        if (step.id === 'deploy-worker' && !opts.dryRun) {
          stages.workerDeploy = 'passed';
          deployedWorkerUrl = extractDeployedWorkerUrl(
            stepRes.output,
            liveContext?.resolvedConfig.workerName ?? targetEnvConfig.workerName
          );
          if (deployedWorkerUrl) {
            stateRecord.deployedUrl = deployedWorkerUrl;
          }
          recordMilestone('deploy');
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (step.id === 'wrangler-whoami') {
          stages.authAndDiscovery = 'failed';
          recordMilestone('auth_and_discovery', msg);
        } else if (step.id === 'apply-d1-migrations' || step.id === 'check-pending-migrations') {
          stages.migrations = 'failed';
          recordMilestone('migrations', msg);
        } else if (step.id === 'verify-d1-schema-post-migration') {
          stages.stage5SchemaVerification = 'failed';
          recordMilestone('verification', msg);
        } else if (step.id === 'deploy-worker') {
          stages.workerDeploy = 'failed';
          recordMilestone('deploy', msg);
        }
        throw err;
      }
    }

    if (!opts.dryRun && liveContext && plan.some((s) => s.id === 'deploy-worker')) {
      let validWorkersCiUrl: string | null = null;
      const rawWorkersCiUrl = envVars.WORKERS_CI_URL?.trim();
      if (rawWorkersCiUrl) {
        try {
          const parsedCiUrl = new URL(rawWorkersCiUrl);
          if (parsedCiUrl.protocol === 'https:' || parsedCiUrl.protocol === 'http:') {
            validWorkersCiUrl = parsedCiUrl.origin;
          }
        } catch {
          // Ignore non-URL WORKERS_CI_URL values cleanly
        }
      }
      const candidateDeployUrl = deployedWorkerUrl || validWorkersCiUrl;
      let verifiedUrl: string | null = null;
      if (
        opts.autoSecrets ||
        !liveContext.workerExistedBefore ||
        opts.mode === 'install' ||
        hasSyncableConfigInputs(envVars)
      ) {
        stages.secretProvisioning = 'pending';
        try {
          verifiedUrl = await provisionSecretsFn({
            opts,
            resolvedConfig: liveContext.resolvedConfig,
            resolvedConfigPath: liveContext.resolvedConfigPath,
            d1Databases: liveContext.d1Databases,
            kvNamespaces: liveContext.kvNamespaces,
            deployedWorkerUrl: candidateDeployUrl,
            workerExistedBefore: liveContext.workerExistedBefore,
            accountId: liveContext.auth?.accountId ?? null,
            existingPlainTextVars: liveContext.liveWorkerPlainTextVars,
            runCli,
            envVars,
          });
          stages.secretProvisioning = 'passed';
          recordMilestone('secrets');
        } catch (err) {
          stages.secretProvisioning = 'failed';
          recordMilestone('secrets', err instanceof Error ? err.message : String(err));
          throw err;
        }
      }
      verifiedUrl =
        verifiedUrl ||
        opts.appUrl ||
        envVars.APP_URL?.trim() ||
        liveContext.liveWorkerPlainTextVars?.APP_URL?.trim() ||
        validWorkersCiUrl ||
        deployedWorkerUrl;
      if (!verifiedUrl) {
        stages.healthCheck = 'failed';
        const msg =
          '[health-check] Cannot determine a verified deployment URL. Set APP_URL or ensure Wrangler reports the deployed *.workers.dev URL.';
        recordMilestone('health', msg);
        throw new Error(msg);
      }
      if (opts.env === 'production' && new URL(verifiedUrl).protocol !== 'https:') {
        stages.healthCheck = 'failed';
        const msg = '[health-check] Production health-check URL must use HTTPS.';
        recordMilestone('health', msg);
        throw new Error(msg);
      }
      stages.healthCheck = 'pending';
      try {
        await verifyHealthFn(verifiedUrl);
        stages.healthCheck = 'passed';
        verifiedHealthUrl = verifiedUrl;
        stateRecord.deployedUrl = verifiedHealthUrl;
        recordMilestone('health');
      } catch (err) {
        stages.healthCheck = 'failed';
        recordMilestone('health', err instanceof Error ? err.message : String(err));
        throw err;
      }
    }
  } catch (err) {
    if (err instanceof Error) {
      const stageErr = err as Error & { deployStages?: DeployStageStatuses };
      stageErr.deployStages = { ...stages };
      if (stages.workerDeploy === 'passed') {
        err.message = `${err.message}\n[deploy-report] Statuses -> authAndDiscovery=${stages.authAndDiscovery}, migrations=${stages.migrations}, stage5=${stages.stage5SchemaVerification}, workerDeploy=${stages.workerDeploy}, secrets=${stages.secretProvisioning}, healthCheck=${stages.healthCheck}. Roll back via Cloudflare Workers Versions / Rollbacks or resolve the failing gate and re-run \`npm run deploy\`.`;
      }
    }
    throw err;
  } finally {
    if (stage5ProofPath) {
      fs.rmSync(stage5ProofPath, { force: true });
    }
    if (liveContext?.resolvedConfigPath) {
      fs.rmSync(liveContext.resolvedConfigPath, { force: true });
    }
  }

  return {
    accountId: liveContext?.auth?.accountId ?? null,
    deployedWorkerUrl,
    verifiedHealthUrl,
    resolvedConfig: liveContext?.resolvedConfig ?? targetEnvConfig,
    stages,
  };
}

export interface DeployLockMetadata {
  path: string;
  token: string;
  env: DeployEnvironment;
  databaseKey: string;
}

export type DeployLockHandle = (() => void) & DeployLockMetadata;

export interface AcquireDeployLockOptions {
  rootDir?: string;
  env?: DeployEnvironment;
  databaseKey?: string;
  lockDir?: string;
  ttlMs?: number;
}

function isProcessAliveOnSameHost(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== 'ESRCH';
  }
}

export function acquireDeployLock(
  rootDirOrOptions: string | AcquireDeployLockOptions = process.cwd()
): DeployLockHandle {
  const opts: AcquireDeployLockOptions =
    typeof rootDirOrOptions === 'string' ? { rootDir: rootDirOrOptions } : rootDirOrOptions;
  const env: DeployEnvironment = opts.env ?? 'production';
  const databaseKey = opts.databaseKey?.trim() || (env === 'production' ? 'clareos-db' : `clareos-db-${env}`);
  const rootDir = path.resolve(opts.rootDir ?? process.cwd());
  const lockDir = opts.lockDir ? path.resolve(opts.lockDir) : os.tmpdir();
  const ttlMs = opts.ttlMs ?? 30 * 60 * 1000;

  fs.mkdirSync(lockDir, { recursive: true });
  const key = crypto
    .createHash('sha256')
    .update(`${opts.lockDir ? 'scoped' : rootDir}:${env}:${databaseKey}`)
    .digest('hex')
    .slice(0, 16);
  const lockPath = path.join(lockDir, `clareos-deploy-${env}-${key}.lock`);
  const token = crypto.randomUUID();
  const payload = JSON.stringify({
    token,
    pid: process.pid,
    hostname: os.hostname(),
    env,
    databaseKey,
    createdAt: new Date().toISOString(),
    cwd: rootDir,
  });

  const tryCreateExclusive = (): void => {
    const fd = fs.openSync(lockPath, 'wx', 0o600);
    try {
      fs.writeFileSync(fd, payload, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  };

  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      tryCreateExclusive();
      const metadata: DeployLockMetadata = { path: lockPath, token, env, databaseKey };
      const releaseFn = (() => {
        releaseDeployLock(metadata);
      }) as DeployLockHandle;
      releaseFn.path = lockPath;
      releaseFn.token = token;
      releaseFn.env = env;
      releaseFn.databaseKey = databaseKey;
      return releaseFn;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') {
        throw err;
      }

      let owner = 'unknown owner';
      let staleReason: string | null = null;
      let existingToken: string | undefined;

      try {
        const parsed = JSON.parse(fs.readFileSync(lockPath, 'utf8')) as {
          token?: string;
          pid?: number;
          hostname?: string;
          createdAt?: string;
        };
        existingToken = parsed.token;
        owner = `pid=${parsed.pid ?? 'unknown'}, host=${parsed.hostname ?? 'unknown'}, createdAt=${parsed.createdAt ?? 'unknown'}`;

        const createdMs = parsed.createdAt ? Date.parse(parsed.createdAt) : Number.NaN;
        if (Number.isFinite(createdMs) && Date.now() - createdMs > ttlMs) {
          staleReason = `lock TTL expired (${Math.round((Date.now() - createdMs) / 1000)}s > ${Math.round(ttlMs / 1000)}s)`;
        } else if (
          (!parsed.hostname || parsed.hostname === os.hostname()) &&
          typeof parsed.pid === 'number' &&
          !isProcessAliveOnSameHost(parsed.pid)
        ) {
          staleReason = `owning PID ${parsed.pid} is no longer running`;
        }
      } catch {
        owner = 'lock file is unreadable/corrupt';
      }

      if (attempt === 0 && staleReason) {
        try {
          const current = JSON.parse(fs.readFileSync(lockPath, 'utf8')) as { token?: string };
          if (current.token === existingToken) {
            fs.unlinkSync(lockPath);
            console.log(`[deploy-lock] Recovered stale deployment lock (${staleReason}) at ${lockPath}.`);
            continue;
          }
        } catch {
          // Fall through to fail-closed error below
        }
      }

      throw new Error(
        `Concurrent deployment or migration operation already in progress for "${env}" (${databaseKey}) (${owner}). Refusing concurrent execution. Inspect and remove ${lockPath} manually only after confirming no deployment is running.`
      );
    }
  }

  throw new Error(`Failed to acquire deployment lock at ${lockPath}.`);
}

export function releaseDeployLock(lock: DeployLockMetadata | DeployLockHandle): void {
  try {
    const current = JSON.parse(fs.readFileSync(lock.path, 'utf8')) as { token?: string };
    if (current.token !== lock.token) {
      console.error('[deploy-lock] Lock ownership changed; refusing to remove another process lock.');
      return;
    }
    fs.unlinkSync(lock.path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      console.error(`[deploy-lock] Could not release lock safely: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
}

function printHelp(): void {
  console.log(`ClareOS Deployment Controller

Usage:
  npm run deploy

Before deploying, always run:
  npm install
  npm run build

Optional flags (advanced usage):
  --env=<env>           Target environment: production (default), staging, preview
  --app-url=<origin>    Canonical HTTPS origin for APP_URL secret (defaults to deployed *.workers.dev URL)
  --dry-run             Validate deployment configuration without remote mutations
  --no-auto-create      Fail instead of creating missing Cloudflare resources on first install
  --no-auto-secrets     Fail instead of auto-generating missing secrets
  --help, -h            Show this help message
`);
}

export async function runDeploy(
  options?: {
    argv?: string[];
    rootDir?: string;
    skipBuildCheck?: boolean;
  },
  deps?: {
    runCli?: CliRunnerFn;
    fetchFn?: typeof fetch;
    provisionSecretsFn?: typeof provisionAndVerifyRequiredSecrets;
    verifyHealthFn?: (baseUrl: string) => Promise<void>;
    envVars?: Record<string, string | undefined>;
  }
): Promise<DeployExecutionResult | null> {
  const argv = options?.argv ?? process.argv.slice(2);
  const rootDir = path.resolve(options?.rootDir ?? process.cwd());
  const envVars = deps?.envVars ?? process.env;
  const opts = resolveUnifiedDeployOptions(argv);

  if (opts.help) {
    printHelp();
    return null;
  }

  if (!opts.dryRun && !options?.skipBuildCheck) {
    const buildCheck = verifyProductionBuildExists(rootDir);
    if (!buildCheck.valid) {
      throw new Error(
        `Production build check failed:\n  - ${buildCheck.errors.join('\n  - ')}`
      );
    }
  }

  const workflowAuth = validateProductionWorkflowAuthorization(opts, envVars);
  if (!workflowAuth.valid) {
    throw new Error(workflowAuth.errors.join('\n'));
  }

  const wranglerTomlPath = path.resolve(rootDir, 'wrangler.toml');
  const deployLock = acquireDeployLock({
    rootDir,
    env: opts.env,
    databaseKey: opts.databaseName,
  });
  try {
    if (opts.syncWrangler) {
      syncWranglerTomlFromRemote(wranglerTomlPath);
      return null;
    }

    const wranglerCheck = inspectWranglerConfig(wranglerTomlPath);
    if (!wranglerCheck.exists) {
      throw new Error('wrangler.toml not found in repository root.');
    }

    const targetEnvConfig = wranglerCheck.environments[opts.env];
    const targetBindingCheck = validateDatabaseBindingTarget(opts, targetEnvConfig, wranglerCheck.environments);
    if (!targetBindingCheck.valid) {
      throw new Error(targetBindingCheck.errors.join('\n'));
    }

    const isolation = validateEnvironmentIsolation(wranglerCheck.environments);
    if (!isolation.valid) {
      throw new Error(`Environment isolation check failed:\n  - ${isolation.errors.join('\n  - ')}`);
    }

    const idValidation = validateExplicitResourceIds(targetEnvConfig, { requireIds: false });
    if (!idValidation.valid) {
      throw new Error(`Cloudflare resource binding validation failed:\n  - ${idValidation.errors.join('\n  - ')}`);
    }

    console.log(
      `[clareos deploy] Target environment: ${opts.env} (worker=${targetEnvConfig.workerName || 'clareos'}, database=${opts.databaseName})`
    );
    const plan = buildDeployPlan(opts);
    const stateFilePath = opts.dryRun ? undefined : getDeployStateFilePath(rootDir, opts.env);
    const result = await executeDeployPlan({
      opts,
      plan,
      targetEnvConfig,
      resolveEnvironmentFn: () =>
        resolveAndVerifyLiveEnvironmentAsync(opts, wranglerTomlPath, wranglerCheck.environments, {
          runCli: deps?.runCli,
          fetchFn: deps?.fetchFn,
          envVars,
        }),
      runCli: deps?.runCli,
      provisionSecretsFn: deps?.provisionSecretsFn,
      verifyHealthFn: deps?.verifyHealthFn,
      envVars,
      stateFilePath,
    });

    console.log('\n=== ClareOS Deployment Summary ===');
    console.log(`  Environment: ${opts.env}`);
    if (result.accountId) console.log(`  Account ID:  ${result.accountId}`);
    console.log(
      `  D1 Database: ${result.resolvedConfig.databaseName || opts.databaseName} (${result.resolvedConfig.databaseId || 'dry-run'})`
    );
    console.log(`  KV Store:    APP_KV (${result.resolvedConfig.kvNamespaceId || 'dry-run'})`);
    console.log(
      `  R2 Storage:  ${result.resolvedConfig.r2Enabled ? result.resolvedConfig.bucketNames.join(', ') : 'D1/KV fallback'}`
    );
    console.log(`  Migrations:  ${REQUIRED_MIGRATIONS.length}/${REQUIRED_MIGRATIONS.length} verified`);
    if (result.verifiedHealthUrl || result.deployedWorkerUrl) {
      console.log(`  Live URL:    ${result.verifiedHealthUrl || result.deployedWorkerUrl}`);
    }
    console.log(
      `  Stages:      auth=${result.stages.authAndDiscovery}, migrations=${result.stages.migrations}, schema=${result.stages.stage5SchemaVerification}, worker=${result.stages.workerDeploy}, secrets=${result.stages.secretProvisioning}, health=${result.stages.healthCheck}`
    );

    return result;
  } finally {
    releaseDeployLock(deployLock);
  }
}

const isDirectEntry =
  typeof process !== 'undefined' &&
  Boolean(process.argv[1]) &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectEntry) {
  runDeploy().catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[clareos deploy] Error: ${redactSecrets(msg)}`);
    process.exit(1);
  });
}
