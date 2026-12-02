import fs from 'node:fs';
import path from 'node:path';
import { generateUuid } from '../src/worker/crypto';

export interface SbomComponent {
  type: 'library';
  name: string;
  version: string;
  scope: 'required' | 'optional';
  purl: string;
  licenses?: Array<{ license: { id: string } }>;
}

export interface CycloneDxBom {
  bomFormat: 'CycloneDX';
  specVersion: '1.5';
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    component: {
      type: 'application';
      name: string;
      version: string;
    };
  };
  components: SbomComponent[];
}

function resolveInstalledVersion(repoRoot: string, pkgName: string, declaredRange: string): {
  version: string;
  license?: string;
} {
  const pkgJsonPath = path.join(repoRoot, 'node_modules', pkgName, 'package.json');
  if (fs.existsSync(pkgJsonPath)) {
    try {
      const meta = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')) as {
        version?: string;
        license?: string | { type?: string };
      };
      const license =
        typeof meta.license === 'string'
          ? meta.license
          : typeof meta.license?.type === 'string'
            ? meta.license.type
            : undefined;
      return {
        version: meta.version || declaredRange.replace(/^[\^~]/, ''),
        license,
      };
    } catch {
      // Fallback to declared range
    }
  }
  return { version: declaredRange.replace(/^[\^~]/, '') };
}

function buildPurl(pkgName: string, version: string): string {
  if (pkgName.startsWith('@')) {
    const [scope, name] = pkgName.split('/');
    return `pkg:npm/${encodeURIComponent(scope)}/${name}@${version}`;
  }
  return `pkg:npm/${pkgName}@${version}`;
}

export function buildCycloneDxSbom(repoRoot: string): CycloneDxBom {
  const pkgPath = path.join(repoRoot, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
    name?: string;
    version?: string;
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };

  const components: SbomComponent[] = [];
  const addGroup = (deps: Record<string, string> | undefined, scope: 'required' | 'optional') => {
    if (!deps) return;
    for (const [name, range] of Object.entries(deps).sort(([a], [b]) => a.localeCompare(b))) {
      const resolved = resolveInstalledVersion(repoRoot, name, range);
      const entry: SbomComponent = {
        type: 'library',
        name,
        version: resolved.version,
        scope,
        purl: buildPurl(name, resolved.version),
      };
      if (resolved.license) {
        entry.licenses = [{ license: { id: resolved.license } }];
      }
      components.push(entry);
    }
  };

  addGroup(pkg.dependencies, 'required');
  addGroup(pkg.devDependencies, 'optional');

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${generateUuid()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'application',
        name: pkg.name || 'clareos',
        version: pkg.version || '1.0.0',
      },
    },
    components,
  };
}

function main(): void {
  const args = process.argv.slice(2);
  const outArg = args.find((a) => a.startsWith('--out='));
  const bom = buildCycloneDxSbom(process.cwd());
  const json = JSON.stringify(bom, null, 2);

  if (outArg) {
    const outPath = path.resolve(process.cwd(), outArg.slice('--out='.length));
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, `${json}\n`, 'utf8');
    console.log(
      `[sbom] Wrote CycloneDX ${bom.specVersion} SBOM with ${bom.components.length} components to ${outPath}`
    );
  } else {
    process.stdout.write(`${json}\n`);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
