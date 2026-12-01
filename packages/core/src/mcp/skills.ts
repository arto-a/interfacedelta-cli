import { canonicalSha256 } from '@interfacedelta/common/canonical-json';
import {
  mcpSkillSchema,
  type McpSkill,
  type McpSkills,
  type McpExtensions,
  type McpCandidateResult,
} from '@interfacedelta/contracts';
export const SKILLS_EXTENSION = 'io.modelcontextprotocol/skills';
export const SKILLS_LIMITS = {
  pages: 3,
  skills: 100,
  durationMs: 10_000,
  retainedBytes: 64 * 1024,
  aggregateBytes: 128 * 1024,
} as const;
export const publicExtensionKey = (key: string) =>
  key.length <= 120 &&
  /^[a-z0-9][a-z0-9.-]{0,63}(?:\/[a-z0-9][a-z0-9._-]{0,63}){0,3}$/.test(key) &&
  !/\b(safe|unsafe|trusted|allow|deny)\b/i.test(key) &&
  !/\$\s*\d|\b\d+(?:[.,]\d+)?\s*(?:USD|USDC|USDT|EUR|GBP|JPY|CAD|AUD|ETH|BTC|SOL|MATIC|DAI)\b/i.test(
    key,
  );
const object = (v: unknown): Record<string, unknown> | undefined =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
export function skillDeclarations(capabilities: Record<string, unknown>) {
  const keys = new Set<string>();
  let extensionsWithheld = 0;
  let malformedDeclaration = false,
    declared = false,
    valid = false,
    tasksDeclared = false;
  for (const raw of [capabilities.extensions, capabilities.experimental]) {
    if (raw === undefined) continue;
    const container = object(raw);
    if (!container) {
      malformedDeclaration = true;
      continue;
    }
    for (const [key, value] of Object.entries(container)) {
      if (!publicExtensionKey(key)) {
        malformedDeclaration = true;
        extensionsWithheld++;
        continue;
      }
      keys.add(key);
      const settings = object(value);
      if (!settings) malformedDeclaration = true;
      if (key === 'io.modelcontextprotocol/tasks') tasksDeclared = true;
      if (key === SKILLS_EXTENSION) {
        declared = true;
        const correct =
          !!settings &&
          (settings.directoryRead === undefined ||
            typeof settings.directoryRead === 'boolean');
        valid ||= correct;
        if (!correct) malformedDeclaration = true;
      }
    }
  }
  if (keys.size > 32) malformedDeclaration = true;
  return {
    declared,
    valid,
    extensions: {
      keys: [...keys].sort().slice(0, 32),
      tasksDeclared,
      malformedDeclaration,
      extensionsWithheld: extensionsWithheld + Math.max(0, keys.size - 32),
    },
  };
}
/** Only hashes of frontmatter survive; neither descriptions nor instruction text are retained. */
export function mapSkill(value: unknown, server: string): McpSkill | undefined {
  try {
    const item = object(value),
      frontmatter = object(item?.frontmatter);
    if (!item || !frontmatter || typeof frontmatter.description !== 'string')
      return;
    if (
      typeof item.uri !== 'string' ||
      typeof frontmatter.name !== 'string' ||
      !/^[a-z0-9][a-z0-9-]{0,63}$/.test(frontmatter.name)
    )
      return;
    const uri = new URL(item.uri);
    const directory = new URL('.', uri);
    // The authority is the root directory in skill://code-review/SKILL.md.
    const segments = [directory.host, ...directory.pathname.split('/')].filter(
      Boolean,
    );
    if (segments.at(-1) !== frontmatter.name) return;
    let manifest: unknown = item.resources;
    if (Array.isArray(manifest)) {
      if (!manifest.length) return;
      const files: [string, string, number][] = [];
      for (const raw of manifest) {
        const f = object(raw);
        if (
          !f ||
          typeof f.uri !== 'string' ||
          f.uri.length > 2048 ||
          typeof f.digest !== 'string' ||
          !/^sha256:[a-f0-9]{64}$/.test(f.digest) ||
          typeof f.size !== 'number' ||
          !Number.isSafeInteger(f.size) ||
          f.size < 0
        )
          return;
        const file = new URL(f.uri);
        if (
          file.protocol !== directory.protocol ||
          file.host !== directory.host ||
          !file.pathname.startsWith(directory.pathname) ||
          file.search ||
          file.hash
        )
          return;
        files.push([f.uri, f.digest, f.size]);
      }
      if (
        !files.some(([path]) => path === item.uri) ||
        new Set(files.map(([path]) => path)).size !== files.length
      )
        return;
      files.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
      manifest = {
        files: files.length,
        bytes: files.reduce((n, f) => n + f[2], 0),
        sha256: canonicalSha256(files),
      };
    }
    const frontmatterSha256 = canonicalSha256(frontmatter);
    const fingerprint = canonicalSha256({
      uri: item.uri,
      name: frontmatter.name,
      frontmatterSha256,
      manifest,
    });
    const parsed = mcpSkillSchema.safeParse({
      server,
      uri: item.uri,
      name: frontmatter.name,
      frontmatterSha256,
      manifest,
      fingerprint,
    });
    return parsed.success ? parsed.data : undefined;
  } catch {
    return undefined;
  }
}
export function skillsInventory(
  declared: boolean,
  complete: boolean,
  status: McpSkills['status'],
  input: readonly McpSkill[],
): McpSkills {
  const skills = [...input].sort((a, b) =>
    a.server < b.server
      ? -1
      : a.server > b.server
        ? 1
        : a.uri < b.uri
          ? -1
          : a.uri > b.uri
            ? 1
            : 0,
  );
  return {
    version: 'mcp-skills-v1',
    declared,
    complete,
    status,
    skills,
    inventoryFingerprint: canonicalSha256(
      skills.map(({ server, uri, fingerprint }) => ({
        server,
        uri,
        fingerprint,
      })),
    ),
  };
}
export function aggregateSkills(
  candidates: readonly McpCandidateResult[],
  omitted: number,
): { mcpSkills?: McpSkills; mcpExtensions?: McpExtensions } {
  const inspected = candidates.filter((c) => c.probePolicy === 'inspected');
  const recorded = inspected.filter((c) => c.mcpSkills);
  const keys = [
    ...new Set(inspected.flatMap((c) => c.mcpExtensions?.keys ?? [])),
  ].sort();
  const mcpExtensions = {
    keys: keys.slice(0, 32),
    extensionsWithheld:
      inspected.reduce(
        (n, c) => n + (c.mcpExtensions?.extensionsWithheld ?? 0),
        0,
      ) + Math.max(0, keys.length - 32),
    tasksDeclared: inspected.some((c) => c.mcpExtensions?.tasksDeclared),
    malformedDeclaration:
      keys.length > 32 ||
      inspected.some((c) => c.mcpExtensions?.malformedDeclaration),
  };
  const all = recorded
    .flatMap((c) => c.mcpSkills!.skills)
    .sort((a, b) =>
      a.server < b.server
        ? -1
        : a.server > b.server
          ? 1
          : a.uri < b.uri
            ? -1
            : a.uri > b.uri
              ? 1
              : 0,
    );
  let bytes = 0;
  const skills: McpSkill[] = [];
  for (const skill of all) {
    bytes += Buffer.byteLength(JSON.stringify(skill));
    if (bytes > SKILLS_LIMITS.aggregateBytes) break;
    skills.push(skill);
  }
  const complete =
    omitted === 0 &&
    inspected.every(
      (c) => !c.mcpExtensions?.keys.includes(SKILLS_EXTENSION) || !!c.mcpSkills,
    ) &&
    recorded.every(
      (c) =>
        c.mcpSkills!.complete ||
        ['unsupported', 'auth_required'].includes(c.mcpSkills!.status),
    ) &&
    skills.length === all.length &&
    new Set(skills.map((s) => JSON.stringify([s.server, s.uri]))).size ===
      skills.length;
  const declared = recorded.some((c) => c.mcpSkills!.declared);
  const status = !complete
    ? recorded.length === 1 &&
      candidates.length === 1 &&
      omitted === 0 &&
      !recorded[0]!.mcpSkills!.complete
      ? recorded[0]!.mcpSkills!.status
      : 'unavailable'
    : recorded.some((c) =>
          ['unsupported', 'auth_required'].includes(c.mcpSkills!.status),
        )
      ? recorded.length === 1
        ? recorded[0]!.mcpSkills!.status
        : 'unavailable'
      : !declared
        ? 'not_declared'
        : skills.some((s) => s.manifest === 'dynamic')
          ? 'dynamic'
          : 'complete';
  return {
    ...(keys.length ? { mcpExtensions } : {}),
    ...(declared
      ? { mcpSkills: skillsInventory(declared, complete, status, skills) }
      : {}),
  };
}
