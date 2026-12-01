import { mkdir, open, lstat, rename, rm } from 'node:fs/promises';
import { dirname, isAbsolute, parse, relative, resolve, sep } from 'node:path';
import { randomBytes } from 'node:crypto';
import { ConfigurationError } from './errors';
import { assertNoSecret } from './secrets';
import { assertNoSymlinkAncestors, readSafeText } from './safe-fs';
export { assertNoSymlinkAncestors } from './safe-fs';

const MISSING_HINT: Record<string, string> = {
  Baseline: 'Record one with `interfacedelta baseline`.',
  Dependencies:
    'Create it (see the README), or check one service with `interfacedelta check <url> --baseline <file>`.',
};

function implicitBoundary(target: string): string | undefined {
  // Workspace-owned state must not escape through .interfacedelta or any child,
  // while still tolerating OS-level symlinked ancestors above the workspace
  // (e.g., macOS /var -> /private/var or /tmp -> /private/tmp).
  const parts = target.split(sep);
  const state = parts.indexOf('.interfacedelta');
  if (state >= 0) return parts.slice(0, state).join(sep) || sep;
  const cwd = resolve(process.cwd());
  const rel = relative(cwd, target);
  if (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel))
    return cwd;
  return undefined;
}

async function nearestExistingAncestor(target: string): Promise<string> {
  let current = dirname(target);
  const root = parse(target).root;
  while (current !== root) {
    try {
      const info = await lstat(current);
      if (info.isSymbolicLink())
        throw new ConfigurationError(
          'Paths must not contain symlinks or special ancestors.',
        );
      return current;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      current = dirname(current);
    }
  }
  return root;
}

export async function readJsonFile(
  path: string,
  label = 'Baseline',
): Promise<unknown> {
  try {
    const target = resolve(path);
    const root = implicitBoundary(target);
    return JSON.parse(
      await readSafeText(target, 2 * 1024 * 1024, root),
    ) as unknown;
  } catch (error) {
    throw new ConfigurationError(
      error instanceof SyntaxError
        ? `${label} is not valid JSON.`
        : `${label} file could not be read: ${path}.${MISSING_HINT[label] ? ` ${MISSING_HINT[label]}` : ''}`,
    );
  }
}

export async function writeAtomic(
  path: string,
  contents: string,
  force = false,
  root?: string,
): Promise<void> {
  assertNoSecret(contents, 'output file');
  const resolved = resolve(path);
  const boundary =
    root ??
    implicitBoundary(resolved) ??
    (await nearestExistingAncestor(resolved));
  const destination = await assertNoSymlinkAncestors(boundary, resolved, true);
  await mkdir(dirname(destination), { recursive: true });
  await assertNoSymlinkAncestors(boundary, destination, true);
  const existing = await lstat(destination).catch(
    (error: NodeJS.ErrnoException) => {
      if (error.code !== 'ENOENT') throw error;
      return undefined;
    },
  );
  if (existing && !existing.isFile())
    throw new ConfigurationError(
      'Output must be a regular file without symlinks.',
    );
  if (!force) {
    try {
      await lstat(destination);
      throw new ConfigurationError(
        `Output file already exists: ${destination}. Use --force to replace it.`,
      );
    } catch (error) {
      if (error instanceof ConfigurationError) throw error;
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT')
        throw new ConfigurationError('Output path could not be checked.');
    }
  }
  const temporary = `${destination}.tmp-${process.pid}-${randomBytes(6).toString('hex')}`;
  try {
    const handle = await open(temporary, 'wx', 0o600);
    try {
      await handle.writeFile(contents, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    await assertNoSymlinkAncestors(boundary, destination, true);
    await rename(temporary, destination);
  } catch (error) {
    await assertNoSymlinkAncestors(boundary, temporary, true)
      .then(() => rm(temporary, { force: true }))
      .catch(() => undefined);
    if (error instanceof ConfigurationError) throw error;
    throw new ConfigurationError(
      'Output file could not be written atomically.',
    );
  }
}
