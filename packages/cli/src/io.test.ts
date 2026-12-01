import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, expect, it } from 'vitest';
import { readJsonFile, writeAtomic } from './io';
import { validateScanRoot } from './likely-uses';
import { loadDependencies } from './dependencies';

const roots: string[] = [];
afterEach(async () => {
  for (const root of roots.splice(0))
    await rm(root, { recursive: true, force: true });
});
async function directory() {
  const root = await mkdtemp(join(tmpdir(), 'cli-safe-io-'));
  roots.push(root);
  return root;
}

it.each([false, true])(
  'rejects a symlinked output ancestor, with boundary %s',
  async (bounded) => {
    const root = await directory();
    const outside = await directory();
    await symlink(outside, join(root, '.interfacedelta'));
    await expect(
      writeAtomic(
        join(root, '.interfacedelta/nested/report.json'),
        '{}',
        true,
        bounded ? root : undefined,
      ),
    ).rejects.toThrow(/symlink/);
    expect(await readdir(outside)).toEqual([]);
  },
);

it('rejects a symlinked destination even with force, and refuses output traversal', async () => {
  const root = await directory();
  const outside = await directory();
  const target = join(outside, 'private.json');
  await writeFile(target, 'private');
  await symlink(target, join(root, 'out.json'));
  await expect(
    writeAtomic(join(root, 'out.json'), '{}', true, root),
  ).rejects.toThrow(/symlink/);
  await expect(
    writeAtomic(join(outside, 'out.json'), '{}', true, root),
  ).rejects.toThrow(/boundary/);
  expect(await readFile(target, 'utf8')).toBe('private');
  expect(await readdir(outside)).toEqual(['private.json']);
});

it('writes nested regular files atomically inside the boundary', async () => {
  const root = await directory();
  const path = join(root, '.interfacedelta/nested/result.json');
  await writeAtomic(path, '{"ok":true}', false, root);
  await expect(writeAtomic(path, '{}', false, root)).rejects.toThrow(
    'already exists',
  );
  expect(await readJsonFile(path)).toEqual({ ok: true });
  expect(await readdir(join(root, '.interfacedelta/nested'))).toEqual([
    'result.json',
  ]);
});

it('rejects state JSON reached through symlinked directories or files', async () => {
  const root = await directory();
  const outside = await directory();
  await writeFile(join(outside, 'dependencies.json'), '{}');
  await symlink(outside, join(root, '.interfacedelta'));
  await expect(
    loadDependencies(join(root, '.interfacedelta/dependencies.json')),
  ).rejects.toThrow('could not be read');
  await symlink(
    join(outside, 'dependencies.json'),
    join(root, 'baseline.json'),
  );
  await expect(readJsonFile(join(root, 'baseline.json'))).rejects.toThrow(
    'could not be read',
  );
});

it('rejects JSON larger than 2 MiB before parsing it', async () => {
  const root = await directory();
  const path = join(root, '.interfacedelta/dependencies.json');
  await mkdir(join(root, '.interfacedelta'));
  await writeFile(path, ' '.repeat(2 * 1024 * 1024 + 1));
  await expect(loadDependencies(path)).rejects.toThrow('could not be read');
});

it('rejects intermediate scan-root symlinks within a workspace', async () => {
  const root = await directory();
  const outside = await directory();
  await mkdir(join(outside, 'sub'));
  await symlink(outside, join(root, 'a'));
  await expect(validateScanRoot(join(root, 'a/sub'), root)).rejects.toThrow(
    /symlink/,
  );
});

it('allows symlinked OS ancestors above a project while still rejecting symlinked .interfacedelta', async () => {
  const host = await directory();
  const realParent = join(host, 'private-tmp');
  const aliasParent = join(host, 'tmp');
  const outside = await directory();
  await mkdir(join(realParent, 'repo'), { recursive: true });
  await symlink(realParent, aliasParent);

  const okPath = join(aliasParent, 'repo/.interfacedelta/baseline.json');
  await writeAtomic(okPath, '{"ok":true}', true);
  expect(await readJsonFile(okPath)).toEqual({ ok: true });

  const outsidePath = join(aliasParent, 'repo/standalone.json');
  await writeAtomic(outsidePath, '{"standalone":true}', true);
  expect(await readJsonFile(outsidePath)).toEqual({ standalone: true });

  await mkdir(join(realParent, 'repo2'), { recursive: true });
  await symlink(outside, join(realParent, 'repo2/.interfacedelta'));
  await expect(
    writeAtomic(
      join(aliasParent, 'repo2/.interfacedelta/report.json'),
      '{}',
      true,
    ),
  ).rejects.toThrow(/symlink/);
});
