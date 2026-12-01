import { constants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import {
  basename,
  dirname,
  isAbsolute,
  relative,
  resolve,
  sep,
} from 'node:path';
import { ConfigurationError } from './errors';

const contained = (path: string) =>
  path !== '..' && !path.startsWith(`..${sep}`) && !isAbsolute(path);

/** Resolve a boundary once, then reject symlinks at every component below it. */
export async function assertNoSymlinkAncestors(
  root: string,
  destination: string,
  allowMissing = false,
): Promise<string> {
  const requestedRoot = resolve(root);
  const canonicalRoot = await realpath(requestedRoot);
  if (!(await lstat(canonicalRoot)).isDirectory())
    throw new ConfigurationError('File boundary must be a directory.');
  let inside = relative(requestedRoot, resolve(destination));
  if (!contained(inside))
    inside = relative(canonicalRoot, resolve(destination));
  if (!contained(inside))
    throw new ConfigurationError('Path must be inside the workspace boundary.');
  let current = canonicalRoot;
  const parts = inside ? inside.split(sep) : [];
  for (let index = 0; index < parts.length; index++) {
    current = resolve(current, parts[index]!);
    let info;
    try {
      info = await lstat(current);
    } catch (error) {
      if (allowMissing && (error as NodeJS.ErrnoException).code === 'ENOENT')
        continue;
      throw error;
    }
    if (
      info.isSymbolicLink() ||
      (index < parts.length - 1 && !info.isDirectory())
    )
      throw new ConfigurationError(
        'Paths must not contain symlinks or special ancestors.',
      );
    if ((await realpath(current)) !== current)
      throw new ConfigurationError('Path changed during boundary validation.');
  }
  return current;
}

/** Strict byte cap before decoding; never opens a FIFO/device or follows a target symlink. */
export async function readSafeText(
  path: string,
  maxBytes: number,
  root?: string,
): Promise<string> {
  const requested = resolve(path);
  const target = root
    ? await assertNoSymlinkAncestors(root, requested)
    : resolve(await realpath(dirname(requested)), basename(requested));
  const before = await lstat(target);
  if (!before.isFile() || before.isSymbolicLink() || before.size > maxBytes)
    throw new ConfigurationError(
      `File must be a regular file of at most ${maxBytes} bytes without symlinks.`,
    );
  const handle = await open(
    target,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const opened = await handle.stat();
    if (
      !opened.isFile() ||
      opened.size > maxBytes ||
      opened.dev !== before.dev ||
      opened.ino !== before.ino
    )
      throw new ConfigurationError('File changed or exceeded the byte limit.');
    if (root) await assertNoSymlinkAncestors(root, target);
    // One extra byte detects growth without ever buffering an unbounded file.
    const buffer = Buffer.alloc(Math.min(opened.size + 1, maxBytes + 1));
    let size = 0;
    while (size < buffer.length) {
      const { bytesRead } = await handle.read(
        buffer,
        size,
        buffer.length - size,
        size,
      );
      if (!bytesRead) break;
      size += bytesRead;
    }
    const after = await handle.stat();
    const current = await lstat(target);
    if (
      size !== opened.size ||
      size > maxBytes ||
      after.size !== opened.size ||
      after.mtimeMs !== opened.mtimeMs ||
      after.ctimeMs !== opened.ctimeMs ||
      current.isSymbolicLink() ||
      current.dev !== opened.dev ||
      current.ino !== opened.ino
    )
      throw new ConfigurationError('File changed or exceeded the byte limit.');
    if (root) await assertNoSymlinkAncestors(root, target);
    return buffer.subarray(0, size).toString('utf8');
  } finally {
    await handle.close();
  }
}
