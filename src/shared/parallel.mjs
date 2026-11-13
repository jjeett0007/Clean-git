export async function mapLimit(items, limit, callback) {
  const results = new Array(items.length);
  let nextIndex = 0;
  let failed = false;
  let firstError;

  async function worker() {
    while (!failed) {
      const index = nextIndex++;
      if (index >= items.length) return;
      try {
        results[index] = await callback(items[index], index);
      } catch (error) {
        if (!failed) {
          failed = true;
          firstError = error;
        }
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(Math.max(1, limit), items.length) }, worker));
  if (failed) throw firstError;
  return results;
}

export function createLimiter(limit) {
  const maximum = Number.isFinite(limit) ? Math.max(1, Math.floor(limit)) : 1;
  let active = 0;
  const queue = [];

  return async function run(callback) {
    if (active >= maximum) await new Promise((resolve) => queue.push(resolve));
    else active++;
    try {
      return await callback();
    } finally {
      const next = queue.shift();
      if (next) next();
      else active--;
    }
  };
}
