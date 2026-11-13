import { createLimiter } from '../shared/parallel.mjs';

const EMPTY_TREE_SHA = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';
export const MAX_API_BLOB_BYTES = 100_000_000;

export class BudgetError extends Error {}

export async function loadTreeData(treeSha, repo, branch, fetchTree) {
  if (treeSha === EMPTY_TREE_SHA) return { tree: [] };

  const response = await fetchTree(treeSha);
  if (response.status !== 200 || !Array.isArray(response.data?.tree)) {
    throw new Error(`Could not read tree ${treeSha} from ${repo}@${branch} (${response.status})`);
  }
  return response.data;
}

/**
 * Owns authenticated GitHub requests and REST rate-budget tracking.
 */
export class GitHubApiClient {
  constructor({ token, concurrency = 16, fetchImplementation = globalThis.fetch }) {
    this.token = token;
    this.fetchImplementation = fetchImplementation;
    this.requestLimiter = createLimiter(concurrency);
    this.remaining = 5000;
    this.requestsInFlight = 0;
  }

  async request(resource, { method = 'GET', body } = {}) {
    return this.requestLimiter(async () => {
      if (this.remaining - this.requestsInFlight < 40) {
        throw new BudgetError(
          `GitHub API request budget exhausted (remaining: ${this.remaining}, in flight: ${this.requestsInFlight}, reserve: 40)`,
        );
      }
      this.requestsInFlight++;
      try {
        const response = await this.fetchImplementation(
          resource.startsWith('http') ? resource : `https://api.github.com${resource}`,
          {
            method,
            headers: {
              Authorization: `Bearer ${this.token}`,
              Accept: 'application/vnd.github+json',
              'X-GitHub-Api-Version': '2022-11-28',
              'User-Agent': 'gitsentinel-actions',
              ...(body ? { 'Content-Type': 'application/json' } : {}),
            },
            body: body ? JSON.stringify(body) : undefined,
          },
        );
        const remaining = response.headers.get('x-ratelimit-remaining');
        if (remaining !== null) this.remaining = Math.min(this.remaining, Number(remaining));
        if (response.status === 403 && this.remaining < 40) {
          throw new BudgetError(`GitHub API rate limit exhausted (remaining: ${this.remaining})`);
        }
        let data = null;
        try {
          data = await response.json();
        } catch {
          // Some GitHub endpoints return an empty response body.
        }
        return { status: response.status, data, link: response.headers.get('link') || '' };
      } finally {
        this.requestsInFlight--;
      }
    });
  }

  async getAllPages(resource) {
    const results = [];
    let url = `${resource}${resource.includes('?') ? '&' : '?'}per_page=100`;
    while (url) {
      const response = await this.request(url);
      if (response.status !== 200 || !Array.isArray(response.data)) {
        throw new Error(`GitHub API pagination failed (${response.status}) for ${url}`);
      }
      results.push(...response.data);
      const next = /<([^>]+)>;\s*rel="next"/.exec(response.link);
      url = next ? next[1] : null;
    }
    return results;
  }

  loadTreeData(treeSha, repository, branch) {
    return loadTreeData(
      treeSha,
      repository,
      branch,
      (sha) => this.request(`/repos/${repository}/git/trees/${sha}?recursive=1`),
    );
  }

  async getBlobText(repository, sha, size) {
    if (!Number.isSafeInteger(size) || size < 0) {
      throw new Error(`Invalid blob size for ${sha} in ${repository}`);
    }
    if (size > MAX_API_BLOB_BYTES) return null;

    const response = await this.request(`/repos/${repository}/git/blobs/${sha}`);
    if (response.status !== 200) {
      throw new Error(`Could not read oversized blob ${sha} from ${repository} (${response.status})`);
    }
    const blob = response.data;
    if (
      typeof blob?.content !== 'string'
      || blob.encoding !== 'base64'
      || blob.sha?.toLowerCase() !== sha.toLowerCase()
      || (blob.size !== null && blob.size !== size)
    ) {
      throw new Error(`Invalid oversized blob response for ${sha} in ${repository}`);
    }

    const content = Buffer.from(blob.content.replace(/\s/g, ''), 'base64');
    if (content.byteLength !== size) {
      throw new Error(`Unexpected oversized blob length for ${sha} in ${repository}`);
    }
    return content.toString('utf8');
  }
}
