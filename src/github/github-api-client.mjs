import { createLimiter } from '../shared/parallel.mjs';

const EMPTY_TREE_SHA = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';
const BLOB_CACHE_LIMIT = 128;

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
 * Owns authenticated GitHub requests, rate-budget tracking, and repository reads.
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

  createBlobFetcher(repository) {
    const cache = new Map();
    return async (sha) => {
      let request = cache.get(sha);
      if (request) {
        cache.delete(sha);
        cache.set(sha, request);
        return request;
      }

      request = (async () => {
        const response = await this.request(`/repos/${repository}/git/blobs/${sha}`);
        if (response.status !== 200 || response.data?.encoding !== 'base64') {
          throw new Error(`Could not read blob ${sha} from ${repository} (${response.status})`);
        }
        return Buffer.from(response.data.content, 'base64').toString('utf8');
      })();
      cache.set(sha, request);
      while (cache.size > BLOB_CACHE_LIMIT) cache.delete(cache.keys().next().value);
      request.catch(() => {
        if (cache.get(sha) === request) cache.delete(sha);
      });
      return request;
    };
  }

  loadTreeData(treeSha, repository, branch) {
    return loadTreeData(
      treeSha,
      repository,
      branch,
      (sha) => this.request(`/repos/${repository}/git/trees/${sha}?recursive=1`),
    );
  }
}
