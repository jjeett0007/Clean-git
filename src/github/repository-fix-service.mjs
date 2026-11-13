const COMMIT_MESSAGE = 'security: remove injected malware [gitsentinel]';

/** Implements GitHub Git-data writes and pull-request creation for a finding set. */
export class RepositoryFixService {
  constructor(apiClient) {
    this.apiClient = apiClient;
  }

  async createFixCommit(repository, headSha, treeSha, fixes) {
    const tree = [];
    for (const fix of fixes) {
      if (fix.content === null) {
        tree.push({ path: fix.path, mode: fix.mode, type: 'blob', sha: null });
      } else {
        const blob = await this.apiClient.request(`/repos/${repository}/git/blobs`, {
          method: 'POST',
          body: { content: fix.content, encoding: 'utf-8' },
        });
        if (blob.status !== 201) throw new Error(`blob create failed (${blob.status})`);
        tree.push({ path: fix.path, mode: fix.mode, type: 'blob', sha: blob.data.sha });
      }
    }

    const updatedTree = await this.apiClient.request(`/repos/${repository}/git/trees`, {
      method: 'POST',
      body: { base_tree: treeSha, tree },
    });
    if (updatedTree.status !== 201) throw new Error(`tree create failed (${updatedTree.status})`);

    const commit = await this.apiClient.request(`/repos/${repository}/git/commits`, {
      method: 'POST',
      body: { message: COMMIT_MESSAGE, tree: updatedTree.data.sha, parents: [headSha] },
    });
    if (commit.status !== 201) throw new Error(`commit create failed (${commit.status})`);
    return commit.data.sha;
  }

  async openFixPullRequest(repository, branch, headSha, commitSha, findings) {
    const fixBranch = `sentinel/fix-${branch.replace(/[^\w.-]+/g, '-')}-${headSha.slice(0, 7)}`;
    const ref = await this.apiClient.request(`/repos/${repository}/git/refs`, {
      method: 'POST',
      body: { ref: `refs/heads/${fixBranch}`, sha: commitSha },
    });
    if (ref.status === 422) return `fix branch ${fixBranch} already exists`;
    if (ref.status !== 201) return `could not create fix branch (${ref.status})`;

    const findingsList = findings
      .map((finding) => `- \`${finding.path}\`: ${finding.kind} (${finding.detail})`)
      .join('\n');
    const pullRequest = await this.apiClient.request(`/repos/${repository}/pulls`, {
      method: 'POST',
      body: {
        title: `security: remove malware from ${branch}`,
        head: fixBranch,
        base: branch,
        body: `Automated cleanup by GitSentinel.\n\n${findingsList}\n\nReview the diff before merging.`,
      },
    });
    return pullRequest.status === 201
      ? `opened PR ${pullRequest.data.html_url}`
      : `fix branch pushed, PR failed (${pullRequest.status})`;
  }
}
