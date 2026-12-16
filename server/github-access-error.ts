/** GitHub gave no access to an owner, such as an account the App was removed from. */
export class GitHubAccessError extends Error {
  public readonly owner: string

  public constructor(owner: string, cause: unknown) {
    const reason = cause instanceof Error ? cause.message : 'access failed'
    super(`No GitHub access to ${owner}: ${reason}`, { cause })
    this.name = 'GitHubAccessError'
    this.owner = owner
  }
}
