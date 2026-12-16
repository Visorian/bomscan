/** A failed lookup and a successful lookup without usable inputs need different next steps. */
export const repositoryFailures = ['not-found', 'empty', 'unsupported', 'access', 'limit'] as const
export type RepositoryFailure = (typeof repositoryFailures)[number]

export class RepositoryProblem extends Error {
  public readonly reason: RepositoryFailure

  public constructor(reason: RepositoryFailure, message: string) {
    super(message)
    this.reason = reason
  }
}
