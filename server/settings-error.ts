const BAD_REQUEST = 400

/** A settings request the server refuses, with the status and a message the page shows. */
export class SettingsError extends Error {
  public readonly status: number

  public constructor(message: string, status = BAD_REQUEST) {
    super(message)
    this.name = 'SettingsError'
    this.status = status
  }
}
