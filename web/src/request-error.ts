export class RequestError extends Error {
  readonly status: number
  readonly code: string
  readonly operation?: string

  constructor(
    status: number,
    message: string,
    code: string,
    operation?: string
  ) {
    super(message)
    this.status = status
    this.code = code
    this.operation = operation
  }
}
