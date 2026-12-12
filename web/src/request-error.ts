export class RequestError extends Error {
  readonly status: number
  readonly code: string
  readonly operation?: string
  readonly requestReference?: string

  constructor(
    status: number,
    message: string,
    code: string,
    operation?: string,
    requestReference?: string
  ) {
    super(message)
    this.status = status
    this.code = code
    this.operation = operation
    this.requestReference = requestReference
  }
}
