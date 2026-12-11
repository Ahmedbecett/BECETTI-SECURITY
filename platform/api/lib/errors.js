/**
 * Typed API errors. Every error that reaches a client is an instance of
 * ApiError so the HTTP layer can produce a stable JSON contract:
 *
 *   { "error": { "code": "not_found", "message": "...", "details"?: ... } }
 *
 * Nothing else (stack traces, driver messages) is ever leaked.
 */
export class ApiError extends Error {
  /**
   * @param {number} status HTTP status code
   * @param {string} code stable machine-readable error code
   * @param {string} message human readable message
   * @param {unknown} [details] optional structured details (e.g. validation issues)
   */
  constructor(status, code, message, details) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export const badRequest = (message, details) => new ApiError(400, 'bad_request', message, details);
export const unauthorized = (message = 'Authentication required.') => new ApiError(401, 'unauthorized', message);
export const forbidden = (message = 'Insufficient permissions.') => new ApiError(403, 'forbidden', message);
export const notFound = (message = 'Resource not found.') => new ApiError(404, 'not_found', message);
export const conflict = (message, details) => new ApiError(409, 'conflict', message, details);
export const payloadTooLarge = (message) => new ApiError(413, 'payload_too_large', message);
export const tooManyRequests = (message = 'Rate limit exceeded.', details) =>
  new ApiError(429, 'rate_limited', message, details);
/** 503 — the request is valid but no backing service is connected to handle it. */
export const serviceUnavailable = (message) => new ApiError(503, 'service_unavailable', message);
export const internal = (message = 'Internal server error.') => new ApiError(500, 'internal_error', message);

/** Convert a zod error into a 400 ApiError with per-field details. */
export function validationError(zodError) {
  const issues = zodError?.issues ?? zodError?.errors ?? [];
  return new ApiError(400, 'validation_failed', 'Request validation failed.', {
    issues: issues.map((i) => ({
      path: Array.isArray(i.path) ? i.path.join('.') : String(i.path ?? ''),
      message: i.message,
      code: i.code,
    })),
  });
}

/** Wrap an async Fastify handler so rejections become ApiErrors. */
export const handler = (fn) => async (request, reply) => {
  try {
    return await fn(request, reply);
  } catch (err) {
    if (err instanceof ApiError) throw err;
    // Zod issues are client errors. `handler` wraps most route bodies, so it
    // must translate them before the generic 500 path below swallows them —
    // otherwise a malformed request reports as a server fault.
    if (err?.name === 'ZodError' && Array.isArray(err.issues)) {
      throw validationError(err);
    }
    // Unique-violation from Postgres surfaces as a clean 409 instead of a 500.
    if (err?.code === '23505') throw conflict('A record with these unique values already exists.');
    if (err?.code === '23503') throw badRequest('Referenced record does not exist.');
    if (err?.code === '23514') throw badRequest('Request violates a data constraint.');
    if (err?.code === '22P02') throw badRequest('Malformed identifier or value.');
    request.log?.error({ err }, 'unhandled error');
    throw internal();
  }
};
