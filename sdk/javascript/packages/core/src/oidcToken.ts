// A token must be a signed JWT in compact form: three base64url parts, joined by dots. The SDK
// checks the shape and the length for every source. A value that is not a JWT fails before any
// request.
export const OIDC_TOKEN_MAX_LENGTH = 16384
export const OIDC_TOKEN_RULE = `three base64url parts, at most ${OIDC_TOKEN_MAX_LENGTH} characters`
const OIDC_TOKEN_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/
export const isOidcTokenShape = (token: string): boolean =>
    token.length <= OIDC_TOKEN_MAX_LENGTH && OIDC_TOKEN_SHAPE.test(token)
