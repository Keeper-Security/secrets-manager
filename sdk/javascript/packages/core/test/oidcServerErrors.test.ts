import * as util from 'util'
import {
    getSecrets,
    initializeStorage,
    inMemoryStorage,
    platform,
    KeeperError,
    KeeperHttpResponse,
    KeeperThrottleError,
    SecretManagerOptions,
} from '../'
import {EncryptedPayload, TransmissionKey} from '../src/platform'

const enc = new TextEncoder()

// Fake JWT. The leak checks look for the whole token and for the last segment on its own.
const JWT_HEAD_AND_CLAIMS =
    'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoicmVwbzpleGFtcGxlOnRlc3QifQ'
const JWT_SIGNATURE_PART = 'c2lnbmF0dXJlLXNlZ21lbnQtdGhhdC1tdXN0LW5ldmVyLWJlLWxvZ2dlZA'
const TOKEN = `${JWT_HEAD_AND_CLAIMS}.${JWT_SIGNATURE_PART}`
const BEARER_PREFIX = 'EncryptedBearer '

// A one-time token fixture so initializeStorage makes a config that signs.
const FAKE_ONE_TIME_TOKEN = 'YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c'

const OPTION_SOURCE = 'The SDK sent the token from the oidcToken option.'
const FUNCTION_SOURCE = 'The SDK sent the token from the oidcToken function.'
const ENV_SOURCE = 'The SDK sent the token from KSM_OIDC_TOKEN_FILE or KSM_OIDC_TOKEN.'
const HTML_TEXT = 'The server rejected the request with HTTP 400 and an HTML page. A large OIDC token can cause this.'
const HTML_BODY = '<html><body>400 Request Header Or Cookie Too Large</body></html>'

const oidcStorage = () => inMemoryStorage({
    hostname: 'fake.keepersecurity.com',
    clientId: 'ZmFrZS1jbGllbnQtaWQ',
    appKey: platform.bytesToBase64(new Uint8Array(32).fill(7)),
    appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests',
    authType: 'oauth',
})

const okResponse = async (tk: TransmissionKey): Promise<KeeperHttpResponse> => ({
    statusCode: 200,
    data: await platform.encryptWithKey(enc.encode('{}'), tk.key),
    headers: [],
})

const jsonResponse = (statusCode: number, body: object): KeeperHttpResponse => ({
    statusCode,
    data: enc.encode(JSON.stringify(body)),
    headers: [],
})

const textResponse = (statusCode: number, body: string): KeeperHttpResponse => ({
    statusCode,
    data: enc.encode(body),
    headers: [],
})

const decryptBearer = async (payload: EncryptedPayload, tk: TransmissionKey): Promise<string> => {
    expect(payload.authorization).toBeDefined()
    expect(payload.authorization!.startsWith(BEARER_PREFIX)).toBe(true)
    const cipher = platform.base64ToBytes(payload.authorization!.slice(BEARER_PREFIX.length))
    return platform.bytesToString(await platform.decryptWithKey(cipher, tk.key))
}

type Seen = { tk: TransmissionKey; payload: EncryptedPayload }
type Responder = (call: number, tk: TransmissionKey) => Promise<KeeperHttpResponse> | KeeperHttpResponse

const recordingOptions = (
    storage: ReturnType<typeof inMemoryStorage>,
    seen: Seen[],
    respond: Responder,
    extra: Partial<SecretManagerOptions> = {}
): SecretManagerOptions => ({
    storage,
    throttleSleep: async () => {},
    queryFunction: async (_url, tk, payload) => {
        seen.push({tk, payload})
        return respond(seen.length, tk)
    },
    ...extra,
})

// Runs one OIDC call with the token in the oidcToken option and returns the error and requests.
const oidcCall = async (respond: Responder, extra: Partial<SecretManagerOptions> = {oidcToken: TOKEN}) => {
    const seen: Seen[] = []
    const storage = oidcStorage()
    const error = await getSecrets(recordingOptions(storage, seen, respond, extra)).then(() => undefined, e => e)
    return {error, seen, storage}
}

const assertNoToken = (error: unknown) => {
    const everything = [util.inspect(error, {depth: 5}), String((error as Error)?.stack ?? ''), String((error as Error)?.message ?? '')].join('\n')
    expect(everything).not.toContain(TOKEN)
    expect(everything).not.toContain(JWT_SIGNATURE_PART)
}

const clearOidcEnv = () => {
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
}

let savedEnv: { token?: string; file?: string }
beforeEach(() => {
    savedEnv = {token: process.env.KSM_OIDC_TOKEN, file: process.env.KSM_OIDC_TOKEN_FILE}
    clearOidcEnv()
})
afterEach(() => {
    clearOidcEnv()
    if (savedEnv.token !== undefined) process.env.KSM_OIDC_TOKEN = savedEnv.token
    if (savedEnv.file !== undefined) process.env.KSM_OIDC_TOKEN_FILE = savedEnv.file
    jest.restoreAllMocks()
})

describe('OIDC server rejection with a code', () => {
    test('403 access_denied names the oidcToken option', async () => {
        const {error, seen} = await oidcCall(() => jsonResponse(403, {additional_info: '', location: 'default', error: 'access_denied', message: 'Token is invalid'}))
        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 403, access_denied): Token is invalid. ${OPTION_SOURCE}`)
        expect(seen).toHaveLength(1)
        expect(await decryptBearer(seen[0].payload, seen[0].tk)).toBe(TOKEN)
        assertNoToken(error)
    })

    test('401 with result_code names the oidcToken function', async () => {
        const {error, seen} = await oidcCall(() => jsonResponse(401, {result_code: 'access_denied', message: 'Token is invalid'}), {oidcToken: async () => TOKEN})
        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 401, access_denied): Token is invalid. ${FUNCTION_SOURCE}`)
        expect(seen).toHaveLength(1)
        assertNoToken(error)
    })

    test('403 access_denied names the environment when KSM_OIDC_TOKEN holds the token', async () => {
        process.env.KSM_OIDC_TOKEN = TOKEN
        const {error, seen} = await oidcCall(() => jsonResponse(403, {error: 'access_denied', message: 'Federated authentication is not available'}), {})
        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 403, access_denied): Federated authentication is not available. ${ENV_SOURCE}`)
        expect(seen).toHaveLength(1)
        expect(await decryptBearer(seen[0].payload, seen[0].tk)).toBe(TOKEN)
        assertNoToken(error)
    })

    test('result_code wins over error', async () => {
        const {error} = await oidcCall(() => jsonResponse(403, {result_code: 'user_locked', error: 'access_denied', message: 'Application access has expired'}))
        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 403, user_locked): Application access has expired. ${OPTION_SOURCE}`)
    })

    test('a code with no message has no detail', async () => {
        const {error} = await oidcCall(() => jsonResponse(403, {error: 'access_denied'}))
        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 403, access_denied). ${OPTION_SOURCE}`)
    })

    test('a blank or non-string message has no detail', async () => {
        const blank = await oidcCall(() => jsonResponse(403, {error: 'access_denied', message: '   '}))
        expect(blank.error.message).toBe(`The server rejected the OIDC request (HTTP 403, access_denied). ${OPTION_SOURCE}`)
        const numeric = await oidcCall(() => jsonResponse(403, {error: 'access_denied', message: 42}))
        expect(numeric.error.message).toBe(`The server rejected the OIDC request (HTTP 403, access_denied). ${OPTION_SOURCE}`)
    })

    test('a message that ends with a period gives one period', async () => {
        const {error} = await oidcCall(() => jsonResponse(403, {error: 'user_locked', message: '  Application access has expired.  '}))
        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 403, user_locked): Application access has expired. ${OPTION_SOURCE}`)
    })

    test('only one trailing period is removed', async () => {
        const {error} = await oidcCall(() => jsonResponse(403, {error: 'user_locked', message: 'Expired..'}))
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 403, user_locked): Expired.. ${OPTION_SOURCE}`)
    })

    test('long codes and messages are cut', async () => {
        const {error} = await oidcCall(() => jsonResponse(403, {error: 'c'.repeat(150), message: 'm'.repeat(400)}))
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 403, ${'c'.repeat(100)}): ${'m'.repeat(300)}. ${OPTION_SOURCE}`)
    })

    test('a cut at a space gives no space before the period', async () => {
        const {error} = await oidcCall(() => jsonResponse(403, {error: 'x', message: 'm'.repeat(299) + ' tail'}))
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 403, x): ${'m'.repeat(299)}. ${OPTION_SOURCE}`)
    })

    test('a cut after a period gives one period', async () => {
        const {error} = await oidcCall(() => jsonResponse(403, {error: 'x', message: 'm'.repeat(298) + '. tail'}))
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 403, x): ${'m'.repeat(298)}. ${OPTION_SOURCE}`)
    })

    test('500 server_error is mapped', async () => {
        const {error} = await oidcCall(() => jsonResponse(500, {error: 'server_error', message: 'Unable to verify token'}))
        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 500, server_error): Unable to verify token. ${OPTION_SOURCE}`)
    })

    test('403 invalid_client_version is mapped', async () => {
        const {error} = await oidcCall(() => jsonResponse(403, {error: 'invalid_client_version', message: 'Client Is Disabled'}))
        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 403, invalid_client_version): Client Is Disabled. ${OPTION_SOURCE}`)
    })

    test('400 with a code is mapped', async () => {
        const {error} = await oidcCall(() => jsonResponse(400, {error: 'bad_request', message: 'unable to decrypt the token'}))
        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(`The server rejected the OIDC request (HTTP 400, bad_request): unable to decrypt the token. ${OPTION_SOURCE}`)
    })
})

describe('OIDC replies that keep the old handling', () => {
    test('403 throttled then 200 retries and succeeds', async () => {
        jest.spyOn(console, 'error').mockImplementation(() => {})
        const {error, seen} = await oidcCall((call, tk) => call === 1 ? jsonResponse(403, {error: 'throttled'}) : okResponse(tk))
        expect(error).toBeUndefined()
        expect(seen).toHaveLength(2)
    })

    test('429 throttled until exhausted gives KeeperThrottleError', async () => {
        jest.spyOn(console, 'error').mockImplementation(() => {})
        const {error, seen} = await oidcCall(() => jsonResponse(429, {error: 'throttled'}))
        expect(error).toBeInstanceOf(KeeperThrottleError)
        expect(error.message).toMatch(/^Request throttled by Keeper backend; exhausted \d+ retries$/)
        expect(seen.length).toBeGreaterThan(1)
        assertNoToken(error)
    })

    test('400 key then 200 rotates the server key', async () => {
        const {error, seen, storage} = await oidcCall((call, tk) => call === 1 ? jsonResponse(400, {error: 'key', key_id: 8}) : okResponse(tk))
        expect(error).toBeUndefined()
        expect(seen).toHaveLength(2)
        expect(seen[1].tk.publicKeyId).toBe(8)
        expect(await storage.getString('serverPublicKeyId')).toBe('8')
    })

    test('an empty body keeps the unknown error text', async () => {
        const {error} = await oidcCall(() => ({statusCode: 403, data: new Uint8Array(), headers: []}))
        expect(error).not.toBeInstanceOf(KeeperError)
        expect(error.message).toBe('unknown ksm error, code 403')
    })
})

describe('OIDC HTML replies', () => {
    test('400 HTML page gives the HTML text', async () => {
        const {error, seen} = await oidcCall(() => textResponse(400, HTML_BODY))
        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(HTML_TEXT)
        expect(seen).toHaveLength(1)
        assertNoToken(error)
    })

    test('400 HTML page with leading white space gives the HTML text', async () => {
        const {error} = await oidcCall(() => textResponse(400, `\r\n  \t${HTML_BODY}\n`))
        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(HTML_TEXT)
    })

    test('400 plain text keeps the old plain Error with the raw body', async () => {
        const {error} = await oidcCall(() => textResponse(400, 'Bad Request'))
        expect(error).toBeInstanceOf(Error)
        expect(error).not.toBeInstanceOf(KeeperError)
        expect(error.message).toBe('Bad Request')
    })

    test('an HTML page on another status keeps the old plain Error', async () => {
        const {error} = await oidcCall(() => textResponse(502, HTML_BODY))
        expect(error).not.toBeInstanceOf(KeeperError)
        expect(error.message).toBe(HTML_BODY)
    })
})

describe('configs that sign', () => {
    const signingCall = async (respond: Responder) => {
        const storage = inMemoryStorage({})
        await initializeStorage(storage, FAKE_ONE_TIME_TOKEN, 'fake.keepersecurity.com')
        const seen: Seen[] = []
        const error = await getSecrets(recordingOptions(storage, seen, respond)).then(() => undefined, e => e)
        return {error, seen}
    }

    test('403 access_denied keeps the old plain Error with the raw body', async () => {
        const body = JSON.stringify({additional_info: '', location: 'default', error: 'access_denied', message: 'Token is invalid'})
        const {error, seen} = await signingCall(() => textResponse(403, body))
        expect(seen).toHaveLength(1)
        expect(seen[0].payload.authorization).toBeUndefined()
        expect(error).toBeInstanceOf(Error)
        expect(error).not.toBeInstanceOf(KeeperError)
        expect(error.message).toBe(body)
    })

    test('400 HTML page keeps the old plain Error with the raw body', async () => {
        const {error} = await signingCall(() => textResponse(400, HTML_BODY))
        expect(error).not.toBeInstanceOf(KeeperError)
        expect(error.message).toBe(HTML_BODY)
    })
})
