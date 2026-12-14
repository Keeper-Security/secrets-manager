import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import * as util from 'util'
import {
    getSecrets,
    initializeStorage,
    inMemoryStorage,
    platform,
    KeeperError,
    KeeperHttpResponse,
    SecretManagerOptions,
} from '../'
import {EncryptedPayload, TransmissionKey} from '../src/platform'

const enc = new TextEncoder()

// Fake JWT. The last segment is the signature part, which the leak checks track on its own
// because a log line that cuts the token off at the last dot would still expose it.
const JWT_HEAD_AND_CLAIMS =
    'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoicmVwbzpleGFtcGxlOnRlc3QifQ'
const JWT_SIGNATURE_PART = 'c2lnbmF0dXJlLXNlZ21lbnQtdGhhdC1tdXN0LW5ldmVyLWJlLWxvZ2dlZA'
const TOKEN = `${JWT_HEAD_AND_CLAIMS}.${JWT_SIGNATURE_PART}`
const BEARER_PREFIX = 'EncryptedBearer '

// A federated config has an app key and no private key, so there is no bind step.
const oidcStorage = (overrides: Record<string, string | undefined> = {}) => {
    const config: Record<string, string | undefined> = {
        hostname: 'fake.keepersecurity.com',
        clientId: 'ZmFrZS1jbGllbnQtaWQ',
        appKey: platform.bytesToBase64(new Uint8Array(32).fill(7)),
        appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests',
        authType: 'oauth',
        ...overrides,
    }
    for (const key of Object.keys(config)) {
        if (config[key] === undefined) delete config[key]
    }
    return inMemoryStorage(config)
}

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

const decryptBearer = async (payload: EncryptedPayload, tk: TransmissionKey): Promise<string> => {
    expect(payload.authorization).toBeDefined()
    expect(payload.authorization!.startsWith(BEARER_PREFIX)).toBe(true)
    const cipher = platform.base64ToBytes(payload.authorization!.slice(BEARER_PREFIX.length))
    return platform.bytesToString(await platform.decryptWithKey(cipher, tk.key))
}

type Seen = { tk: TransmissionKey; payload: EncryptedPayload }

// Records every request the SDK hands to the transport, then answers with the given responder.
const recordingOptions = (
    storage: ReturnType<typeof oidcStorage>,
    seen: Seen[],
    respond: (call: number, tk: TransmissionKey) => Promise<KeeperHttpResponse> | KeeperHttpResponse = (_c, tk) => okResponse(tk),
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

describe('OIDC request format', () => {
    test('sends the token as EncryptedBearer under the transmission key, and no publicKey', async () => {
        const exportSpy = jest.spyOn(platform, 'exportPublicKey')
        const seen: Seen[] = []
        await getSecrets(recordingOptions(oidcStorage(), seen, undefined, {oidcToken: TOKEN}))

        expect(seen).toHaveLength(1)
        const {tk, payload} = seen[0]
        expect(await decryptBearer(payload, tk)).toBe(TOKEN)
        expect(payload.authorization).not.toContain(TOKEN)

        // The body holds only the client fields. No key is exported for it.
        const body = JSON.parse(platform.bytesToString(await platform.decryptWithKey(payload.payload, tk.key)))
        expect(body.clientId).toBe('ZmFrZS1jbGllbnQtaWQ')
        expect(body).not.toHaveProperty('publicKey')
        expect(Object.keys(body).sort()).toEqual(['clientId', 'clientVersion'])
        expect(exportSpy).toHaveBeenCalledTimes(0)
    })

    test('does not sign, and leaves the signature empty', async () => {
        const signSpy = jest.spyOn(platform, 'sign')
        const seen: Seen[] = []
        await getSecrets(recordingOptions(oidcStorage(), seen, undefined, {oidcToken: TOKEN}))

        expect(seen).toHaveLength(1)
        expect(signSpy).not.toHaveBeenCalled()
        expect(seen[0].payload.signature.length).toBe(0)
    })

    test('a callable token is resolved again for every attempt, through throttle and key-rotation retries', async () => {
        jest.spyOn(console, 'error').mockImplementation(() => {})
        const issued: string[] = []
        const oidcToken = async () => {
            const token = `${JWT_HEAD_AND_CLAIMS}.${JWT_SIGNATURE_PART}-${issued.length + 1}`
            issued.push(token)
            return token
        }
        const seen: Seen[] = []
        const options = recordingOptions(oidcStorage(), seen, (call, tk) => {
            if (call === 1) return jsonResponse(429, {error: 'throttled'})
            if (call === 2) return jsonResponse(400, {error: 'key', key_id: 8})
            return okResponse(tk)
        }, {oidcToken})
        await getSecrets(options)

        expect(seen).toHaveLength(3)
        expect(issued).toHaveLength(3)
        // Each attempt carries its own token under its own transmission key.
        for (let i = 0; i < seen.length; i++) {
            expect(await decryptBearer(seen[i].payload, seen[i].tk)).toBe(issued[i])
        }
    })
})

describe('OIDC token from the environment (Node)', () => {
    let dir: string
    let file: string
    beforeEach(() => {
        dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ksm-oidc-'))
        file = path.join(dir, 'token')
        process.env.KSM_OIDC_TOKEN_FILE = file
    })
    afterEach(() => {
        fs.rmSync(dir, {recursive: true, force: true})
    })

    // One request with no oidcToken option, so the token can only come from the environment.
    const sentToken = async (storage = oidcStorage()): Promise<string> => {
        const seen: Seen[] = []
        await getSecrets(recordingOptions(storage, seen))
        expect(seen).toHaveLength(1)
        return decryptBearer(seen[0].payload, seen[0].tk)
    }

    test('re-reads KSM_OIDC_TOKEN_FILE on every request, for rotated tokens', async () => {
        const storage = oidcStorage()
        fs.writeFileSync(file, `${TOKEN}-first`)
        expect(await sentToken(storage)).toBe(`${TOKEN}-first`)
        fs.writeFileSync(file, `${TOKEN}-second`)
        expect(await sentToken(storage)).toBe(`${TOKEN}-second`)
    })

    test('the file wins over KSM_OIDC_TOKEN, and KSM_OIDC_TOKEN is used when no file is set', async () => {
        process.env.KSM_OIDC_TOKEN = `${TOKEN}-from-env`
        fs.writeFileSync(file, `${TOKEN}-from-file`)
        expect(await sentToken()).toBe(`${TOKEN}-from-file`)

        delete process.env.KSM_OIDC_TOKEN_FILE
        expect(await sentToken()).toBe(`${TOKEN}-from-env`)
    })

    test('trims surrounding whitespace from the token file', async () => {
        fs.writeFileSync(file, `${TOKEN}\n`)
        expect(await sentToken()).toBe(TOKEN)
    })

    test('a whitespace-only token file counts as empty', async () => {
        fs.writeFileSync(file, ' \n')
        const seen: Seen[] = []
        const error = await getSecrets(recordingOptions(oidcStorage(), seen)).catch(e => e)

        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe('The OIDC token file named by KSM_OIDC_TOKEN_FILE is empty')
        expect(seen).toHaveLength(0)
    })

    test('an empty token file fails with a KeeperError before any request, and does not fall back to KSM_OIDC_TOKEN', async () => {
        process.env.KSM_OIDC_TOKEN = TOKEN
        fs.writeFileSync(file, '')
        const seen: Seen[] = []
        const error = await getSecrets(recordingOptions(oidcStorage(), seen)).catch(e => e)

        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe('The OIDC token file named by KSM_OIDC_TOKEN_FILE is empty')
        expect(seen).toHaveLength(0)
    })
})

describe('OIDC guards fail before any request', () => {
    test.each([
        ['no clientId', {clientId: undefined}, /client ?id/i, TOKEN],
        ['no appKey', {appKey: undefined}, /app ?key/i, TOKEN],
        ['no token source', {}, /^No OIDC token source is configured\. Pass oidcToken, or set KSM_OIDC_TOKEN_FILE or KSM_OIDC_TOKEN$/, undefined],
    ] as const)('%s', async (_name, overrides, message, oidcToken) => {
        const seen: Seen[] = []
        const error = await getSecrets(recordingOptions(oidcStorage(overrides), seen, undefined, {oidcToken})).catch(e => e)

        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toMatch(message)
        if (oidcToken === undefined) {
            // On Node, the message names both environment sources.
            expect(error.message).toContain('KSM_OIDC_TOKEN_FILE')
            expect(error.message.replace('KSM_OIDC_TOKEN_FILE', '')).toContain('KSM_OIDC_TOKEN')
        }
        expect(seen).toHaveLength(0)
    })

    test('initializeStorage rejects an OIDC storage and leaves it unchanged', async () => {
        const storage = oidcStorage()
        const error = await initializeStorage(storage, 'YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c', 'fake.keepersecurity.com').catch(e => e)

        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toMatch(/oidc/i)
        expect(await storage.getString('clientId')).toBe('ZmFrZS1jbGllbnQtaWQ')
        expect(await storage.getString('clientKey')).toBeUndefined()
        expect(await storage.getString('authType')).toBe('oauth')
    })
})

describe('OIDC token never reaches logs or error text', () => {
    let logged: string[]
    beforeEach(() => {
        logged = []
        for (const method of ['log', 'info', 'warn', 'error', 'debug'] as const) {
            jest.spyOn(console, method).mockImplementation((...args: unknown[]) => {
                logged.push(args.map(a => util.inspect(a, {depth: 5})).join(' '))
            })
        }
    })

    const assertNothingLeaked = (error: unknown) => {
        const everything = [...logged, util.inspect(error, {depth: 5}), String((error as Error)?.stack ?? '')].join('\n')
        expect(everything).not.toContain(TOKEN)
        expect(everything).not.toContain(JWT_SIGNATURE_PART)
    }

    // Each case must send the token (or reach the file-read failure), so a pass cannot come from
    // a code path that never touches the token at all.
    const scenarios: Array<[string, () => Promise<unknown>]> = [
        ['retry then success', async () => {
            const seen: Seen[] = []
            await getSecrets(recordingOptions(oidcStorage(), seen, (call, tk) => call === 1 ? jsonResponse(429, {error: 'throttled'}) : okResponse(tk), {oidcToken: TOKEN}))
            expect(seen).toHaveLength(2)
            return undefined
        }],
        ['throttle retries exhausted', async () => {
            const seen: Seen[] = []
            const error = await getSecrets(recordingOptions(oidcStorage(), seen, () => jsonResponse(429, {error: 'throttled'}), {oidcToken: TOKEN})).catch(e => e)
            expect(error).toBeInstanceOf(Error)
            expect(seen.length).toBeGreaterThan(1)
            return error
        }],
        ['server rejects the token', async () => {
            const seen: Seen[] = []
            const error = await getSecrets(recordingOptions(oidcStorage(), seen, () => jsonResponse(401, {result_code: 'access_denied', message: 'Token is invalid'}), {oidcToken: TOKEN})).catch(e => e)
            expect(error).toBeInstanceOf(KeeperError)
            expect(error.message).toBe('The server rejected the OIDC request (HTTP 401, access_denied): Token is invalid. The SDK sent the token from the oidcToken option.')
            expect(await decryptBearer(seen[0].payload, seen[0].tk)).toBe(TOKEN)
            return error
        }],
        ['key rotation exhausted', async () => {
            const seen: Seen[] = []
            const error = await getSecrets(recordingOptions(oidcStorage(), seen, () => jsonResponse(400, {error: 'key', key_id: 8}), {oidcToken: TOKEN})).catch(e => e)
            expect(error).toBeInstanceOf(Error)
            expect(seen.length).toBeGreaterThan(1)
            return error
        }],
        ['empty token file while KSM_OIDC_TOKEN holds a token', async () => {
            const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ksm-oidc-leak-'))
            try {
                process.env.KSM_OIDC_TOKEN = TOKEN
                process.env.KSM_OIDC_TOKEN_FILE = path.join(dir, 'token')
                fs.writeFileSync(process.env.KSM_OIDC_TOKEN_FILE, '')
                const error = await getSecrets(recordingOptions(oidcStorage(), [])).catch(e => e)
                expect(error).toBeInstanceOf(KeeperError)
                expect(error.message).toBe('The OIDC token file named by KSM_OIDC_TOKEN_FILE is empty')
                return error
            } finally {
                fs.rmSync(dir, {recursive: true, force: true})
            }
        }],
        ['missing token file while KSM_OIDC_TOKEN holds a token', async () => {
            process.env.KSM_OIDC_TOKEN = TOKEN
            process.env.KSM_OIDC_TOKEN_FILE = path.join(os.tmpdir(), 'ksm-oidc-does-not-exist', 'token')
            const error = await getSecrets(recordingOptions(oidcStorage(), [])).catch(e => e)
            expect(error).toBeInstanceOf(KeeperError)
            expect(error.message).toBe('The OIDC token file named by KSM_OIDC_TOKEN_FILE could not be read (ENOENT)')
            return error
        }],
    ]

    test.each(scenarios)('%s', async (_name, run) => {
        assertNothingLeaked(await run())
    })
})
