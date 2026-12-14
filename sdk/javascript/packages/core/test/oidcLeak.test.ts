import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import * as util from 'util'
import {
    createCachingFunction,
    getSecrets,
    inMemoryStorage,
    platform,
    KeeperError,
    KeeperHttpResponse,
    KeyValueStorage,
    SecretManagerOptions,
    TransmissionKey,
    EncryptedPayload,
} from '../'

const enc = new TextEncoder()
const b64url = (text: string) => Buffer.from(text).toString('base64url')

// Fake JWT. Each part holds its own marker, so a check can find any part on its own.
const TOKEN_HEAD = b64url('{"alg":"RS256","typ":"JWT","kid":"LEAK-HEAD-MARKER"}')
const TOKEN_CLAIMS = b64url('{"iss":"LEAK-CLAIMS-MARKER","sub":"fake"}')
const TOKEN_SIGNATURE = b64url('LEAK-SIGNATURE-MARKER-FAKE')
const TOKEN = `${TOKEN_HEAD}.${TOKEN_CLAIMS}.${TOKEN_SIGNATURE}`

// A second fake JWT, used only as token file content.
const FILE_TOKEN_SIGNATURE = b64url('FILE-CONTENT-SIGNATURE-MARKER')
const FILE_TOKEN = `${b64url('{"alg":"RS256","kid":"FILE-HEAD-MARKER"}')}.${b64url('{"iss":"FILE-CLAIMS-MARKER"}')}.${FILE_TOKEN_SIGNATURE}`

const BEARER_PREFIX = 'EncryptedBearer '

// A pinned custom server key. It is a valid P-256 point, so the SDK can encrypt to it.
const CUSTOM_SERVER_KEY = 'BK_YEAUHu6SPGh8kYFohu4fYsc0tyEMLLDcZ_JwrKSkVa8Mii7HpqS3gbLUkJwq4i5b3HZ_jPLHZkbTn1y2AkYg'

const oidcConfig = (extra: Record<string, string> = {}): Record<string, string> => ({
    hostname: 'fake.keepersecurity.com',
    clientId: b64url('FAKE-CLIENT-ID-LEAK'),
    appKey: platform.bytesToBase64(new Uint8Array(32).fill(7)),
    appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests',
    authType: 'oauth',
    ...extra,
})

const oidcStorage = (extra: Record<string, string> = {}) => inMemoryStorage(oidcConfig(extra))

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

const decryptHeader = async (header: string | undefined, tk: TransmissionKey): Promise<string> => {
    expect(header).toBeDefined()
    expect(header!.startsWith(BEARER_PREFIX)).toBe(true)
    const cipher = platform.base64ToBytes(header!.slice(BEARER_PREFIX.length))
    return platform.bytesToString(await platform.decryptWithKey(cipher, tk.key))
}

const decryptBearer = (payload: EncryptedPayload, tk: TransmissionKey) => decryptHeader(payload.authorization, tk)

type Seen = { tk: TransmissionKey; payload: EncryptedPayload }

const recordingOptions = (
    storage: KeyValueStorage,
    seen: Seen[],
    respond: (call: number, tk: TransmissionKey) => Promise<KeeperHttpResponse> | KeeperHttpResponse = (_c, tk) => okResponse(tk),
    extra: Partial<SecretManagerOptions> = {}
): SecretManagerOptions => ({
    storage,
    throttleSleep: async () => {},
    queryFunction: async (_url, tk, payload) => {
        seen.push({tk, payload})
        if (seen.length > 20) {
            throw new Error('runaway request loop')
        }
        return respond(seen.length, tk)
    },
    ...extra,
})

// Every request in a flow must carry the token, so a pass cannot come from a path that skips it.
const expectAllSentToken = async (seen: Seen[], count: number) => {
    expect(seen).toHaveLength(count)
    for (const {tk, payload} of seen) {
        expect(await decryptBearer(payload, tk)).toBe(TOKEN)
    }
}

const clearOidcEnv = () => {
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
}

// All output that a flow writes goes here, and nothing is printed.
let recorded: string[]
let tmpDir: string
let savedEnv: { token?: string; file?: string }

const record = (args: unknown[]) => {
    recorded.push(args.map(a => typeof a === 'string' ? a : util.inspect(a, {depth: 10})).join(' '))
}

beforeEach(() => {
    savedEnv = {token: process.env.KSM_OIDC_TOKEN, file: process.env.KSM_OIDC_TOKEN_FILE}
    clearOidcEnv()
    recorded = []
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ksm-oidc-leak-'))
    for (const method of ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const) {
        jest.spyOn(console, method).mockImplementation((...args: unknown[]) => record(args))
    }
    for (const stream of [process.stdout, process.stderr]) {
        jest.spyOn(stream, 'write').mockImplementation(((chunk: unknown) => {
            recorded.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk as Uint8Array).toString('utf8'))
            return true
        }) as any)
    }
})

afterEach(() => {
    jest.restoreAllMocks()
    clearOidcEnv()
    if (savedEnv.token !== undefined) process.env.KSM_OIDC_TOKEN = savedEnv.token
    if (savedEnv.file !== undefined) process.env.KSM_OIDC_TOKEN_FILE = savedEnv.file
    fs.rmSync(tmpDir, {recursive: true, force: true})
})

const safeJson = (value: unknown): string => {
    const seenObjects = new WeakSet<object>()
    try {
        return JSON.stringify(value, (_key, v) => {
            if (typeof v === 'object' && v !== null) {
                if (seenObjects.has(v)) return '[cycle]'
                seenObjects.add(v)
            }
            return v
        }) ?? ''
    } catch {
        return ''
    }
}

// The recorded output plus every common way to turn the error into text.
const everything = (error: unknown): string => {
    const parts = [...recorded]
    if (error !== undefined) {
        const e = error as { message?: unknown, stack?: unknown, cause?: unknown }
        parts.push(String(error), String(e?.message), String(e?.stack), util.inspect(error, {depth: 10}), safeJson(error))
        if (e && typeof e === 'object' && e.cause !== undefined) {
            parts.push(util.inspect(e.cause, {depth: 10}))
        }
    }
    return parts.join('\n')
}

const TOKEN_SECRETS = [TOKEN, TOKEN_HEAD, TOKEN_CLAIMS, TOKEN_SIGNATURE]

const expectNoLeak = (error: unknown, extraSecrets: string[] = []) => {
    const text = everything(error)
    for (const secret of [...TOKEN_SECRETS, ...extraSecrets]) {
        expect(text).not.toContain(secret)
    }
}

describe('the recorder', () => {
    test('captures every console method and both output streams', () => {
        console.log('a-log')
        console.info('a-info')
        console.warn('a-warn')
        console.error('a-error')
        console.debug('a-debug')
        console.trace('a-trace')
        process.stdout.write('a-stdout')
        process.stderr.write(Buffer.from('a-stderr'))
        const text = everything(undefined)
        for (const marker of ['a-log', 'a-info', 'a-warn', 'a-error', 'a-debug', 'a-trace', 'a-stdout', 'a-stderr']) {
            expect(text).toContain(marker)
        }
    })

    test('sees the token in an error cause', () => {
        const error = Object.assign(new Error('outer'), {cause: {inner: TOKEN_SIGNATURE}})
        expect(everything(error)).toContain(TOKEN_SIGNATURE)
    })
})

describe('OIDC token never reaches output or error text: request flows', () => {
    test('success', async () => {
        const seen: Seen[] = []
        await getSecrets(recordingOptions(oidcStorage(), seen, undefined, {oidcToken: TOKEN}))
        await expectAllSentToken(seen, 1)
        expectNoLeak(undefined)
    })

    test('throttle retry then success', async () => {
        const seen: Seen[] = []
        await getSecrets(recordingOptions(oidcStorage(), seen,
            (call, tk) => call === 1 ? jsonResponse(429, {error: 'throttled'}) : okResponse(tk), {oidcToken: TOKEN}))
        await expectAllSentToken(seen, 2)
        expectNoLeak(undefined)
    })

    test('throttle retries exhausted', async () => {
        const seen: Seen[] = []
        const error = await getSecrets(recordingOptions(oidcStorage(), seen,
            () => jsonResponse(429, {error: 'throttled'}), {oidcToken: TOKEN})).catch(e => e)
        expect(error).toBeInstanceOf(KeeperError)
        await expectAllSentToken(seen, 6)
        expectNoLeak(error)
    })

    test.each([403, 401])('a %i access_denied reply', async (statusCode) => {
        const seen: Seen[] = []
        const error = await getSecrets(recordingOptions(oidcStorage(), seen,
            () => jsonResponse(statusCode, {result_code: 'access_denied', message: 'Token is invalid'}), {oidcToken: TOKEN})).catch(e => e)
        expect(error).toBeInstanceOf(Error)
        await expectAllSentToken(seen, 1)
        expectNoLeak(error)
    })

    test('key rotation exhausted', async () => {
        const seen: Seen[] = []
        const error = await getSecrets(recordingOptions(oidcStorage(), seen,
            () => jsonResponse(400, {error: 'key', key_id: 8}), {oidcToken: TOKEN})).catch(e => e)
        expect(error).toBeInstanceOf(KeeperError)
        await expectAllSentToken(seen, 4)
        expectNoLeak(error)
    })

    test('key rotation with a save that fails', async () => {
        const savePath = path.join(tmpDir, 'save-target-config.json')
        const inner = oidcStorage()
        let saveAttempts = 0
        const storage: KeyValueStorage = {
            ...inner,
            saveString: async () => {
                saveAttempts++
                throw new Error(`EACCES: permission denied, open '${savePath}' ${TOKEN_SIGNATURE}`)
            },
        }
        const seen: Seen[] = []
        await getSecrets(recordingOptions(storage, seen,
            (call, tk) => call === 1 ? jsonResponse(400, {error: 'key', key_id: 8}) : okResponse(tk), {oidcToken: TOKEN}))
        await expectAllSentToken(seen, 2)
        expect(seen[1].tk.publicKeyId).toBe(8)
        expect(saveAttempts).toBe(1)
        expect(console.warn).toHaveBeenCalledTimes(1)
        expectNoLeak(undefined, [savePath, tmpDir])
    })

    test('a custom server key rejection', async () => {
        const storage = oidcStorage({serverPublicKey: CUSTOM_SERVER_KEY, serverPublicKeyId: '20'})
        const seen: Seen[] = []
        const error = await getSecrets(recordingOptions(storage, seen,
            () => jsonResponse(400, {error: 'key', key_id: 8}), {oidcToken: TOKEN})).catch(e => e)
        expect(error).toBeInstanceOf(KeeperError)
        expect(seen[0].tk.publicKeyId).toBe(20)
        await expectAllSentToken(seen, 1)
        expect(await storage.getString('serverPublicKeyId')).toBe('20')
        expectNoLeak(error)
    })

    test('a transport that throws a timeout-like error', async () => {
        const seen: Seen[] = []
        const options = recordingOptions(oidcStorage(), seen, undefined, {oidcToken: TOKEN})
        const recordRequest = options.queryFunction!
        options.queryFunction = async (url, tk, payload, allowUnverifiedCertificate, timeoutMs) => {
            await recordRequest(url, tk, payload, allowUnverifiedCertificate, timeoutMs)
            throw Object.assign(new Error('Request to https://fake.keepersecurity.com timed out after 50 ms'),
                {name: 'TimeoutError', code: 'ETIMEDOUT', cause: new Error('socket hang up')})
        }
        const error = await getSecrets(options).catch(e => e)
        expect(error).toBeInstanceOf(Error)
        await expectAllSentToken(seen, 1)
        expectNoLeak(error)
    })

    test('createCachingFunction: one cached reply, then a failing transport', async () => {
        const cachePath = path.join(tmpDir, 'ksm-cache.dat')
        const cachingFunction = createCachingFunction(oidcStorage(), {cachePath})
        const sent: Array<{ tk: TransmissionKey, headers: Record<string, string> }> = []
        let currentTk: TransmissionKey | undefined
        const post = jest.spyOn(platform, 'post').mockImplementation(async (_url, _body, headers) => {
            // A copy, because the cache fallback replaces transmissionKey.key with the cached key.
            sent.push({tk: {...currentTk!, key: currentTk!.key.slice()}, headers: headers!})
            if (sent.length === 1) {
                return okResponse(currentTk!)
            }
            throw Object.assign(new Error('connect ETIMEDOUT 203.0.113.1:443'), {code: 'ETIMEDOUT'})
        })
        const storage = oidcStorage()
        const options: SecretManagerOptions = {
            storage,
            oidcToken: TOKEN,
            queryFunction: async (url, tk, payload, allowUnverifiedCertificate, timeoutMs) => {
                currentTk = tk
                return cachingFunction(url, tk, payload, allowUnverifiedCertificate, timeoutMs)
            },
        }

        await getSecrets(options)
        await getSecrets(options)

        expect(post).toHaveBeenCalledTimes(2)
        for (const {tk, headers} of sent) {
            expect(await decryptHeader(headers.Authorization, tk)).toBe(TOKEN)
        }
        // The second call served the cache and logged that once.
        expect(console.error).toHaveBeenCalledTimes(1)
        expect(fs.existsSync(cachePath)).toBe(true)
        expect(fs.readFileSync(cachePath).toString('latin1')).not.toContain(TOKEN_SIGNATURE)
        expectNoLeak(undefined, [cachePath])
    })
})

describe('OIDC token never reaches output or error text: token file failures', () => {
    const fileCases: Array<[string, (file: string) => { path: string, content?: string }]> = [
        ['missing', (file) => ({path: file})],
        ['a directory', () => {
            const dir = path.join(tmpDir, 'token-dir')
            fs.mkdirSync(dir)
            return {path: dir}
        }],
        ['too large', (file) => {
            const content = Array(1000).fill(FILE_TOKEN).join('\n')
            fs.writeFileSync(file, content)
            return {path: file, content}
        }],
        ['empty', (file) => {
            fs.writeFileSync(file, '')
            return {path: file}
        }],
        ['blank', (file) => {
            fs.writeFileSync(file, ' \n\t \n')
            return {path: file}
        }],
    ]

    test.each(fileCases)('%s token file while KSM_OIDC_TOKEN holds a token', async (_name, setup) => {
        const {path: tokenPath, content} = setup(path.join(tmpDir, 'token-file-name'))
        process.env.KSM_OIDC_TOKEN = TOKEN
        process.env.KSM_OIDC_TOKEN_FILE = tokenPath
        const stat = jest.spyOn(fs, 'statSync')
        const seen: Seen[] = []

        const error = await getSecrets(recordingOptions(oidcStorage(), seen)).catch(e => e)

        expect(error).toBeInstanceOf(KeeperError)
        expect(seen).toHaveLength(0)
        // The SDK reached the file before it failed.
        expect(stat.mock.calls.some(call => call[0] === tokenPath)).toBe(true)
        const secrets = [tokenPath, path.basename(tmpDir), 'token-file-name']
        if (content !== undefined) {
            secrets.push(content, FILE_TOKEN, FILE_TOKEN_SIGNATURE)
        }
        expectNoLeak(error, secrets)
    })
})

describe('OIDC token never reaches output or error text: bad token shape', () => {
    type Source = 'option' | 'function' | 'KSM_OIDC_TOKEN' | 'KSM_OIDC_TOKEN_FILE'
    const sources: Source[] = ['option', 'function', 'KSM_OIDC_TOKEN', 'KSM_OIDC_TOKEN_FILE']

    // Runs one getSecrets call with the value from the given source. Returns the error, the
    // requests, and how often the SDK called the function or read the file.
    const runSource = async (source: Source, value: string) => {
        const seen: Seen[] = []
        const tokenFile = path.join(tmpDir, 'shape-token')
        let functionCalls = 0
        const extra: Partial<SecretManagerOptions> = {}
        if (source === 'option') extra.oidcToken = value
        if (source === 'function') extra.oidcToken = () => { functionCalls++; return value }
        if (source === 'KSM_OIDC_TOKEN') process.env.KSM_OIDC_TOKEN = value
        if (source === 'KSM_OIDC_TOKEN_FILE') {
            fs.writeFileSync(tokenFile, value)
            process.env.KSM_OIDC_TOKEN_FILE = tokenFile
        }
        const stat = jest.spyOn(fs, 'statSync')
        const error = await getSecrets(recordingOptions(oidcStorage(), seen, undefined, extra)).then(() => undefined, e => e)
        const fileReads = stat.mock.calls.filter(call => call[0] === tokenFile).length
        stat.mockRestore()
        clearOidcEnv()
        return {error, seen, functionCalls, fileReads, tokenFile}
    }

    const badValues: Array<[string, string]> = [
        ['four parts', `${TOKEN}.${TOKEN_SIGNATURE}`],
        ['a Bearer prefix', `Bearer ${TOKEN}`],
    ]

    test.each(sources)('the %s source sends a valid token (control)', async (source) => {
        const {error, seen, functionCalls, fileReads} = await runSource(source, TOKEN)
        expect(error).toBeUndefined()
        await expectAllSentToken(seen, 1)
        expect(functionCalls).toBe(source === 'function' ? 1 : 0)
        expect(fileReads).toBe(source === 'KSM_OIDC_TOKEN_FILE' ? 1 : 0)
    })

    describe.each(sources)('the %s source', (source) => {
        test.each(badValues)('with %s', async (_name, value) => {
            const {error, seen, functionCalls, fileReads, tokenFile} = await runSource(source, value)
            expect(error).toBeInstanceOf(KeeperError)
            expect(seen).toHaveLength(0)
            expect(functionCalls).toBe(source === 'function' ? 1 : 0)
            expect(fileReads).toBe(source === 'KSM_OIDC_TOKEN_FILE' ? 1 : 0)
            expectNoLeak(error, [value, tokenFile])
        })
    })
})
