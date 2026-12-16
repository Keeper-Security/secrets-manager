// OIDC requests on the browser platform. The import of '../src/browser' comes first, so the
// browser platform (WebCrypto) is connected before the other modules load.
import '../src/browser'
import {platform, inMemoryStorage, KeeperHttpResponse, TransmissionKey, EncryptedPayload} from '../src/platform'
import {getSecrets, SecretManagerOptions} from '../src/keeper'
import {KeeperError} from '../src/errors'

const enc = new TextEncoder()
const b64url = (text: string) => Buffer.from(text).toString('base64url')

// Fake values only.
const TOKEN = `${b64url('{"alg":"RS256","typ":"JWT"}')}.${b64url('{"iss":"FAKE-OIDC-BROWSER"}')}.${b64url('FAKE-SIGNATURE-BROWSER')}`
const BEARER_PREFIX = 'EncryptedBearer '

// WebCrypto needs a real 32-byte app key.
const oidcStorage = () => inMemoryStorage({
    hostname: 'fake.keepersecurity.com',
    clientId: b64url('FAKE-CLIENT-ID-BROWSER'),
    appKey: platform.bytesToBase64(new Uint8Array(32).fill(7)),
    appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests',
    authType: 'oauth',
})

const okResponse = async (tk: TransmissionKey): Promise<KeeperHttpResponse> => ({
    statusCode: 200,
    data: await platform.encryptWithKey(enc.encode('{}'), tk.key),
    headers: [],
})

const decryptBearer = async (payload: EncryptedPayload, tk: TransmissionKey): Promise<string> => {
    expect(payload.authorization).toBeDefined()
    expect(payload.authorization!.startsWith(BEARER_PREFIX)).toBe(true)
    const cipher = platform.base64ToBytes(payload.authorization!.slice(BEARER_PREFIX.length))
    return platform.bytesToString(await platform.decryptWithKey(cipher, tk.key))
}

type Seen = { tk: TransmissionKey; payload: EncryptedPayload }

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
        if (seen.length > 20) {
            throw new Error('runaway request loop')
        }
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

describe('OIDC on the browser platform', () => {
    test('the platform under test is the browser platform', () => {
        expect(platform.oidcTokenFromEnvironment).toBeUndefined()
    })

    test('sends an EncryptedBearer that decrypts to the token, with an empty signature', async () => {
        const seen: Seen[] = []
        const result = await getSecrets(recordingOptions(oidcStorage(), seen, undefined, {oidcToken: TOKEN}))

        expect(result.records).toEqual([])
        expect(seen).toHaveLength(1)
        expect(await decryptBearer(seen[0].payload, seen[0].tk)).toBe(TOKEN)
        expect(seen[0].payload.signature.length).toBe(0)
        const body = JSON.parse(platform.bytesToString(await platform.decryptWithKey(seen[0].payload.payload, seen[0].tk.key)))
        expect(body).not.toHaveProperty('publicKey')
    })

    test('a key rotation reply, then OK', async () => {
        const storage = oidcStorage()
        const seen: Seen[] = []
        await getSecrets(recordingOptions(storage, seen, (call, tk) => call === 1
            ? {statusCode: 400, data: enc.encode(JSON.stringify({error: 'key', key_id: 8})), headers: []}
            : okResponse(tk), {oidcToken: TOKEN}))

        expect(seen).toHaveLength(2)
        expect(seen.map(s => s.tk.publicKeyId)).toEqual([7, 8])
        for (const {tk, payload} of seen) {
            expect(await decryptBearer(payload, tk)).toBe(TOKEN)
            expect(payload.signature.length).toBe(0)
        }
        expect(await storage.getString('serverPublicKeyId')).toBe('8')
    })

    test('a function option is called for each request', async () => {
        let calls = 0
        const oidcToken = async () => {
            calls++
            return TOKEN
        }
        const seen: Seen[] = []
        await getSecrets(recordingOptions(oidcStorage(), seen, undefined, {oidcToken}))

        expect(calls).toBe(1)
        expect(seen).toHaveLength(1)
        expect(await decryptBearer(seen[0].payload, seen[0].tk)).toBe(TOKEN)
    })

    test('an option with a bad shape fails before any request', async () => {
        const seen: Seen[] = []
        const error = await getSecrets(recordingOptions(oidcStorage(), seen, undefined, {oidcToken: `${TOKEN}.extra`})).catch(e => e)

        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe('The oidcToken option is not a signed JWT (three base64url parts, at most 16384 characters)')
        expect(seen).toHaveLength(0)
    })
})
