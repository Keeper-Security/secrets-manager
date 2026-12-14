// The auth scheme follows authType only. An 'oauth' config sends EncryptedBearer even when it
// holds a private key. A config that signs never reads a token source.

import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import {
    authorizationHeader,
    deleteSecret,
    getSecrets,
    initializeStorage,
    inMemoryStorage,
    KeeperHttpResponse,
    platform,
    SecretManagerOptions,
} from '../'
import {EncryptedPayload, KeyValueStorage, TransmissionKey} from '../src/platform'

const enc = new TextEncoder()

// Fake JWT, three base64url parts.
const TOKEN =
    'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoicmVwbzpleGFtcGxlOnRlc3QifQ' +
    '.c2lnbmF0dXJlLXNlZ21lbnQtdGhhdC1tdXN0LW5ldmVyLWJlLWxvZ2dlZA'
const BEARER_PREFIX = 'EncryptedBearer '
const CLIENT_ID = 'ZmFrZS1jbGllbnQtaWQ'
const FAKE_ONE_TIME_TOKEN = 'YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c'
const RECORD_UID = 'BQUFBQUFBQUFBQUFBQUFBQ'

const appKey = new Uint8Array(32).fill(7)
const b64 = (data: Uint8Array): string => platform.bytesToBase64(data)
const pathOf = (url: string): string => url.substring(url.lastIndexOf('/') + 1)

// An 'oauth' config that also holds a private key, for example a config that someone edited by hand.
const oidcStorageWithPrivateKey = async (): Promise<KeyValueStorage> => {
    const storage = inMemoryStorage({
        hostname: 'fake.keepersecurity.com',
        clientId: CLIENT_ID,
        appKey: b64(appKey),
        appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests',
        authType: 'oauth',
    })
    await platform.generatePrivateKey('privateKey', storage)
    expect(await storage.getString('privateKey')).toBeTruthy()
    return storage
}

// A bound config that signs: a private key, an app key, and no authType.
const signingStorage = async (): Promise<KeyValueStorage> => {
    const storage = inMemoryStorage({})
    await initializeStorage(storage, FAKE_ONE_TIME_TOKEN, 'fake.keepersecurity.com')
    await storage.saveBytes('appKey', appKey)
    expect(await storage.getString('authType')).toBeUndefined()
    expect(await storage.getString('privateKey')).toBeTruthy()
    return storage
}

type Seen = { path: string; tk: TransmissionKey; payload: EncryptedPayload; body: any }

const reply = (path: string, body: any): object => path === 'delete_secret'
    ? {records: body.recordUids.map((recordUid: string) => ({recordUid, responseCode: 'ok', errorMessage: ''})), folders: []}
    : {records: [], folders: [], expiresOn: 0, warnings: []}

const recordingOptions = (storage: KeyValueStorage, seen: Seen[], extra: Partial<SecretManagerOptions> = {}): SecretManagerOptions => ({
    storage,
    throttleSleep: async () => {},
    queryFunction: async (url, tk, payload): Promise<KeeperHttpResponse> => {
        const path = pathOf(url)
        const body = JSON.parse(platform.bytesToString(await platform.decryptWithKey(payload.payload, tk.key)))
        seen.push({path, tk, payload, body})
        return {statusCode: 200, headers: [], data: await platform.encryptWithKey(enc.encode(JSON.stringify(reply(path, body))), tk.key)}
    },
    ...extra,
})

const decryptBearer = async (payload: EncryptedPayload, tk: TransmissionKey): Promise<string> => {
    expect(payload.authorization).toBeDefined()
    expect(payload.authorization!.startsWith(BEARER_PREFIX)).toBe(true)
    const cipher = platform.base64ToBytes(payload.authorization!.slice(BEARER_PREFIX.length))
    return platform.bytesToString(await platform.decryptWithKey(cipher, tk.key))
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

describe('an oauth config that also holds a private key', () => {
    const expectBearerOnly = async (seen: Seen[], paths: string[]) => {
        expect(seen.map(r => r.path)).toEqual(paths)
        for (const r of seen) {
            expect(await decryptBearer(r.payload, r.tk)).toBe(TOKEN)
            expect(r.payload.signature.length).toBe(0)
            expect(authorizationHeader(r.payload).startsWith(BEARER_PREFIX)).toBe(true)
            expect(r.body.clientId).toBe(CLIENT_ID)
            expect(r.body).not.toHaveProperty('publicKey')
        }
    }

    test('getSecrets sends EncryptedBearer and never signs', async () => {
        const storage = await oidcStorageWithPrivateKey()
        const sign = jest.spyOn(platform, 'sign')
        const seen: Seen[] = []
        await getSecrets(recordingOptions(storage, seen, {oidcToken: TOKEN}))

        expect(sign).toHaveBeenCalledTimes(0)
        await expectBearerOnly(seen, ['get_secret'])
    })

    test('deleteSecret sends EncryptedBearer and never signs', async () => {
        const storage = await oidcStorageWithPrivateKey()
        const sign = jest.spyOn(platform, 'sign')
        const seen: Seen[] = []
        await deleteSecret(recordingOptions(storage, seen, {oidcToken: TOKEN}), [RECORD_UID])

        expect(sign).toHaveBeenCalledTimes(0)
        await expectBearerOnly(seen, ['delete_secret'])
    })
})

describe('a config that signs, with OIDC token sources set', () => {
    let dir: string
    let missingFile: string
    beforeEach(() => {
        dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ksm-oidc-scheme-'))
        missingFile = path.join(dir, 'no-such-token')
        process.env.KSM_OIDC_TOKEN = TOKEN
        process.env.KSM_OIDC_TOKEN_FILE = missingFile
    })
    afterEach(() => {
        fs.rmSync(dir, {recursive: true, force: true})
    })

    const expectSigned = (seen: Seen[], paths: string[], signCalls: number) => {
        expect(seen.map(r => r.path)).toEqual(paths)
        expect(signCalls).toBe(seen.length)
        for (const r of seen) {
            expect(r.payload.authorization).toBeUndefined()
            expect(r.payload.signature.length).toBeGreaterThan(0)
            expect(authorizationHeader(r.payload)).toBe(`Signature ${b64(r.payload.signature)}`)
            expect(r.body).not.toHaveProperty('publicKey')
        }
    }

    // Counts reads of the token sources: the platform hook and the missing file.
    const watchTokenSources = () => {
        const fromEnvironment = jest.spyOn(platform, 'oidcTokenFromEnvironment' as any)
        const stat = jest.spyOn(fs, 'statSync')
        const fileReads = () => stat.mock.calls.filter(c => String(c[0]) === missingFile).length
        return {fromEnvironment, fileReads}
    }

    test('getSecrets and deleteSecret sign and read no token source', async () => {
        expect(fs.existsSync(missingFile)).toBe(false)
        const storage = await signingStorage()
        const sign = jest.spyOn(platform, 'sign')
        const {fromEnvironment, fileReads} = watchTokenSources()
        const seen: Seen[] = []
        const options = recordingOptions(storage, seen)

        await getSecrets(options)
        await deleteSecret(options, [RECORD_UID])

        expectSigned(seen, ['get_secret', 'delete_secret'], sign.mock.calls.length)
        expect(fromEnvironment).toHaveBeenCalledTimes(0)
        expect(fileReads()).toBe(0)
    })

    test('an oidcToken function is never called', async () => {
        const storage = await signingStorage()
        const sign = jest.spyOn(platform, 'sign')
        const {fromEnvironment, fileReads} = watchTokenSources()
        const oidcToken = jest.fn(() => TOKEN)
        const seen: Seen[] = []
        const options = recordingOptions(storage, seen, {oidcToken})

        await getSecrets(options)
        await deleteSecret(options, [RECORD_UID])

        expectSigned(seen, ['get_secret', 'delete_secret'], sign.mock.calls.length)
        expect(oidcToken).toHaveBeenCalledTimes(0)
        expect(fromEnvironment).toHaveBeenCalledTimes(0)
        expect(fileReads()).toBe(0)
    })
})
