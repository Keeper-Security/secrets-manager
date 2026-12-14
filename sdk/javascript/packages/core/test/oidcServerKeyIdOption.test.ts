import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import {
    getSecrets,
    initializeStorage,
    inMemoryStorage,
    localConfigStorage,
    platform,
    KeeperHttpResponse,
    KeyValueStorage,
    SecretManagerOptions,
    TransmissionKey,
} from '../'

const enc = new TextEncoder()
const b64url = (text: string) => Buffer.from(text).toString('base64url')

// Fake values only. The token has the JWT shape, so the SDK sends it.
const TOKEN = `${b64url('{"alg":"RS256","typ":"JWT"}')}.${b64url('{"iss":"FAKE-OIDC-TOKEN-KEYID"}')}.${b64url('FAKE-SIGNATURE-KEYID')}`
const CLIENT_ID = b64url('FAKE-CLIENT-ID-KEYID')
const APP_KEY = Buffer.alloc(32, 7).toString('base64')
const FAKE_ONE_TIME_TOKEN = Buffer.alloc(32, 3).toString('base64url')
const CONFIG_NAME = 'ksm-config.json'
const SAVE_ERROR = 'FAKE read-only storage'
const READ_ERROR = 'FAKE read failure'

const KEY_ID_WARNING = 'WARNING: Could not save the serverPublicKeyId to the configuration. The SDK keeps the id in memory only.'

// A federated config from Commander: no privateKey and no serverPublicKeyId.
const oidcConfig = () => ({
    hostname: 'fake.keepersecurity.com',
    clientId: CLIENT_ID,
    appKey: APP_KEY,
    appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests',
    authType: 'oauth',
})

// A storage that cannot save. It counts the save attempts.
type ReadOnlyStorage = KeyValueStorage & { saveAttempts: number }
const readOnly = (base: KeyValueStorage): ReadOnlyStorage => {
    const storage: ReadOnlyStorage = {
        ...base,
        saveAttempts: 0,
        saveString: async (_key: string, _value: string) => {
            storage.saveAttempts++
            throw new Error(SAVE_ERROR)
        },
    }
    return storage
}

// A signature config after the bind: clientId, privateKey, and appKey, with no clientKey.
const signatureStorage = async (): Promise<KeyValueStorage> => {
    const storage = inMemoryStorage({})
    await initializeStorage(storage, FAKE_ONE_TIME_TOKEN, 'fake.keepersecurity.com')
    await storage.saveBytes('appKey', new Uint8Array(32).fill(7))
    await storage.delete('clientKey')
    return storage
}

const okResponse = async (tk: TransmissionKey): Promise<KeeperHttpResponse> => ({
    statusCode: 200,
    data: await platform.encryptWithKey(enc.encode('{}'), tk.key),
    headers: [],
})

// A fake server that accepts one key id. For any other id, it asks for that id.
type FakeServer = { accept: number, seen: number[] }

const serverOptions = (storage: KeyValueStorage, server: FakeServer, extra: Partial<SecretManagerOptions> = {}): SecretManagerOptions => ({
    storage,
    throttleSleep: async () => {},
    queryFunction: async (_url, tk) => {
        server.seen.push(tk.publicKeyId)
        if (server.seen.length > 20) {
            throw new Error('runaway request loop')
        }
        if (tk.publicKeyId !== server.accept) {
            return {statusCode: 400, data: enc.encode(JSON.stringify({error: 'key', key_id: server.accept})), headers: []}
        }
        return okResponse(tk)
    },
    ...extra,
})

const oidcOptions = (storage: KeyValueStorage, server: FakeServer, extra: Partial<SecretManagerOptions> = {}) =>
    serverOptions(storage, server, {oidcToken: TOKEN, ...extra})

const silenceWarnings = () => jest.spyOn(console, 'warn').mockImplementation(() => {})

// Directory permissions do not apply to root, and chmod works differently on Windows.
const canMakeReadOnly =
    process.platform !== 'win32' && (typeof process.getuid !== 'function' || process.getuid() !== 0)
const posixTest = canMakeReadOnly ? test : test.skip

const clearOidcEnv = () => {
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
}

let savedEnv: { token?: string; file?: string }
let tmpDir: string
let configPath: string

beforeEach(() => {
    savedEnv = {token: process.env.KSM_OIDC_TOKEN, file: process.env.KSM_OIDC_TOKEN_FILE}
    clearOidcEnv()
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ksm-oidc-keyid-'))
    configPath = path.join(tmpDir, CONFIG_NAME)
})

afterEach(() => {
    clearOidcEnv()
    if (savedEnv.token !== undefined) process.env.KSM_OIDC_TOKEN = savedEnv.token
    if (savedEnv.file !== undefined) process.env.KSM_OIDC_TOKEN_FILE = savedEnv.file
    jest.restoreAllMocks()
    fs.chmodSync(tmpDir, 0o700)
    fs.rmSync(tmpDir, {recursive: true, force: true})
})

describe('serverPublicKeyId option on an OIDC config that cannot be saved', () => {
    test('a read-only OIDC config keeps the option id in memory', async () => {
        const warn = silenceWarnings()
        const storage = readOnly(inMemoryStorage(oidcConfig()))
        const server: FakeServer = {accept: 10, seen: []}

        await getSecrets(oidcOptions(storage, server, {serverPublicKeyId: '10'}))
        expect(server.seen).toEqual([10])
        expect(warn).toHaveBeenCalledTimes(1)
        expect(warn.mock.calls[0]).toEqual([KEY_ID_WARNING])

        // The second call uses the id in memory and does not try the save again.
        await getSecrets(oidcOptions(storage, server, {serverPublicKeyId: '10'}))
        expect(server.seen).toEqual([10, 10])
        expect(warn).toHaveBeenCalledTimes(1)
        expect(storage.saveAttempts).toBe(1)
        expect(await storage.getString('serverPublicKeyId')).toBeUndefined()
    })

    test('a server rotation wins over the option id in memory', async () => {
        const warn = silenceWarnings()
        const storage = readOnly(inMemoryStorage(oidcConfig()))
        const server: FakeServer = {accept: 10, seen: []}
        await getSecrets(oidcOptions(storage, server, {serverPublicKeyId: '10'}))
        expect(server.seen).toEqual([10])

        server.accept = 12
        await getSecrets(oidcOptions(storage, server, {serverPublicKeyId: '10'}))
        expect(server.seen).toEqual([10, 10, 12])

        // The same options object does not undo the rotation.
        await getSecrets(oidcOptions(storage, server, {serverPublicKeyId: '10'}))
        expect(server.seen).toEqual([10, 10, 12, 12])
        // The first two calls fail to save once each. In the last call, the option id differs
        // from the id in memory. getSecrets checks the option two times, so the call tries 2 saves.
        expect(storage.saveAttempts).toBe(4)
        expect(warn).toHaveBeenCalledTimes(1)
        expect(warn.mock.calls[0]).toEqual([KEY_ID_WARNING])
    })

    test('a signature config still fails with the save error and sends no request', async () => {
        const warn = silenceWarnings()
        const storage = readOnly(await signatureStorage())
        const server: FakeServer = {accept: 10, seen: []}

        for (let call = 0; call < 2; call++) {
            const error = await getSecrets(serverOptions(storage, server, {serverPublicKeyId: '10'})).catch(e => e)
            expect(error).toBeInstanceOf(Error)
            expect((error as Error).message).toBe(SAVE_ERROR)
        }
        expect(server.seen).toEqual([])
        expect(storage.saveAttempts).toBe(2)
        expect(warn).not.toHaveBeenCalled()
    })

    test('a writable OIDC config saves the option id, with no warning', async () => {
        const warn = silenceWarnings()
        const storage = inMemoryStorage(oidcConfig())
        const server: FakeServer = {accept: 10, seen: []}

        await getSecrets(oidcOptions(storage, server, {serverPublicKeyId: '10'}))
        expect(server.seen).toEqual([10])
        expect(await storage.getString('serverPublicKeyId')).toBe('10')

        // A later rotation saves the new id, and the option does not undo it.
        server.accept = 12
        await getSecrets(oidcOptions(storage, server, {serverPublicKeyId: '10'}))
        expect(server.seen).toEqual([10, 10, 12])
        expect(await storage.getString('serverPublicKeyId')).toBe('12')
        await getSecrets(oidcOptions(storage, server, {serverPublicKeyId: '10'}))
        expect(server.seen).toEqual([10, 10, 12, 12])
        expect(warn).not.toHaveBeenCalled()
    })

    test('a failed read after a failed rotation save gives the save error', async () => {
        const warn = silenceWarnings()
        const storage = readOnly(inMemoryStorage(oidcConfig()))
        const baseGetString = storage.getString
        storage.getString = async (key: string) => {
            if (key === 'serverPublicKeyId' && storage.saveAttempts > 0) {
                throw new Error(READ_ERROR)
            }
            return baseGetString(key)
        }
        const server: FakeServer = {accept: 12, seen: []}

        const error = await getSecrets(oidcOptions(storage, server)).catch(e => e)
        expect(error).toBeInstanceOf(Error)
        expect((error as Error).message).toBe(SAVE_ERROR)
        expect(server.seen).toEqual([7])
        expect(storage.saveAttempts).toBe(1)
        expect(warn).not.toHaveBeenCalled()
    })

    posixTest('an OIDC config file in a read-only directory uses the option id', async () => {
        const warn = silenceWarnings()
        fs.writeFileSync(configPath, JSON.stringify(oidcConfig(), null, 2), {mode: 0o600})
        fs.chmodSync(tmpDir, 0o555)
        const fileBefore = fs.readFileSync(configPath)
        const storage = localConfigStorage(configPath)
        const server: FakeServer = {accept: 10, seen: []}

        await getSecrets(oidcOptions(storage, server, {serverPublicKeyId: '10'}))
        await getSecrets(oidcOptions(storage, server, {serverPublicKeyId: '10'}))
        expect(server.seen).toEqual([10, 10])
        expect(fs.readFileSync(configPath)).toEqual(fileBefore)
        expect(fs.readdirSync(tmpDir)).toEqual([CONFIG_NAME])

        // One warning. It holds no token, no config value, and no path.
        expect(warn).toHaveBeenCalledTimes(1)
        expect(warn.mock.calls[0]).toEqual([KEY_ID_WARNING])
        const text = String(warn.mock.calls[0][0])
        for (const value of [TOKEN, ...TOKEN.split('.'), CLIENT_ID, APP_KEY, tmpDir, CONFIG_NAME]) {
            expect(text).not.toContain(value)
        }
    })
})
