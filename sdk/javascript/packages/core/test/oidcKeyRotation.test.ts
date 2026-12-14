import * as crypto from 'crypto'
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
    KeeperStorageError,
    KeyValueStorage,
    SecretManagerOptions,
    TransmissionKey,
} from '../'

const enc = new TextEncoder()
const b64url = (text: string) => Buffer.from(text).toString('base64url')

// Fake values only. The token has the JWT shape, so the SDK sends it.
const TOKEN = `${b64url('{"alg":"RS256","typ":"JWT"}')}.${b64url('{"iss":"FAKE-OIDC-TOKEN-WP03"}')}.${b64url('FAKE-SIGNATURE-WP03')}`
const CLIENT_ID = b64url('FAKE-CLIENT-ID-WP03')
const APP_KEY = Buffer.alloc(32, 7).toString('base64')
const FAKE_ONE_TIME_TOKEN = Buffer.alloc(32, 3).toString('base64url')
const CONFIG_NAME = 'ksm-config.json'

const ROTATION_WARNING = 'WARNING: Could not save the new serverPublicKeyId to the configuration. The SDK keeps the new id in memory only.'

// A federated config from Commander: no privateKey and no serverPublicKeyId.
const oidcConfig = (extra: Record<string, string> = {}) => ({
    hostname: 'fake.keepersecurity.com',
    clientId: CLIENT_ID,
    appKey: APP_KEY,
    appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests',
    authType: 'oauth',
    ...extra,
})

// Directory permissions do not apply to root, and chmod works differently on Windows. A skip
// shows in the jest output, so a run as root does not look like a pass.
const canMakeReadOnly =
    process.platform !== 'win32' && (typeof process.getuid !== 'function' || process.getuid() !== 0)
const posixTest = canMakeReadOnly ? test : test.skip

let tmpDir: string
let configPath: string

beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ksm-oidc-rotation-'))
    configPath = path.join(tmpDir, CONFIG_NAME)
})

afterEach(() => {
    jest.restoreAllMocks()
    fs.chmodSync(tmpDir, 0o700)
    fs.rmSync(tmpDir, {recursive: true, force: true})
})

const writeConfig = (config: object) => fs.writeFileSync(configPath, JSON.stringify(config, null, 2), {mode: 0o600})
const makeReadOnly = () => fs.chmodSync(tmpDir, 0o555)
const makeWritable = () => fs.chmodSync(tmpDir, 0o700)
const storedKeyId = () => JSON.parse(fs.readFileSync(configPath, 'utf8')).serverPublicKeyId

// A signature config after the bind: clientId, privateKey, and appKey, with no clientKey.
const writeSignatureConfig = async () => {
    const storage = localConfigStorage(configPath)
    await initializeStorage(storage, FAKE_ONE_TIME_TOKEN, 'fake.keepersecurity.com')
    await storage.saveBytes('appKey', new Uint8Array(32).fill(7))
    await storage.delete('clientKey')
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

describe('OIDC key rotation when the config cannot be saved', () => {
    posixTest('an OIDC config in a read-only directory keeps the new key id in memory', async () => {
        const warn = silenceWarnings()
        writeConfig(oidcConfig())
        makeReadOnly()
        const fileBefore = fs.readFileSync(configPath)
        const modeBefore = fs.statSync(configPath).mode
        const storage = localConfigStorage(configPath)
        const server: FakeServer = {accept: 9, seen: []}

        await getSecrets(oidcOptions(storage, server))
        expect(server.seen).toEqual([7, 9])
        await getSecrets(oidcOptions(storage, server))
        expect(server.seen).toEqual([7, 9, 9])

        // The SDK changed nothing on disk, and the storage itself holds no id.
        expect(fs.readFileSync(configPath)).toEqual(fileBefore)
        expect(fs.statSync(configPath).mode).toBe(modeBefore)
        expect(fs.readdirSync(tmpDir)).toEqual([CONFIG_NAME])
        expect(await storage.getString('serverPublicKeyId')).toBeUndefined()

        // One warning. It holds no token, no config value, and no path.
        expect(warn).toHaveBeenCalledTimes(1)
        expect(warn.mock.calls[0]).toEqual([ROTATION_WARNING])
        const text = String(warn.mock.calls[0][0])
        for (const value of [TOKEN, ...TOKEN.split('.'), CLIENT_ID, APP_KEY, tmpDir, CONFIG_NAME]) {
            expect(text).not.toContain(value)
        }
    })

    posixTest('a signature config in a read-only directory still fails with KeeperStorageError on every call', async () => {
        const warn = silenceWarnings()
        await writeSignatureConfig()
        makeReadOnly()
        const fileBefore = fs.readFileSync(configPath)
        const storage = localConfigStorage(configPath)
        const server: FakeServer = {accept: 9, seen: []}

        for (let call = 0; call < 2; call++) {
            const error = await getSecrets(serverOptions(storage, server)).catch(e => e)
            expect(error).toBeInstanceOf(KeeperStorageError)
            expect((error as KeeperStorageError).code).toBe('EACCES')
        }
        // Each call starts at the default key id again, because a signature config keeps no memory value.
        expect(server.seen).toEqual([7, 7])
        expect(warn).not.toHaveBeenCalled()
        expect(fs.readFileSync(configPath)).toEqual(fileBefore)
    })

    test('an OIDC config in a writable directory saves the new key id, with no warning', async () => {
        const warn = silenceWarnings()
        writeConfig(oidcConfig())
        const server: FakeServer = {accept: 9, seen: []}

        await getSecrets(oidcOptions(localConfigStorage(configPath), server))
        expect(server.seen).toEqual([7, 9])
        expect(storedKeyId()).toBe('9')

        // A new storage reads the saved id, so it needs no rotation.
        await getSecrets(oidcOptions(localConfigStorage(configPath), server))
        expect(server.seen).toEqual([7, 9, 9])
        expect(warn).not.toHaveBeenCalled()
    })

    posixTest('a key id that is stored after the failed save wins over the memory value', async () => {
        silenceWarnings()
        writeConfig(oidcConfig())
        makeReadOnly()
        const storage = localConfigStorage(configPath)
        const server: FakeServer = {accept: 9, seen: []}
        await getSecrets(oidcOptions(storage, server))
        expect(server.seen).toEqual([7, 9])

        // The storage has no stored id, so the serverPublicKeyId option saves 8.
        makeWritable()
        server.accept = 8
        await getSecrets(oidcOptions(storage, server, {serverPublicKeyId: '8'}))
        expect(server.seen).toEqual([7, 9, 8])
        expect(storedKeyId()).toBe('8')
    })

    posixTest('a successful save of the new key id removes the memory value', async () => {
        silenceWarnings()
        writeConfig(oidcConfig({serverPublicKeyId: '7'}))
        makeReadOnly()
        const storage = localConfigStorage(configPath)
        const server: FakeServer = {accept: 9, seen: []}
        await getSecrets(oidcOptions(storage, server))
        expect(server.seen).toEqual([7, 9])

        // The server asks for key 7 again, and the save of 7 works. The stored id is then 7, as
        // before the failed save. The memory value must not apply after this save.
        makeWritable()
        server.accept = 7
        await getSecrets(oidcOptions(storage, server))
        expect(server.seen).toEqual([7, 9, 9, 7])
        await getSecrets(oidcOptions(storage, server))
        expect(server.seen).toEqual([7, 9, 9, 7, 7])
        expect(storedKeyId()).toBe('7')
    })

    posixTest('a pinned custom server key uses its own key id, not the memory value', async () => {
        silenceWarnings()
        // The stored id 7 is also the id that the failed save left in storage. So only the branch
        // order keeps the memory value away from the custom key.
        writeConfig(oidcConfig({serverPublicKeyId: '7'}))
        makeReadOnly()
        const storage = localConfigStorage(configPath)
        const server: FakeServer = {accept: 9, seen: []}
        await getSecrets(oidcOptions(storage, server))
        expect(server.seen).toEqual([7, 9])

        makeWritable()
        const customKey = crypto.createECDH('prime256v1')
        customKey.generateKeys()
        const publicEncrypt = jest.spyOn(platform, 'publicEncrypt')
        server.accept = 7
        await getSecrets(oidcOptions(storage, server, {
            serverPublicKey: customKey.getPublicKey().toString('base64url'),
            serverPublicKeyId: '7',
        }))
        expect(server.seen).toEqual([7, 9, 7])
        expect(publicEncrypt).toHaveBeenCalledTimes(1)
        expect(Buffer.from(publicEncrypt.mock.calls[0][1] as Uint8Array)).toEqual(customKey.getPublicKey())
    })

    posixTest('the warning shows once for each storage', async () => {
        const warn = silenceWarnings()
        writeConfig(oidcConfig())
        makeReadOnly()
        const storage = localConfigStorage(configPath)
        const server: FakeServer = {accept: 9, seen: []}
        await getSecrets(oidcOptions(storage, server))

        // A second rotation on the same storage also fails to save, with no second warning.
        server.accept = 10
        await getSecrets(oidcOptions(storage, server))
        expect(server.seen).toEqual([7, 9, 9, 10])
        expect(warn).toHaveBeenCalledTimes(1)

        // A new storage for the same config does not see the memory value. It makes one extra
        // request and shows its own warning.
        await getSecrets(oidcOptions(localConfigStorage(configPath), server))
        expect(server.seen).toEqual([7, 9, 9, 10, 7, 10])
        expect(warn).toHaveBeenCalledTimes(2)
    })

    posixTest('two concurrent calls on one storage in a read-only directory both resolve', async () => {
        const warn = silenceWarnings()
        writeConfig(oidcConfig())
        makeReadOnly()
        const storage = localConfigStorage(configPath)
        const server: FakeServer = {accept: 9, seen: []}

        await Promise.all([getSecrets(oidcOptions(storage, server)), getSecrets(oidcOptions(storage, server))])
        // Each call ends with key 9. The second call can start before or after the rotation.
        expect(server.seen.filter(id => id === 9)).toHaveLength(2)
        expect(server.seen.every(id => id === 7 || id === 9)).toBe(true)
        expect(server.seen.length).toBeLessThanOrEqual(4)
        expect(warn).toHaveBeenCalledTimes(1)
        expect(fs.readdirSync(tmpDir)).toEqual([CONFIG_NAME])
    })

    posixTest('the rotation warning shows also after the appOwnerPublicKey warning', async () => {
        const warn = silenceWarnings()
        const {appOwnerPublicKey, ...noOwnerKey} = oidcConfig()
        writeConfig(noOwnerKey)
        makeReadOnly()
        const storage = localConfigStorage(configPath)
        const server: FakeServer = {accept: 9, seen: []}
        await getSecrets(oidcOptions(storage, server))
        await getSecrets(oidcOptions(storage, server))
        expect(server.seen).toEqual([7, 9, 9])
        expect(warn.mock.calls.filter(call => call[0] === ROTATION_WARNING)).toHaveLength(1)
    })

    test('a custom storage that returns a number id and throws a plain Error on save keeps the new id', async () => {
        silenceWarnings()
        const base = inMemoryStorage(oidcConfig())
        const storage: KeyValueStorage = {
            ...base,
            // A custom storage can return the id as a number. The SDK compares it as the string '7'.
            getString: async (key: string) => (key === 'serverPublicKeyId' ? 7 as unknown as string : base.getString(key)),
            saveString: async (key: string, value: string) => {
                if (key === 'serverPublicKeyId') {
                    throw new Error('FAKE read-only custom storage')
                }
                return base.saveString(key, value)
            },
        }
        const server: FakeServer = {accept: 9, seen: []}
        await getSecrets(oidcOptions(storage, server))
        await getSecrets(oidcOptions(storage, server))
        expect(server.seen).toEqual([7, 9, 9])
    })
})
