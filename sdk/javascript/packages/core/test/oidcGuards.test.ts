import {createECDH} from 'crypto'
import {
    completeTransaction,
    createFolder,
    createSecret,
    createSecret2,
    deleteFolder,
    deleteSecret,
    getFolders,
    getSecrets,
    getSecrets2,
    initializeStorage,
    inMemoryStorage,
    platform,
    updateFolder,
    updateSecret,
    updateSecret2,
    uploadFile,
    KeeperError,
    KeeperFolder,
    KeeperHttpResponse,
    KeeperRecord,
    KeyValueStorage,
    SecretManagerOptions,
} from '../'
import {EncryptedPayload, TransmissionKey} from '../src/platform'

const enc = new TextEncoder()

// Fake JWT. It is never sent anywhere: every transport in this file is a local stub.
const TOKEN =
    'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoicmVwbzpleGFtcGxlOnRlc3QifQ.c2lnbmF0dXJlLXBhcnQ'
const BEARER_PREFIX = 'EncryptedBearer '

// Fake one-time token, the same fixture that test/throttle.test.ts uses for a config that signs.
const FAKE_OTT = 'YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c'

const RECORD_UID = 'UmVjb3JkVWlkRm9yVGVzdA'
const FOLDER_UID = 'Rm9sZGVyVWlkRm9yVGVzdA'
const SUBFOLDER_UID = 'U3ViRm9sZGVyVWlkVGVzdA'
const FILE_UID_1 = 'RmlsZVVpZE9uZUZvclRlc3Q'
const FILE_UID_2 = 'RmlsZVVpZFR3b0ZvclRlc3Q'

// A real P-256 point, so the upload builder can encrypt to it when its guard is missing.
const ownerKey = createECDH('prime256v1')
ownerKey.generateKeys()
const OWNER_PUBLIC_KEY = platform.bytesToBase64(ownerKey.getPublicKey())

const MISSING_CLIENT_ID = 'The OIDC configuration is missing clientId'
const MISSING_APP_KEY = 'The OIDC configuration is missing appKey'

type Counted = { storage: KeyValueStorage; writes: string[] }

// Counts every config write. Reads go to the wrapped in-memory storage.
const countWrites = (inner: KeyValueStorage): Counted => {
    const writes: string[] = []
    const storage: KeyValueStorage = {
        getString: key => inner.getString(key),
        getBytes: key => inner.getBytes(key),
        saveString: async (key, value) => {
            writes.push(`saveString ${key}`)
            return inner.saveString(key, value)
        },
        saveBytes: async (key, value) => {
            writes.push(`saveBytes ${key}`)
            return inner.saveBytes(key, value)
        },
        delete: async key => {
            writes.push(`delete ${key}`)
            return inner.delete(key)
        },
        getObject: async <T>(key: string): Promise<T | undefined> => undefined,
        saveObject: async <T>(key: string, _value: T): Promise<void> => {
            writes.push(`saveObject ${key}`)
        },
    }
    return {storage, writes}
}

const oidcStorage = (overrides: Record<string, string | undefined> = {}): Counted => {
    const config: Record<string, string | undefined> = {
        hostname: 'fake.keepersecurity.com',
        clientId: 'ZmFrZS1jbGllbnQtaWQ',
        appKey: platform.bytesToBase64(new Uint8Array(32).fill(7)),
        appOwnerPublicKey: OWNER_PUBLIC_KEY,
        authType: 'oauth',
        ...overrides,
    }
    for (const key of Object.keys(config)) {
        if (config[key] === undefined) delete config[key]
    }
    return countWrites(inMemoryStorage(config))
}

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

const recordingOptions = (storage: KeyValueStorage, seen: Seen[], extra: Partial<SecretManagerOptions> = {}): SecretManagerOptions => ({
    storage,
    oidcToken: TOKEN,
    throttleSleep: async () => {},
    queryFunction: async (_url, tk, payload) => {
        seen.push({tk, payload})
        return okResponse(tk)
    },
    ...extra,
})

const makeRecord = (): KeeperRecord => ({
    recordUid: RECORD_UID,
    data: {
        title: 'Test record',
        type: 'login',
        fields: [
            {type: 'login', value: ['user']},
            {type: 'fileRef', value: [FILE_UID_1, FILE_UID_2]},
        ],
    },
    revision: 3,
})

const folderList = (): KeeperFolder[] => [
    {folderUid: FOLDER_UID, name: 'Shared', data: {name: 'Shared'}, useGcm: false},
    {folderUid: SUBFOLDER_UID, parentUid: FOLDER_UID, name: 'Sub', data: {name: 'Sub', color: 'blue'}, useGcm: false},
]

// Fills the key cache, so the builders that read cached keys can run without a folder read.
const warmKeyCache = async () => {
    for (const uid of [RECORD_UID, FOLDER_UID, SUBFOLDER_UID]) {
        await platform.importKey(uid, platform.getRandomBytes(32))
    }
}

type Call = {
    name: string
    // The record object that the call gets, if any. The test checks that it does not change.
    record?: () => KeeperRecord
    run: (options: SecretManagerOptions, record?: KeeperRecord) => Promise<unknown>
}

const calls: Call[] = [
    {name: 'getSecrets', run: o => getSecrets(o)},
    {name: 'getSecrets2', run: o => getSecrets2(o, {recordsFilter: [RECORD_UID]})},
    {name: 'getFolders', run: o => getFolders(o)},
    {name: 'getFolders with NSF', run: o => getFolders(o, true)},
    {name: 'updateSecret', record: makeRecord, run: (o, r) => updateSecret(o, r!)},
    {name: 'updateSecret with links2Remove', record: makeRecord, run: (o, r) => updateSecret(o, r!, undefined, [FILE_UID_1, FILE_UID_2])},
    {name: 'updateSecret2 with links2Remove', record: makeRecord, run: (o, r) => updateSecret2(o, r!, {links2Remove: [FILE_UID_1]})},
    {name: 'completeTransaction', run: o => completeTransaction(o, RECORD_UID)},
    {name: 'completeTransaction rollback', run: o => completeTransaction(o, RECORD_UID, true)},
    {name: 'deleteSecret', run: o => deleteSecret(o, [RECORD_UID])},
    {name: 'deleteFolder with an empty list', run: o => deleteFolder(o, [])},
    {name: 'deleteFolder with a uid', run: o => deleteFolder(o, [SUBFOLDER_UID])},
    {name: 'createSecret', run: o => createSecret(o, FOLDER_UID, {title: 'x', type: 'login', fields: []})},
    {name: 'createSecret2', run: o => createSecret2(o, {folderUid: FOLDER_UID, subFolderUid: SUBFOLDER_UID}, {title: 'x', type: 'login', fields: []})},
    {name: 'createFolder', run: o => createFolder(o, {folderUid: FOLDER_UID}, 'New folder')},
    {name: 'updateFolder', run: o => updateFolder(o, SUBFOLDER_UID, 'Renamed')},
    {name: 'updateFolder with a folder list', run: o => updateFolder(o, SUBFOLDER_UID, 'Renamed', folderList())},
    {
        name: 'uploadFile',
        record: makeRecord,
        run: (o, r) => uploadFile(o, r!, {name: 'a.txt', title: 'a', type: 'text/plain', data: enc.encode('file content')}),
    },
]

const brokenConfigs: { name: string; overrides: Record<string, string | undefined>; message: string }[] = [
    {name: 'no clientId', overrides: {clientId: undefined}, message: MISSING_CLIENT_ID},
    {name: 'no appKey', overrides: {appKey: undefined}, message: MISSING_APP_KEY},
]

const caught = async (promise: Promise<unknown>): Promise<unknown> => {
    try {
        await promise
    } catch (e) {
        return e
    }
    throw new Error('The call did not throw')
}

let savedEnv: { token?: string; file?: string }
let postSpy: jest.SpyInstance
beforeEach(() => {
    savedEnv = {token: process.env.KSM_OIDC_TOKEN, file: process.env.KSM_OIDC_TOKEN_FILE}
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
    platform.cleanKeyCache()
    // deleteFolder sends through platform.post. No test in this file may reach it.
    postSpy = jest.spyOn(platform, 'post').mockImplementation(() => {
        throw new Error('platform.post must not run in this test')
    })
})
afterEach(() => {
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
    if (savedEnv.token !== undefined) process.env.KSM_OIDC_TOKEN = savedEnv.token
    if (savedEnv.file !== undefined) process.env.KSM_OIDC_TOKEN_FILE = savedEnv.file
    platform.cleanKeyCache()
    jest.restoreAllMocks()
})

describe.each(brokenConfigs)('an OIDC config with $name', ({overrides, message}) => {
    describe.each([
        {cache: 'an empty key cache', warm: false},
        {cache: 'a filled key cache', warm: true},
    ])('and $cache', ({warm}) => {
        test.each(calls)('$name fails first, with no request, no write and no record change', async call => {
            const {storage, writes} = oidcStorage(overrides)
            if (warm) {
                await warmKeyCache()
            }
            const seen: Seen[] = []
            const record = call.record?.()
            const before = record ? JSON.parse(JSON.stringify(record)) : undefined

            const error = await caught(call.run(recordingOptions(storage, seen), record))

            expect(error).toBeInstanceOf(KeeperError)
            expect((error as KeeperError).message).toBe(message)
            expect(seen).toHaveLength(0)
            expect(postSpy).not.toHaveBeenCalled()
            expect(writes).toEqual([])
            if (record) {
                expect(record).toEqual(before)
            }
        })
    })
})

describe('server key options on an OIDC config with no appKey', () => {
    const keyOptions: { name: string; extra: Partial<SecretManagerOptions> }[] = [
        {name: 'serverPublicKeyId', extra: {serverPublicKeyId: '10'}},
        {
            name: 'serverPublicKey and serverPublicKeyId',
            extra: {
                serverPublicKey: 'BK_YEAUHu6SPGh8kYFohu4fYsc0tyEMLLDcZ_JwrKSkVa8Mii7HpqS3gbLUkJwq4i5b3HZ_jPLHZkbTn1y2AkYg',
                serverPublicKeyId: '20',
            },
        },
    ]

    test.each(keyOptions)('getSecrets with $name writes nothing', async ({extra}) => {
        const {storage, writes} = oidcStorage({appKey: undefined})
        const seen: Seen[] = []

        const error = await caught(getSecrets(recordingOptions(storage, seen, extra)))

        expect(error).toBeInstanceOf(KeeperError)
        expect((error as KeeperError).message).toBe(MISSING_APP_KEY)
        expect(writes).toEqual([])
        expect(seen).toHaveLength(0)
        expect(await storage.getString('serverPublicKeyId')).toBeUndefined()
        expect(await storage.getString('serverPublicKey')).toBeUndefined()
    })

    test.each(keyOptions)('deleteSecret with $name writes nothing', async ({extra}) => {
        const {storage, writes} = oidcStorage({appKey: undefined})
        const seen: Seen[] = []

        const error = await caught(deleteSecret(recordingOptions(storage, seen, extra), [RECORD_UID]))

        expect(error).toBeInstanceOf(KeeperError)
        expect((error as KeeperError).message).toBe(MISSING_APP_KEY)
        expect(writes).toEqual([])
        expect(seen).toHaveLength(0)
        expect(await storage.getString('serverPublicKeyId')).toBeUndefined()
    })
})

describe('configs that the OIDC check must not change', () => {
    const signingStorageWithoutClientId = async (): Promise<KeyValueStorage> => {
        const storage = inMemoryStorage({})
        await initializeStorage(storage, FAKE_OTT, 'fake.keepersecurity.com')
        await storage.delete('clientId')
        return storage
    }

    test.each([
        {name: 'deleteSecret', run: (o: SecretManagerOptions) => deleteSecret(o, [RECORD_UID])},
        {name: 'completeTransaction', run: (o: SecretManagerOptions) => completeTransaction(o, RECORD_UID)},
    ])('a signing config with no clientId still gets the plain error from $name', async ({run}) => {
        const storage = await signingStorageWithoutClientId()
        const seen: Seen[] = []

        const error = await caught(run({
            storage,
            queryFunction: async (_url, tk, payload) => {
                seen.push({tk, payload})
                return okResponse(tk)
            },
        }))

        expect(error).toBeInstanceOf(Error)
        expect(error).not.toBeInstanceOf(KeeperError)
        expect((error as Error).message).toBe('Client Id is missing from the configuration')
        expect(seen).toHaveLength(0)
    })

    test('a valid OIDC config still sends one delete request with EncryptedBearer', async () => {
        const {storage, writes} = oidcStorage()
        const seen: Seen[] = []

        await deleteSecret(recordingOptions(storage, seen), [RECORD_UID])

        expect(seen).toHaveLength(1)
        expect(await decryptBearer(seen[0].payload, seen[0].tk)).toBe(TOKEN)
        const body = JSON.parse(platform.bytesToString(await platform.decryptWithKey(seen[0].payload.payload, seen[0].tk.key)))
        expect(body.recordUids).toEqual([RECORD_UID])
        expect(writes).toEqual([])
        expect(postSpy).not.toHaveBeenCalled()
    })
})
