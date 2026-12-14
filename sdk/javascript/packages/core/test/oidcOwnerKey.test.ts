import {
    createFolder,
    createSecret,
    getSecrets,
    initializeStorage,
    inMemoryStorage,
    platform,
    uploadFile,
    KeeperError,
    KeeperHttpResponse,
    SecretManagerOptions,
} from '../'
import {TransmissionKey} from '../src/platform'

const enc = new TextEncoder()

// Fake JWT and fake one-time token. No request leaves the test.
const JWT_HEAD_AND_CLAIMS =
    'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoicmVwbzpleGFtcGxlOnRlc3QifQ'
const JWT_SIGNATURE_PART = 'c2lnbmF0dXJlLXNlZ21lbnQtdGhhdC1tdXN0LW5ldmVyLWJlLWxvZ2dlZA'
const TOKEN = `${JWT_HEAD_AND_CLAIMS}.${JWT_SIGNATURE_PART}`
const FAKE_ONE_TIME_TOKEN = 'YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c'

const OWNER_KEY_WARNING = 'WARNING: The OIDC configuration has no appOwnerPublicKey. Reads work, but creating records in classic shared folders and uploading files will fail.'
const OIDC_OWNER_KEY_ERROR = 'The OIDC configuration has no appOwnerPublicKey. The SDK needs it to create a record in a classic shared folder or to upload a file.'
const SIGNING_OWNER_KEY_ERROR = 'Application owner public key is missing from the configuration'

const NSF_UID = 'AQEBAQEBAQEBAQEBAQEBAQ'
const NSF_RECORD_UID = 'AgICAgICAgICAgICAgICAg'
const SHARED_UID = 'AwMDAwMDAwMDAwMDAwMDAw'
const CLASSIC_RECORD_UID = 'BQUFBQUFBQUFBQUFBQUFBQ'

const appKey = new Uint8Array(32).fill(2)
const nsfFolderKey = new Uint8Array(32).fill(3)
const sharedFolderKey = new Uint8Array(32).fill(4)
const nsfRecordKey = new Uint8Array(32).fill(6)
const classicRecordKey = new Uint8Array(32).fill(7)

const b64 = (data: Uint8Array): string => platform.bytesToBase64(data)
const pathOf = (url: string): string => url.substring(url.lastIndexOf('/') + 1)

// A federated config has an app key and no private key. By default it has no owner public key.
const oidcStorage = (overrides: Record<string, string | undefined> = {}) => {
    const config: Record<string, string | undefined> = {
        hostname: 'fake.keepersecurity.com',
        clientId: 'ZmFrZS1jbGllbnQtaWQ',
        appKey: b64(appKey),
        authType: 'oauth',
        ...overrides,
    }
    for (const key of Object.keys(config)) {
        if (config[key] === undefined) delete config[key]
    }
    return inMemoryStorage(config)
}

// A config that signs: initializeStorage makes the private key, and the app key is already bound.
const signingStorage = async () => {
    const storage = inMemoryStorage({})
    await initializeStorage(storage, FAKE_ONE_TIME_TOKEN, 'fake.keepersecurity.com')
    await storage.saveBytes('appKey', appKey)
    return storage
}

// One NSF folder (the entry with folder data) and one classic shared folder, each with one record.
const secretFolders = async () => [
    {
        folderUid: NSF_UID,
        folderKey: b64(await platform.encryptWithKey(nsfFolderKey, appKey)),
        data: b64(await platform.encryptWithKey(enc.encode(JSON.stringify({name: 'Drive'})), nsfFolderKey)),
        records: [{
            recordUid: NSF_RECORD_UID,
            recordKey: b64(await platform.encryptWithKey(nsfRecordKey, nsfFolderKey)),
            data: b64(await platform.encryptWithKey(enc.encode(JSON.stringify({title: 'Drive record', type: 'login', fields: []})), nsfRecordKey)),
            revision: 1
        }]
    },
    {
        folderUid: SHARED_UID,
        folderKey: b64(await platform.encryptWithKey(sharedFolderKey, appKey)),
        records: [{
            recordUid: CLASSIC_RECORD_UID,
            recordKey: b64(await platform.encryptWithKey(classicRecordKey, sharedFolderKey)),
            data: b64(await platform.encryptWithKey(enc.encode(JSON.stringify({title: 'Classic record', type: 'login', fields: []})), classicRecordKey)),
            revision: 1
        }]
    }
]

const encryptedReply = async (tk: TransmissionKey, body: object): Promise<KeeperHttpResponse> => ({
    statusCode: 200,
    data: await platform.encryptWithKey(enc.encode(JSON.stringify(body)), tk.key),
    headers: [],
})

// Records the path of every request. get_secret returns the folders; every other path gets {}.
const fakeServer = (storage: ReturnType<typeof inMemoryStorage>, paths: string[], extra: Partial<SecretManagerOptions> = {}): SecretManagerOptions => ({
    storage,
    throttleSleep: async () => {},
    queryFunction: async (url, tk) => {
        const path = pathOf(url)
        paths.push(path)
        if (path === 'get_secret') {
            return encryptedReply(tk, {folders: await secretFolders(), records: [], expiresOn: 0, warnings: []})
        }
        return encryptedReply(tk, {})
    },
    ...extra,
})

const newRecord = {title: 'New record', type: 'login', fields: []}
const newFile = {name: 'a.txt', title: 'a.txt', type: 'text/plain', data: enc.encode('file content')}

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

describe('OIDC owner key warning', () => {
    test('warns once for each storage that has no owner key', async () => {
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => {})
        const paths: string[] = []

        const first = fakeServer(oidcStorage(), paths, {oidcToken: TOKEN})
        await getSecrets(first)
        await getSecrets(first)
        expect(paths).toEqual(['get_secret', 'get_secret'])
        expect(warn).toHaveBeenCalledTimes(1)
        expect(warn).toHaveBeenNthCalledWith(1, OWNER_KEY_WARNING)

        await getSecrets(fakeServer(oidcStorage(), paths, {oidcToken: TOKEN}))
        expect(warn).toHaveBeenCalledTimes(2)
        expect(warn).toHaveBeenNthCalledWith(2, OWNER_KEY_WARNING)

        const logged = JSON.stringify(warn.mock.calls)
        expect(logged).not.toContain(TOKEN)
        expect(logged).not.toContain(JWT_SIGNATURE_PART)
    })

    test('does not warn when the storage has an owner key', async () => {
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => {})
        const paths: string[] = []
        const options = fakeServer(oidcStorage({appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests'}), paths, {oidcToken: TOKEN})

        await getSecrets(options)
        await getSecrets(options)

        expect(paths).toEqual(['get_secret', 'get_secret'])
        expect(warn).not.toHaveBeenCalled()
    })
})

describe('OIDC owner key error', () => {
    beforeEach(() => {
        jest.spyOn(console, 'warn').mockImplementation(() => {})
    })

    test('createSecret in a classic shared folder throws a KeeperError and sends no create_secret', async () => {
        const paths: string[] = []
        const options = fakeServer(oidcStorage(), paths, {oidcToken: TOKEN})

        const error = await createSecret(options, SHARED_UID, newRecord).catch(e => e)

        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(OIDC_OWNER_KEY_ERROR)
        expect(error.message).not.toContain(TOKEN)
        expect(paths).not.toContain('create_secret')
        expect(paths).toEqual(['get_secret'])
    })

    test('uploadFile throws a KeeperError, sends no add_file, and uploads nothing', async () => {
        const paths: string[] = []
        const options = fakeServer(oidcStorage(), paths, {oidcToken: TOKEN})
        const fileUpload = jest.spyOn(platform, 'fileUpload')
        const {records} = await getSecrets(options)
        const ownerRecord = records.find(r => r.recordUid === CLASSIC_RECORD_UID)!
        const fieldsBefore = JSON.stringify(ownerRecord.data.fields)
        paths.length = 0

        const error = await uploadFile(options, ownerRecord, newFile).catch(e => e)

        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(OIDC_OWNER_KEY_ERROR)
        expect(paths).toEqual([])
        expect(fileUpload).not.toHaveBeenCalled()
        expect(JSON.stringify(ownerRecord.data.fields)).toBe(fieldsBefore)
    })

    test('createSecret in an NSF folder needs no owner key', async () => {
        const paths: string[] = []
        const options = fakeServer(oidcStorage(), paths, {oidcToken: TOKEN})

        const recordUid = await createSecret(options, NSF_UID, newRecord)

        expect(typeof recordUid).toBe('string')
        expect(paths).toEqual(['get_secret', 'create_secret'])
    })

    test('createFolder needs no owner key', async () => {
        const paths: string[] = []
        const options = fakeServer(oidcStorage(), paths, {oidcToken: TOKEN})
        await getSecrets(options)
        paths.length = 0

        const folderUid = await createFolder(options, {folderUid: SHARED_UID}, 'Child')

        expect(typeof folderUid).toBe('string')
        expect(paths).toEqual(['create_folder'])
    })

    test('a config that signs keeps the old plain Error for a missing owner key', async () => {
        const paths: string[] = []
        const options = fakeServer(await signingStorage(), paths)

        const error = await createSecret(options, SHARED_UID, newRecord).catch(e => e)

        expect(error).not.toBeInstanceOf(KeeperError)
        expect(error.name).toBe('Error')
        expect(error.message).toBe(SIGNING_OWNER_KEY_ERROR)
        expect(paths).toEqual(['get_secret'])
    })

    test('uploadFile on a config that signs keeps the old plain Error', async () => {
        const paths: string[] = []
        const options = fakeServer(await signingStorage(), paths)
        const fileUpload = jest.spyOn(platform, 'fileUpload')
        const {records} = await getSecrets(options)
        const ownerRecord = records.find(r => r.recordUid === CLASSIC_RECORD_UID)!
        paths.length = 0

        const error = await uploadFile(options, ownerRecord, newFile).catch(e => e)

        expect(error).not.toBeInstanceOf(KeeperError)
        expect(error.name).toBe('Error')
        expect(error.message).toBe(SIGNING_OWNER_KEY_ERROR)
        expect(paths).toEqual([])
        expect(fileUpload).not.toHaveBeenCalled()
    })
})
