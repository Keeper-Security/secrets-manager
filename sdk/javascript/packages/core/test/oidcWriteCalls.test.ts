// Every call that sends a request, with a valid OIDC config. Each request must carry the token as
// EncryptedBearer under its own transmission key, with no signature and no publicKey.

import {EventEmitter} from 'events'
import * as https from 'https'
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
    inMemoryStorage,
    KeeperHttpResponse,
    KeeperRecord,
    platform,
    SecretManagerOptions,
    updateFolder,
    updateSecret,
    updateSecret2,
    UpdateTransactionType,
    uploadFile,
} from '../'
import {EncryptedPayload, TransmissionKey} from '../src/platform'

const enc = new TextEncoder()

// Fake JWT, three base64url parts.
const TOKEN =
    'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoicmVwbzpleGFtcGxlOnRlc3QifQ' +
    '.c2lnbmF0dXJlLXNlZ21lbnQtdGhhdC1tdXN0LW5ldmVyLWJlLWxvZ2dlZA'
const BEARER_PREFIX = 'EncryptedBearer '
const CLIENT_ID = 'ZmFrZS1jbGllbnQtaWQ'

// Canonical UIDs: 22 base64url characters, 16 bytes.
const SHARED_UID = 'AwMDAwMDAwMDAwMDAwMDAw'
const SUBFOLDER_UID = 'BAQEBAQEBAQEBAQEBAQEBA'
const RECORD_UID = 'BQUFBQUFBQUFBQUFBQUFBQ'

const appKey = new Uint8Array(32).fill(7)
const sharedFolderKey = new Uint8Array(32).fill(4)
const subfolderKey = new Uint8Array(32).fill(5)
const recordKey = new Uint8Array(32).fill(6)

const UPLOAD_URL = 'https://upload.fake.keepersecurity.com/'
const UPLOAD_PARAMETERS = {key: 'upload-key', policy: 'upload-policy'}

const b64 = (data: Uint8Array): string => platform.bytesToBase64(data)
const pathOf = (url: string): string => url.substring(url.lastIndexOf('/') + 1)

let ownerPublicKey: string

beforeAll(async () => {
    const ownerStorage = inMemoryStorage({})
    await platform.generatePrivateKey('owner', ownerStorage)
    ownerPublicKey = b64(await platform.exportPublicKey('owner', ownerStorage))
})

// A federated config has an app key, an owner public key, and no private key.
const oidcStorage = () => inMemoryStorage({
    hostname: 'fake.keepersecurity.com',
    clientId: CLIENT_ID,
    appKey: b64(appKey),
    appOwnerPublicKey: ownerPublicKey,
    authType: 'oauth',
})

// get_secret lists one classic shared folder with one record. get_folders lists the shared
// folder and one CBC subfolder.
const serverReply = async (path: string, body: any): Promise<object> => {
    switch (path) {
        case 'get_secret':
            return {
                folders: [{
                    folderUid: SHARED_UID,
                    folderKey: b64(await platform.encryptWithKey(sharedFolderKey, appKey)),
                    records: [{
                        recordUid: RECORD_UID,
                        recordKey: b64(await platform.encryptWithKey(recordKey, sharedFolderKey)),
                        data: b64(await platform.encryptWithKey(enc.encode(JSON.stringify({title: 'Record', type: 'login', fields: []})), recordKey)),
                        revision: 1
                    }]
                }],
                records: [], expiresOn: 0, warnings: []
            }
        case 'get_folders':
            return {
                folders: [
                    {
                        folderUid: SHARED_UID,
                        folderKey: b64(await platform.encryptWithKey(sharedFolderKey, appKey)),
                        data: b64(await platform.encryptWithKey(enc.encode(JSON.stringify({name: 'Shared Folder'})), sharedFolderKey, true))
                    },
                    {
                        folderUid: SUBFOLDER_UID,
                        folderKey: b64(await platform.encryptWithKey(subfolderKey, sharedFolderKey, true)),
                        data: b64(await platform.encryptWithKey(enc.encode(JSON.stringify({name: 'Subfolder'})), subfolderKey, true)),
                        parent: SHARED_UID
                    }
                ],
                records: [], expiresOn: 0, warnings: []
            }
        case 'delete_secret':
            return {records: body.recordUids.map((recordUid: string) => ({recordUid, responseCode: 'ok', errorMessage: ''})), folders: []}
        case 'delete_folder':
            return {records: [], folders: body.folderUids.map((folderUid: string) => ({folderUid, responseCode: 'ok', errorMessage: ''}))}
        case 'add_file':
            return {url: UPLOAD_URL, parameters: JSON.stringify(UPLOAD_PARAMETERS), successStatusCode: 204}
        default:
            return {}
    }
}

type Seen = { path: string; tk: TransmissionKey; payload: EncryptedPayload; body: any }

const decryptBody = async (data: Uint8Array, key: Uint8Array): Promise<any> =>
    JSON.parse(platform.bytesToString(await platform.decryptWithKey(data, key)))

const decryptBearer = async (authorization: string | undefined, key: Uint8Array): Promise<string> => {
    expect(authorization).toBeDefined()
    expect(authorization!.startsWith(BEARER_PREFIX)).toBe(true)
    const cipher = platform.base64ToBytes(authorization!.slice(BEARER_PREFIX.length))
    return platform.bytesToString(await platform.decryptWithKey(cipher, key))
}

// Records every request the SDK hands to the transport and answers as the server does.
const recordingOptions = (seen: Seen[]): SecretManagerOptions => ({
    storage: oidcStorage(),
    oidcToken: TOKEN,
    throttleSleep: async () => {},
    queryFunction: async (url, tk, payload): Promise<KeeperHttpResponse> => {
        const path = pathOf(url)
        const body = await decryptBody(payload.payload, tk.key)
        seen.push({path, tk, payload, body})
        const reply = await serverReply(path, body)
        return {statusCode: 200, headers: [], data: await platform.encryptWithKey(enc.encode(JSON.stringify(reply)), tk.key)}
    },
})

const expectOidcRequests = async (seen: Seen[], paths: string[]): Promise<void> => {
    expect(seen.map(r => r.path)).toEqual(paths)
    for (const r of seen) {
        expect(await decryptBearer(r.payload.authorization, r.tk.key)).toBe(TOKEN)
        expect(r.payload.authorization).not.toContain(TOKEN)
        expect(r.payload.signature.length).toBe(0)
        expect(r.body.clientId).toBe(CLIENT_ID)
        expect(r.body).not.toHaveProperty('publicKey')
    }
}

const loadRecord = async (options: SecretManagerOptions): Promise<KeeperRecord> => {
    const secrets = await getSecrets(options)
    expect(secrets.records.map(r => r.recordUid)).toEqual([RECORD_UID])
    return secrets.records[0]
}

let savedEnv: { token?: string; file?: string }
beforeEach(() => {
    savedEnv = {token: process.env.KSM_OIDC_TOKEN, file: process.env.KSM_OIDC_TOKEN_FILE}
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
    platform.cleanKeyCache()
})
afterEach(() => {
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
    if (savedEnv.token !== undefined) process.env.KSM_OIDC_TOKEN = savedEnv.token
    if (savedEnv.file !== undefined) process.env.KSM_OIDC_TOKEN_FILE = savedEnv.file
    jest.restoreAllMocks()
})

describe('OIDC read calls', () => {
    test('getSecrets', async () => {
        const seen: Seen[] = []
        await loadRecord(recordingOptions(seen))
        await expectOidcRequests(seen, ['get_secret'])
    })

    test('getSecrets2 with a records filter', async () => {
        const seen: Seen[] = []
        const secrets = await getSecrets2(recordingOptions(seen), {recordsFilter: [RECORD_UID]})
        expect(secrets.records).toHaveLength(1)
        await expectOidcRequests(seen, ['get_secret'])
        expect(seen[0].body.requestedRecords).toEqual([RECORD_UID])
    })

    test('getFolders', async () => {
        const seen: Seen[] = []
        const folders = await getFolders(recordingOptions(seen))
        expect(folders.map(f => f.folderUid)).toEqual([SHARED_UID, SUBFOLDER_UID])
        await expectOidcRequests(seen, ['get_folders'])
    })

    test('getFolders with NSF folders', async () => {
        const seen: Seen[] = []
        await getFolders(recordingOptions(seen), true)
        await expectOidcRequests(seen, ['get_folders', 'get_secret'])
    })
})

describe('OIDC write calls', () => {
    test('updateSecret', async () => {
        const seen: Seen[] = []
        const options = recordingOptions(seen)
        const record = await loadRecord(options)
        record.data.title = 'Changed'
        await updateSecret(options, record)
        await expectOidcRequests(seen, ['get_secret', 'update_secret'])
        expect(seen[1].body.recordUid).toBe(RECORD_UID)
    })

    test('updateSecret2 with a transaction type', async () => {
        const seen: Seen[] = []
        const options = recordingOptions(seen)
        const record = await loadRecord(options)
        await updateSecret2(options, record, {transactionType: UpdateTransactionType.General})
        await expectOidcRequests(seen, ['get_secret', 'update_secret'])
        expect(seen[1].body.transactionType).toBe('general')
    })

    test('completeTransaction, finalize and rollback', async () => {
        const seen: Seen[] = []
        const options = recordingOptions(seen)
        await completeTransaction(options, RECORD_UID)
        await completeTransaction(options, RECORD_UID, true)
        await expectOidcRequests(seen, ['finalize_secret_update', 'rollback_secret_update'])
        expect(seen.map(r => r.body.recordUid)).toEqual([RECORD_UID, RECORD_UID])
    })

    test('deleteSecret', async () => {
        const seen: Seen[] = []
        const response = await deleteSecret(recordingOptions(seen), [RECORD_UID])
        expect(response.records.map(r => r.responseCode)).toEqual(['ok'])
        await expectOidcRequests(seen, ['delete_secret'])
        expect(seen[0].body.recordUids).toEqual([RECORD_UID])
    })

    test('createSecret', async () => {
        const seen: Seen[] = []
        const recordUid = await createSecret(recordingOptions(seen), SHARED_UID, {title: 'New', type: 'login', fields: []})
        await expectOidcRequests(seen, ['get_secret', 'create_secret'])
        expect(seen[1].body.recordUid).toBe(recordUid)
        expect(seen[1].body.folderUid).toBe(SHARED_UID)
    })

    test('createSecret2 in a subfolder', async () => {
        const seen: Seen[] = []
        await createSecret2(recordingOptions(seen), {folderUid: SHARED_UID, subFolderUid: SUBFOLDER_UID}, {title: 'New', type: 'login', fields: []})
        await expectOidcRequests(seen, ['get_secret', 'create_secret'])
        expect(seen[1].body.subFolderUid).toBe(SUBFOLDER_UID)
    })

    test('createFolder', async () => {
        const seen: Seen[] = []
        const folderUid = await createFolder(recordingOptions(seen), {folderUid: SHARED_UID}, 'New folder')
        await expectOidcRequests(seen, ['get_secret', 'create_folder'])
        expect(seen[1].body.folderUid).toBe(folderUid)
        expect(seen[1].body.sharedFolderUid).toBe(SHARED_UID)
    })

    test('updateFolder', async () => {
        const seen: Seen[] = []
        await updateFolder(recordingOptions(seen), SUBFOLDER_UID, 'Renamed')
        await expectOidcRequests(seen, ['get_secret', 'get_folders', 'update_folder'])
        expect(seen[2].body.folderUid).toBe(SUBFOLDER_UID)
    })
})

describe('OIDC uploadFile', () => {
    const file = {name: 'a.txt', title: 'A', type: 'text/plain', data: enc.encode('file content')}

    test('add_file carries the token, and the upload gets nothing of it', async () => {
        const seen: Seen[] = []
        const options = recordingOptions(seen)
        const record = await loadRecord(options)
        const upload = jest.spyOn(platform, 'fileUpload').mockResolvedValue({statusCode: 204, statusMessage: 'No Content', headers: {}})

        const fileRecordUid = await uploadFile(options, record, file)

        await expectOidcRequests(seen, ['get_secret', 'add_file'])
        expect(seen[1].body.fileRecordUid).toBe(fileRecordUid)
        expect(seen[1].body.ownerRecordUid).toBe(RECORD_UID)
        expect(upload).toHaveBeenCalledTimes(1)
        const [url, parameters, data] = upload.mock.calls[0]
        expect(url).toBe(UPLOAD_URL)
        expect(parameters).toEqual(UPLOAD_PARAMETERS)
        expect(Object.keys(parameters).map(k => k.toLowerCase())).not.toContain('authorization')
        expect(JSON.stringify(upload.mock.calls[0])).not.toContain(BEARER_PREFIX.trim())
        expect(Buffer.from(data as Uint8Array).toString('latin1')).not.toContain(TOKEN)
    })

    test('the upload request has no Authorization header', async () => {
        const seen: Seen[] = []
        const options = recordingOptions(seen)
        const record = await loadRecord(options)
        const sent: { url?: string; headers?: Record<string, string>; chunks: Buffer[] } = {chunks: []}
        // Stands in for the network: the process answers the request.
        jest.spyOn(https, 'request').mockImplementation(((url: string, requestOptions: any) => {
            sent.url = url
            sent.headers = requestOptions.headers
            const req: any = new EventEmitter()
            req.write = (chunk: Uint8Array) => { sent.chunks.push(Buffer.from(chunk)); return true }
            req.end = () => {
                setImmediate(() => {
                    const res: any = new EventEmitter()
                    res.resume = () => res
                    res.statusCode = 204
                    res.statusMessage = 'No Content'
                    res.headers = {}
                    req.emit('response', res)
                })
            }
            return req
        }) as any)

        await uploadFile(options, record, file)

        await expectOidcRequests(seen, ['get_secret', 'add_file'])
        expect(sent.url).toBe(UPLOAD_URL)
        expect(sent.headers).toBeDefined()
        expect(Object.keys(sent.headers!).map(k => k.toLowerCase())).not.toContain('authorization')
        expect(JSON.stringify(sent.headers)).not.toContain(BEARER_PREFIX.trim())
        const uploaded = Buffer.concat(sent.chunks).toString('latin1')
        expect(uploaded).toContain('upload-policy')
        expect(uploaded).not.toContain(TOKEN)
        expect(uploaded).not.toContain(BEARER_PREFIX.trim())
    })
})

describe('OIDC deleteFolder over the default transport', () => {
    test('platform.post gets the EncryptedBearer Authorization header for every request', async () => {
        // The header names the encrypted transmission key. This map gives back the key itself.
        const keys = new Map<string, Uint8Array>()
        const publicEncrypt = platform.publicEncrypt
        jest.spyOn(platform, 'publicEncrypt').mockImplementation(async (data, key, id) => {
            const encrypted = await publicEncrypt(data, key, id)
            keys.set(b64(encrypted), data)
            return encrypted
        })
        const posts: { path: string; headers: Record<string, string>; body: any; key: Uint8Array }[] = []
        jest.spyOn(platform, 'post').mockImplementation(async (url, request, headers) => {
            const key = keys.get(headers!.TransmissionKey)
            expect(key).toBeDefined()
            const path = pathOf(url)
            const body = await decryptBody(request, key!)
            posts.push({path, headers: headers!, body, key: key!})
            const reply = await serverReply(path, body)
            return {statusCode: 200, headers: [], data: await platform.encryptWithKey(enc.encode(JSON.stringify(reply)), key!)}
        })

        const response = await deleteFolder({storage: oidcStorage(), oidcToken: TOKEN, throttleSleep: async () => {}}, [SUBFOLDER_UID])

        expect(response.folders.map(f => [f.folderUid, f.responseCode])).toEqual([[SUBFOLDER_UID, 'ok']])
        expect(posts.map(p => p.path)).toEqual(['get_folders', 'delete_folder'])
        for (const p of posts) {
            expect(await decryptBearer(p.headers.Authorization, p.key)).toBe(TOKEN)
            expect(p.headers.Authorization).not.toContain(TOKEN)
            expect(p.body.clientId).toBe(CLIENT_ID)
            expect(p.body).not.toHaveProperty('publicKey')
        }
        expect(posts[1].body.folderUids).toEqual([SUBFOLDER_UID])
    })
})
