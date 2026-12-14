import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import {
    getSecrets,
    loadJsonConfig,
    localConfigStorage,
    platform,
    KeeperHttpResponse,
    SecretManagerOptions,
} from '../'
import {EncryptedPayload, TransmissionKey} from '../src/platform'

const enc = new TextEncoder()
const TOKEN = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlLW9ubHktZm9yLXRlc3Rz'

// The shape Commander writes for a federated client: appKey, no privateKey, no clientKey.
const federatedConfig = () => ({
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

const sentToken = async (payload: EncryptedPayload, tk: TransmissionKey): Promise<string> => {
    const prefix = 'EncryptedBearer '
    expect(payload.authorization?.startsWith(prefix)).toBe(true)
    const cipher = platform.base64ToBytes(payload.authorization!.slice(prefix.length))
    return platform.bytesToString(await platform.decryptWithKey(cipher, tk.key))
}

const clearOidcEnv = () => {
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
}

// The token comes from the environment here, so these tests exercise the storage and not the option.
// KSM_OIDC_TOKEN_FILE wins over KSM_OIDC_TOKEN, so each test clears it first.
let savedEnv: { token?: string; file?: string }
beforeEach(() => {
    savedEnv = {token: process.env.KSM_OIDC_TOKEN, file: process.env.KSM_OIDC_TOKEN_FILE}
    clearOidcEnv()
    process.env.KSM_OIDC_TOKEN = TOKEN
})
afterEach(() => {
    clearOidcEnv()
    if (savedEnv.token !== undefined) process.env.KSM_OIDC_TOKEN = savedEnv.token
    if (savedEnv.file !== undefined) process.env.KSM_OIDC_TOKEN_FILE = savedEnv.file
})

describe('an OIDC config loaded through loadJsonConfig', () => {
    test.each([
        ['JSON', (config: object) => JSON.stringify(config)],
        ['base64 JSON', (config: object) => platform.bytesToBase64(enc.encode(JSON.stringify(config)))],
    ])('sends EncryptedBearer when given as %s', async (_name, encode) => {
        const seen: Array<{tk: TransmissionKey; payload: EncryptedPayload}> = []
        const options: SecretManagerOptions = {
            storage: loadJsonConfig(encode(federatedConfig())),
            queryFunction: async (_url, tk, payload) => {
                seen.push({tk, payload})
                return okResponse(tk)
            },
        }
        await getSecrets(options)

        expect(seen).toHaveLength(1)
        expect(await sentToken(seen[0].payload, seen[0].tk)).toBe(TOKEN)
    })
})

describe('an OIDC config in the Node file storage', () => {
    let dir: string
    let file: string
    beforeEach(() => {
        dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ksm-oidc-storage-'))
        file = path.join(dir, 'config.json')
        fs.writeFileSync(file, JSON.stringify(federatedConfig()))
    })
    afterEach(() => { fs.rmSync(dir, {recursive: true, force: true}) })

    test('sends EncryptedBearer, and a later save keeps authType and adds no key material', async () => {
        jest.spyOn(console, 'error').mockImplementation(() => {})
        const seen: Array<{tk: TransmissionKey; payload: EncryptedPayload}> = []
        const options: SecretManagerOptions = {
            storage: localConfigStorage(file),
            queryFunction: async (_url, tk, payload) => {
                seen.push({tk, payload})
                // Key rotation makes the SDK write serverPublicKeyId, which rewrites the file.
                if (seen.length === 1) {
                    return {statusCode: 400, data: enc.encode(JSON.stringify({error: 'key', key_id: 8})), headers: []}
                }
                return okResponse(tk)
            },
        }
        await getSecrets(options)

        expect(seen).toHaveLength(2)
        expect(await sentToken(seen[1].payload, seen[1].tk)).toBe(TOKEN)

        const onDisk = JSON.parse(fs.readFileSync(file, 'utf8'))
        expect(onDisk.serverPublicKeyId).toBe('8')
        expect(onDisk.authType).toBe('oauth')
        expect(onDisk).not.toHaveProperty('privateKey')
        expect(onDisk).not.toHaveProperty('clientKey')
        expect(JSON.stringify(onDisk)).not.toContain(TOKEN)
    })
})
