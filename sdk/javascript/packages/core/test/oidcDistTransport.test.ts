import * as fs from 'fs'
import * as https from 'https'
import * as path from 'path'
import {EventEmitter} from 'events'
import {getSecrets, inMemoryStorage, platform} from '../'

const enc = new TextEncoder()
const b64url = (text: string) => Buffer.from(text).toString('base64url')

// Fake values only.
const TOKEN = `${b64url('{"alg":"RS256","typ":"JWT"}')}.${b64url('{"iss":"FAKE-OIDC-DIST"}')}.${b64url('FAKE-SIGNATURE-DIST')}`
const BEARER_PREFIX = 'EncryptedBearer '

const oidcStorage = () => inMemoryStorage({
    hostname: 'fake.keepersecurity.com',
    clientId: b64url('FAKE-CLIENT-ID-DIST'),
    appKey: platform.bytesToBase64(new Uint8Array(32).fill(7)),
    appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests',
    authType: 'oauth',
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

type Sent = { url: string, method: string, headers: Record<string, unknown>, body: Buffer }

// Replaces https.request with an in-process fake. No socket opens. The fake answers 200 with an
// empty JSON object, encrypted under the transmission key of the request.
const stubHttps = (transmissionKeys: Uint8Array[]) => {
    const sent: Sent[] = []
    const request = jest.spyOn(https, 'request').mockImplementation(((url: string, options: any, callback: (res: any) => void) => {
        const req = new EventEmitter() as EventEmitter & { write: (c: Uint8Array) => boolean, end: () => void, destroy: () => void }
        const chunks: Buffer[] = []
        req.write = (chunk) => {
            chunks.push(Buffer.from(chunk))
            return true
        }
        req.destroy = () => {}
        req.end = () => {
            sent.push({url: String(url), method: options.method, headers: options.headers, body: Buffer.concat(chunks)})
            const key = transmissionKeys[sent.length - 1]
            void (async () => {
                const res = new EventEmitter() as EventEmitter & { statusCode: number, headers: object }
                res.statusCode = 200
                res.headers = {}
                callback(res)
                res.emit('data', Buffer.from(await platform.encryptWithKey(enc.encode('{}'), key)))
                res.emit('end')
            })()
        }
        return req
    }) as any)
    return {sent, request}
}

// The plain transmission key is the input to publicEncrypt, so a call-through spy can record it.
const recordTransmissionKeys = () => {
    const keys: Uint8Array[] = []
    const original = platform.publicEncrypt
    jest.spyOn(platform, 'publicEncrypt').mockImplementation(async (data, key, id) => {
        keys.push(Uint8Array.from(data))
        return original(data, key, id)
    })
    return keys
}

describe('OIDC through the real postFunction and the Node platform post (dist)', () => {
    test('sends an EncryptedBearer Authorization header that decrypts to the token, and no Signature', async () => {
        const keys = recordTransmissionKeys()
        const {sent, request} = stubHttps(keys)

        const result = await getSecrets({storage: oidcStorage(), oidcToken: TOKEN})

        expect(result.records).toEqual([])
        expect(request).toHaveBeenCalledTimes(1)
        expect(sent).toHaveLength(1)
        expect(keys).toHaveLength(1)
        const {url, method, headers, body} = sent[0]
        expect(url).toBe('https://fake.keepersecurity.com/api/rest/sm/v1/get_secret')
        expect(method).toBe('post')

        const authorization = headers.Authorization as string
        expect(typeof authorization).toBe('string')
        expect(authorization.startsWith(BEARER_PREFIX)).toBe(true)
        expect(authorization).not.toContain(TOKEN)
        const cipher = platform.base64ToBytes(authorization.slice(BEARER_PREFIX.length))
        expect(platform.bytesToString(await platform.decryptWithKey(cipher, keys[0]))).toBe(TOKEN)

        // No header carries a Signature value, and no header is named Signature.
        expect(Object.keys(headers).map(k => k.toLowerCase())).not.toContain('signature')
        for (const value of Object.values(headers)) {
            expect(String(value).startsWith('Signature')).toBe(false)
        }
        expect(headers.PublicKeyId).toBe('7')

        // The body is the encrypted payload, with no publicKey for an OIDC client.
        const payload = JSON.parse(platform.bytesToString(await platform.decryptWithKey(body, keys[0])))
        expect(payload.clientId).toBe(b64url('FAKE-CLIENT-ID-DIST'))
        expect(payload).not.toHaveProperty('publicKey')
    })
})

describe('browser bundle', () => {
    const bundle = fs.readFileSync(path.join(__dirname, '..', 'dist', 'index.es.js'), 'utf8')

    test('is built and holds the OIDC header code', () => {
        expect(bundle).toContain('EncryptedBearer')
    })

    test.each(['process.env', 'readFileSync', 'require('])('has no %s', (text) => {
        expect(bundle.split(text).length - 1).toBe(0)
    })
})
