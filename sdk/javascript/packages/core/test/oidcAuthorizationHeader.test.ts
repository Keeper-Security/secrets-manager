import {connectPlatform, platform, inMemoryStorage, TransmissionKey, EncryptedPayload} from '../src/platform'
import {nodePlatform} from '../src/node/nodePlatform'
import {postFunction} from '../src/keeper'
import {createCachingFunction as createCachingFunctionNode} from '../src/node/localConfigStorage'
import {createCachingFunction as createCachingFunctionBrowser} from '../src/browser/localConfigStorage'
import * as sdk from '../'
import * as keeper from '../src/keeper'
import * as os from 'os'
import * as path from 'path'

connectPlatform(nodePlatform)

// Three places build the Authorization header from an EncryptedPayload: postFunction and the two
// offline-cache wrappers. A client that works without the cache and fails with it is the
// failure this guards against.
const nodeCachePath = path.join(os.tmpdir(), 'ksm-oidc-header-test-cache.dat')

describe.each([
    ['postFunction', () => postFunction],
    ['createCachingFunction (node)', () => createCachingFunctionNode(inMemoryStorage({}), {cachePath: nodeCachePath})],
    ['createCachingFunction (browser)', () => createCachingFunctionBrowser(inMemoryStorage({}))],
])('%s Authorization header', (_name, build) => {
    const savedPost = platform.post
    let headers: Record<string, string>

    beforeEach(() => {
        // A non-200 keeps the cache wrappers off their cache-writing path; only the header is under test.
        platform.post = (async (_url: string, _body: Uint8Array, sentHeaders: Record<string, string>) => {
            headers = sentHeaders
            return {statusCode: 500, headers: [], data: new Uint8Array()}
        }) as typeof platform.post
    })
    afterEach(() => { platform.post = savedPost })

    const transmissionKey: TransmissionKey = {publicKeyId: 7, key: new Uint8Array(32), encryptedKey: new Uint8Array([9, 9, 9])}

    test('sends payload.authorization as-is when present', async () => {
        const payload: EncryptedPayload = {payload: new Uint8Array([1]), signature: new Uint8Array(), authorization: 'EncryptedBearer dGVzdA=='}
        await build()('https://example.com', transmissionKey, payload).catch(() => {})
        expect(headers.Authorization).toBe('EncryptedBearer dGVzdA==')
    })

    test('still sends a Signature header when payload.authorization is absent', async () => {
        const payload: EncryptedPayload = {payload: new Uint8Array([1]), signature: new Uint8Array([4, 5, 6])}
        await build()('https://example.com', transmissionKey, payload).catch(() => {})
        expect(headers.Authorization).toBe(`Signature ${platform.bytesToBase64(new Uint8Array([4, 5, 6]))}`)
    })
})

// Custom queryFunction authors build their own request, so the shared helper has to be part of
// the public surface. Read through a namespace so the file compiles before the export exists.
describe('authorizationHeader', () => {
    const helpers = [
        ['package root', (sdk as any).authorizationHeader],
        ['keeper module', (keeper as any).authorizationHeader],
    ] as const

    test.each(helpers)('is exported from the %s', (_name, helper) => {
        expect(typeof helper).toBe('function')
    })

    test('returns payload.authorization when present, and a Signature value otherwise', () => {
        const helper = (keeper as any).authorizationHeader
        expect(helper({payload: new Uint8Array(), signature: new Uint8Array(), authorization: 'EncryptedBearer dGVzdA=='})).toBe('EncryptedBearer dGVzdA==')
        expect(helper({payload: new Uint8Array(), signature: new Uint8Array([4, 5, 6])})).toBe(`Signature ${platform.bytesToBase64(new Uint8Array([4, 5, 6]))}`)
    })
})
