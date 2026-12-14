// OIDC token messages on the browser platform. The browser has no process environment, so the
// only token source is the oidcToken option, and the messages must not name the Node variables.
import '../src/browser'
import {platform, inMemoryStorage, EncryptedPayload, TransmissionKey} from '../src/platform'
import {getSecrets, SecretManagerOptions} from '../src/keeper'
import {KeeperError} from '../src/errors'

const enc = new TextEncoder()

const NO_SOURCE_ERROR = 'No OIDC token source is configured. Pass the oidcToken option'
const OPTION_SHAPE_ERROR = 'The oidcToken option is not a signed JWT (three base64url parts, at most 16384 characters)'

// A federated config with a real 32-byte app key, because WebCrypto needs real key material.
// This file uses no real token, config, or key.
const oidcStorage = () => inMemoryStorage({
    hostname: 'fake.keepersecurity.com',
    clientId: 'ZmFrZS1jbGllbnQtaWQ',
    appKey: platform.bytesToBase64(new Uint8Array(32).fill(7)),
    appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests',
    authType: 'oauth',
})

type Seen = { tk: TransmissionKey; payload: EncryptedPayload }

// Records every request that the SDK gives to the transport. No request leaves the process.
const recordingOptions = (seen: Seen[], extra: Partial<SecretManagerOptions> = {}): SecretManagerOptions => ({
    storage: oidcStorage(),
    throttleSleep: async () => {},
    queryFunction: async (_url, tk, payload) => {
        seen.push({tk, payload})
        return {statusCode: 200, data: await platform.encryptWithKey(enc.encode('{}'), tk.key), headers: []}
    },
    ...extra,
})

let savedEnv: { token?: string; file?: string }
beforeEach(() => {
    savedEnv = {token: process.env.KSM_OIDC_TOKEN, file: process.env.KSM_OIDC_TOKEN_FILE}
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
})
afterEach(() => {
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
    if (savedEnv.token !== undefined) process.env.KSM_OIDC_TOKEN = savedEnv.token
    if (savedEnv.file !== undefined) process.env.KSM_OIDC_TOKEN_FILE = savedEnv.file
    jest.restoreAllMocks()
})

describe('OIDC token messages (browser platform)', () => {
    test('the platform has no environment token source', () => {
        expect(platform.oidcTokenFromEnvironment).toBeUndefined()
    })

    test('no oidcToken gives the browser text, which names no environment variable', async () => {
        const seen: Seen[] = []
        const error = await getSecrets(recordingOptions(seen)).catch(e => e)

        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(NO_SOURCE_ERROR)
        expect(error.message).not.toContain('KSM_OIDC_TOKEN_FILE')
        expect(error.message).not.toContain('KSM_OIDC_TOKEN')
        expect(seen).toHaveLength(0)
    })

    test('an oidcToken option that is not a JWT gives the option shape text', async () => {
        const seen: Seen[] = []
        const error = await getSecrets(recordingOptions(seen, {oidcToken: 'not a jwt'})).catch(e => e)

        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(OPTION_SHAPE_ERROR)
        expect(seen).toHaveLength(0)
    })
})
