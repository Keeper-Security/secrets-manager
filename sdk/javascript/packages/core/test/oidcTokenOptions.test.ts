import {createDecipheriv} from 'crypto'
import {
    getSecrets,
    initializeStorage,
    inMemoryStorage,
    platform,
    KeeperCryptoError,
    KeeperError,
    KeyValueStorage,
    SecretManagerOptions,
} from '../'
import {EncryptedPayload, TransmissionKey} from '../src/platform'

const enc = new TextEncoder()

// Fake tokens in the shape of a signed JWT. This file uses no real token, config, or key.
const ENV_TOKEN = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoiRkFLRS1FTlYtVE9LRU4ifQ.RkFLRS1FTlYtU0lHTkFUVVJF'

const EMPTY_OPTION_ERROR = 'The oidcToken option is empty'
const EMPTY_FUNCTION_ERROR = 'The oidcToken function returned an empty token'
const OPTION_TYPE_ERROR = 'The oidcToken option is not a string or a function'
const FUNCTION_RESULT_ERROR = 'The oidcToken function did not return a string'
const NODE_NO_SOURCE_ERROR = 'No OIDC token source is configured. Pass oidcToken, or set KSM_OIDC_TOKEN_FILE or KSM_OIDC_TOKEN'
const ENV_EMPTY_ERROR = 'The OIDC token in KSM_OIDC_TOKEN is empty'
const AUTH_TYPE_ERROR = "The authType in the configuration must be 'oauth' in lowercase, with no spaces"

// A federated config: an app key and no private key.
const oidcConfig = (authType = 'oauth'): Record<string, string> => ({
    hostname: 'fake.keepersecurity.com',
    clientId: 'ZmFrZS1jbGllbnQtaWQ',
    appKey: platform.bytesToBase64(new Uint8Array(32).fill(7)),
    appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests',
    authType,
})

// Counts every write to the storage.
const countingStorage = (config: Record<string, string>) => {
    const inner = inMemoryStorage(config)
    const counts = {writes: 0}
    const storage: KeyValueStorage = {
        ...inner,
        saveString: (key, value) => {
            counts.writes++
            return inner.saveString(key, value)
        },
        saveBytes: (key, value) => {
            counts.writes++
            return inner.saveBytes(key, value)
        },
        delete: (key) => {
            counts.writes++
            return inner.delete(key)
        },
    }
    return {storage, counts}
}

type Seen = { tk: TransmissionKey; payload: EncryptedPayload }

// Records every request that the SDK gives to the transport. No request leaves the process.
const recordingOptions = (seen: Seen[], extra: Partial<SecretManagerOptions> = {}, authType = 'oauth'): SecretManagerOptions => ({
    storage: inMemoryStorage(oidcConfig(authType)),
    throttleSleep: async () => {},
    queryFunction: async (_url, tk, payload) => {
        seen.push({tk, payload})
        return {statusCode: 200, data: await platform.encryptWithKey(enc.encode('{}'), tk.key), headers: []}
    },
    ...extra,
})

// The bearer is AES-256-GCM under the transmission key: iv(12) | ciphertext | tag(16), no AAD.
const decryptBearer = ({tk, payload}: Seen): string => {
    const prefix = 'EncryptedBearer '
    expect(payload.authorization?.startsWith(prefix)).toBe(true)
    const b = Buffer.from(payload.authorization!.slice(prefix.length), 'base64')
    const decipher = createDecipheriv('aes-256-gcm', tk.key, b.subarray(0, 12))
    decipher.setAuthTag(b.subarray(-16))
    return Buffer.concat([decipher.update(b.subarray(12, -16)), decipher.final()]).toString('utf8')
}

// Makes one call and returns the token that it sent.
const sentToken = async (extra: Partial<SecretManagerOptions> = {}): Promise<string> => {
    const seen: Seen[] = []
    await getSecrets(recordingOptions(seen, extra))
    expect(seen).toHaveLength(1)
    return decryptBearer(seen[0])
}

// A rejection sends no request and is a KeeperError with the exact text. The request count comes
// first, so a fallback to KSM_OIDC_TOKEN fails on it.
const expectRejected = async (extra: Partial<SecretManagerOptions>, message: string, authType = 'oauth'): Promise<void> => {
    const seen: Seen[] = []
    const error = await getSecrets(recordingOptions(seen, extra, authType)).catch(e => e)
    expect(seen).toHaveLength(0)
    expect(error).toBeInstanceOf(KeeperError)
    expect(error.message).toBe(message)
}

let savedEnv: { token?: string; file?: string }
beforeEach(() => {
    savedEnv = {token: process.env.KSM_OIDC_TOKEN, file: process.env.KSM_OIDC_TOKEN_FILE}
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
})
afterEach(() => {
    jest.restoreAllMocks()
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
    if (savedEnv.token !== undefined) process.env.KSM_OIDC_TOKEN = savedEnv.token
    if (savedEnv.file !== undefined) process.env.KSM_OIDC_TOKEN_FILE = savedEnv.file
})

describe('a bad oidcToken option does not fall back to the environment', () => {
    // KSM_OIDC_TOKEN holds a valid token in every case here. A rejection then also proves that a
    // passed option does not fall back to it.
    beforeEach(() => {
        process.env.KSM_OIDC_TOKEN = ENV_TOKEN
    })

    test.each([
        ['an empty string', ''],
        ['a blank string', '  '],
    ])('the option is %s', async (_name, value) => {
        await expectRejected({oidcToken: value}, EMPTY_OPTION_ERROR)
    })

    test.each([
        ['null', null],
        ['a number', 42],
    ])('the option is %s', async (_name, value) => {
        await expectRejected({oidcToken: value as any}, OPTION_TYPE_ERROR)
    })

    test.each([
        ['a function that returns an empty string', () => ''],
        ['an async function that returns an empty string', async () => ''],
        ['a function that returns only white space', () => '  '],
        ['an async function that returns only white space', async () => ' \t '],
    ])('the option is %s', async (_name, value) => {
        await expectRejected({oidcToken: value}, EMPTY_FUNCTION_ERROR)
    })

    test.each([
        ['a function that returns undefined', () => undefined],
        ['an async function that returns null', async () => null],
        ['a function that returns a number', () => 42],
    ])('the option is %s', async (_name, value) => {
        await expectRejected({oidcToken: value as any}, FUNCTION_RESULT_ERROR)
    })

    test('an error from the oidcToken function passes through unchanged', async () => {
        const failure = new Error('caller failure')
        const seen: Seen[] = []
        const error = await getSecrets(recordingOptions(seen, {oidcToken: () => { throw failure }})).catch(e => e)
        expect(error).toBe(failure)
        expect(error).not.toBeInstanceOf(KeeperError)
        expect(seen).toHaveLength(0)
    })

    test('an explicit oidcToken of undefined uses KSM_OIDC_TOKEN', async () => {
        expect(await sentToken({oidcToken: undefined})).toBe(ENV_TOKEN)
    })
})

describe('empty environment variables (Node)', () => {
    test('an empty KSM_OIDC_TOKEN counts as not set', async () => {
        process.env.KSM_OIDC_TOKEN = ''
        await expectRejected({}, NODE_NO_SOURCE_ERROR)
    })

    test('a KSM_OIDC_TOKEN of only white space is rejected as empty', async () => {
        process.env.KSM_OIDC_TOKEN = '   '
        await expectRejected({}, ENV_EMPTY_ERROR)
    })

    test('an empty KSM_OIDC_TOKEN_FILE counts as not set, so KSM_OIDC_TOKEN is sent', async () => {
        process.env.KSM_OIDC_TOKEN_FILE = ''
        process.env.KSM_OIDC_TOKEN = ENV_TOKEN
        expect(await sentToken()).toBe(ENV_TOKEN)
    })
})

describe('the authType must be exactly oauth', () => {
    beforeEach(() => {
        process.env.KSM_OIDC_TOKEN = ENV_TOKEN
    })

    test.each(['OAuth', 'OAUTH', ' oauth', 'oauth '])('authType %j is rejected', async (authType) => {
        await expectRejected({}, AUTH_TYPE_ERROR, authType)
    })

    test('initializeStorage rejects an OAuth storage and leaves it unchanged', async () => {
        const config = oidcConfig('OAuth')
        const before = JSON.stringify(config)
        const {storage, counts} = countingStorage(config)
        const error = await initializeStorage(storage, 'YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c', 'fake.keepersecurity.com').catch(e => e)

        expect(error).toBeInstanceOf(KeeperError)
        expect(error.message).toBe(AUTH_TYPE_ERROR)
        expect(counts.writes).toBe(0)
        expect(JSON.stringify(config)).toBe(before)
    })

    test('another authType does not give the authType text', async () => {
        const seen: Seen[] = []
        // The config signs requests and has no private key, so the key load fails before any request.
        const result = await getSecrets(recordingOptions(seen, {}, 'other')).catch(e => e)
        expect(result).toBeInstanceOf(KeeperCryptoError)
        expect(result.message).toBe('Unable to load the key privateKey')
        expect(seen).toHaveLength(0)
    })
})
