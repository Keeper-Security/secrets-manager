import * as childProcess from 'child_process'
import {createDecipheriv} from 'crypto'
import * as fs from 'fs'
import * as net from 'net'
import * as os from 'os'
import * as path from 'path'
import {
    getSecrets,
    inMemoryStorage,
    platform,
    KeeperError,
    SecretManagerOptions,
} from '../'
import {connectPlatform, inMemoryStorage as srcInMemoryStorage, EncryptedPayload, TransmissionKey} from '../src/platform'
import {nodePlatform} from '../src/node/nodePlatform'
import {getSecrets as srcGetSecrets, initialize as srcInitialize} from '../src/keeper'
import {KeeperError as SrcKeeperError} from '../src/errors'

const enc = new TextEncoder()

// Fake tokens in the shape of a signed JWT. This file uses no real token, config, or key.
const TOKEN = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoiRkFLRS1PSURDLVRPS0VOLVdQMDEifQ.RkFLRS1PSURDLVNJR05BVFVSRS1XUDAx'
const FILE_TOKEN = `${TOKEN}-FROM-FILE`

const SHAPE_RULE = '(three base64url parts, at most 16384 characters)'
const OPTION_SHAPE_ERROR = `The oidcToken option is not a signed JWT ${SHAPE_RULE}`
const FUNCTION_SHAPE_ERROR = `The token returned by the oidcToken function is not a signed JWT ${SHAPE_RULE}`
const FILE_SHAPE_ERROR = `The OIDC token in the file named by KSM_OIDC_TOKEN_FILE is not a signed JWT ${SHAPE_RULE}`
const ENV_VAR_SHAPE_ERROR = `The OIDC token in KSM_OIDC_TOKEN is not a signed JWT ${SHAPE_RULE}`
const BACKSTOP_SHAPE_ERROR = `The OIDC token from KSM_OIDC_TOKEN_FILE or KSM_OIDC_TOKEN is not a signed JWT ${SHAPE_RULE}`
const fileError = (problem: string) => `The OIDC token file named by KSM_OIDC_TOKEN_FILE ${problem}`

// FIFOs, devices, sockets, and symlinks need POSIX.
const posixTest = process.platform === 'win32' ? test.skip : test

// A token of the given length in the shape of a signed JWT.
const tokenOfLength = (length: number) => `a.b.${'c'.repeat(length - 4)}`

// A federated config: an app key and no private key.
const oidcConfig = () => ({
    hostname: 'fake.keepersecurity.com',
    clientId: 'ZmFrZS1jbGllbnQtaWQ',
    appKey: platform.bytesToBase64(new Uint8Array(32).fill(7)),
    appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests',
    authType: 'oauth',
})

type Seen = { tk: TransmissionKey; payload: EncryptedPayload }

// Records every request that the SDK gives to the transport. No request leaves the process.
const recordingOptions = (seen: Seen[], extra: Partial<SecretManagerOptions> = {}): SecretManagerOptions => ({
    storage: inMemoryStorage(oidcConfig()),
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

// A rejection is a KeeperError with the exact text and no request. The exact texts hold no path,
// no token, and no file content.
const expectRejected = async (extra: Partial<SecretManagerOptions>, message: string): Promise<void> => {
    const seen: Seen[] = []
    const error = await getSecrets(recordingOptions(seen, extra)).catch(e => e)
    expect(error).toBeInstanceOf(KeeperError)
    expect(error.message).toBe(message)
    expect(seen).toHaveLength(0)
}

// The keeper module checks the shape of a token from the platform too, for a custom platform
// that does not check it. This uses the src modules with a copy of the Node platform whose
// environment source returns a value that is not a JWT.
const expectBackstopRejected = async (): Promise<void> => {
    connectPlatform({...nodePlatform, oidcTokenFromEnvironment: async () => 'not-a-jwt'})
    srcInitialize()
    let requests = 0
    const error = await srcGetSecrets({
        storage: srcInMemoryStorage(oidcConfig()),
        throttleSleep: async () => {},
        queryFunction: async () => {
            requests++
            throw new Error('unexpected request')
        },
    }).catch(e => e)
    expect(error).toBeInstanceOf(SrcKeeperError)
    expect(error.message).toBe(BACKSTOP_SHAPE_ERROR)
    expect(requests).toBe(0)
}

// The calls of an fs spy that named the given path.
const callsFor = (spy: jest.SpyInstance, file: string) => spy.mock.calls.filter(([p]) => p === file)

let dir: string
let savedEnv: { token?: string; file?: string }
beforeEach(() => {
    savedEnv = {token: process.env.KSM_OIDC_TOKEN, file: process.env.KSM_OIDC_TOKEN_FILE}
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ksm-oidc-validation-'))
})
afterEach(() => {
    jest.restoreAllMocks()
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
    if (savedEnv.token !== undefined) process.env.KSM_OIDC_TOKEN = savedEnv.token
    if (savedEnv.file !== undefined) process.env.KSM_OIDC_TOKEN_FILE = savedEnv.file
    fs.rmSync(dir, {recursive: true, force: true})
})

// Sets KSM_OIDC_TOKEN_FILE to a path in the test directory and returns the path.
const useTokenFile = (name: string): string => {
    const file = path.join(dir, name)
    process.env.KSM_OIDC_TOKEN_FILE = file
    return file
}

// Makes one call in a child process with a time limit, and returns its result. A read of a FIFO
// can block until a writer appears. A jest timeout cannot stop a blocked process, so the FIFO
// cases run here. The child counts the opens of the token path and the closes of those
// descriptors. With statPathAs, statSync of the token path reports that other path.
const runProbe = (statPathAs?: string) => {
    const probePath = path.join(dir, 'probe.cjs')
    fs.writeFileSync(probePath, `
        const fs = require('fs')
        const sdk = require(${JSON.stringify(path.resolve(__dirname, '..'))})
        const file = process.env.KSM_OIDC_TOKEN_FILE
        const statPathAs = ${JSON.stringify(statPathAs ?? null)}
        const realStatSync = fs.statSync
        fs.statSync = (p, ...rest) => realStatSync(statPathAs && p === file ? statPathAs : p, ...rest)
        const fds = []
        let closed = 0
        const realOpenSync = fs.openSync
        fs.openSync = (p, ...rest) => {
            const fd = realOpenSync(p, ...rest)
            if (p === file) fds.push(fd)
            return fd
        }
        const realCloseSync = fs.closeSync
        fs.closeSync = (fd) => {
            if (fds.includes(fd)) closed++
            return realCloseSync(fd)
        }
        let requests = 0
        sdk.getSecrets({
            storage: sdk.inMemoryStorage(${JSON.stringify(oidcConfig())}),
            queryFunction: async () => { requests++; throw new Error('unexpected request') },
        }).then(
            () => console.log(JSON.stringify({opened: fds.length, closed, requests})),
            e => console.log(JSON.stringify({name: e.name, message: e.message, opened: fds.length, closed, requests})))
    `)
    // Jest gives the test its own copy of process.env, so the child gets it explicitly.
    const result = childProcess.spawnSync(process.execPath, [probePath], {encoding: 'utf8', timeout: 10000, env: {...process.env}})
    expect(result.signal).toBeNull()
    expect(result.status).toBe(0)
    const lines = result.stdout.trim().split('\n')
    return JSON.parse(lines[lines.length - 1])
}

describe('a valid token from each source is sent', () => {
    test.each([
        ['the oidcToken option', () => ({oidcToken: TOKEN})],
        ['an oidcToken function', () => ({oidcToken: () => TOKEN})],
        ['an async oidcToken function', () => ({oidcToken: async () => TOKEN})],
        ['KSM_OIDC_TOKEN', () => {
            process.env.KSM_OIDC_TOKEN = TOKEN
            return {}
        }],
        ['KSM_OIDC_TOKEN_FILE', () => {
            fs.writeFileSync(useTokenFile('token'), TOKEN)
            return {}
        }],
    ])('%s', async (_name, setUp) => {
        expect(await sentToken(setUp())).toBe(TOKEN)
    })
})

describe('the token shape and length are checked for every source', () => {
    test('the option is trimmed before it is sent', async () => {
        expect(await sentToken({oidcToken: '  a.b.c\n'})).toBe('a.b.c')
    })

    test('the value of an oidcToken function is trimmed before it is sent', async () => {
        expect(await sentToken({oidcToken: async () => `\t${TOKEN} \r\n`})).toBe(TOKEN)
    })

    test.each([
        ['plain text', 'not a jwt'],
        ['two parts', 'a.b'],
        ['five parts', 'a.b.c.d.e'],
        ['an empty first part', '.b.c'],
        ['an empty middle part', 'a..c'],
        ['an empty signature part', 'a.b.'],
        ['base64 padding', 'a.b.c='],
        ['whitespace inside the token', 'a.b c.d'],
        ['a JSON document', '{"hostname":"fake.keepersecurity.com","appKey":"FAKE-APP-KEY-WP01"}'],
    ])('the option is rejected: %s', async (_name, value) => {
        await expectRejected({oidcToken: value}, OPTION_SHAPE_ERROR)
    })

    test('a value from an oidcToken function is rejected with the function source text', async () => {
        await expectRejected({oidcToken: () => 'a.b'}, FUNCTION_SHAPE_ERROR)
    })

    test('KSM_OIDC_TOKEN is rejected with the KSM_OIDC_TOKEN text', async () => {
        process.env.KSM_OIDC_TOKEN = 'a b.c.d'
        await expectRejected({}, ENV_VAR_SHAPE_ERROR)
    })

    test('a custom platform that returns a value that is not a JWT is rejected with the environment text', async () => {
        await expectBackstopRejected()
    })

    test('a token of 16384 characters is sent, also with a trailing newline', async () => {
        const token = tokenOfLength(16384)
        expect(await sentToken({oidcToken: token})).toBe(token)
        expect(await sentToken({oidcToken: `${token}\n`})).toBe(token)
    })

    test('a token of 16385 characters is rejected', async () => {
        await expectRejected({oidcToken: tokenOfLength(16385)}, OPTION_SHAPE_ERROR)
    })
})

describe('KSM_OIDC_TOKEN_FILE checks (Node)', () => {
    // KSM_OIDC_TOKEN holds a valid token in every case here. A rejection then also proves that a
    // set but bad file does not fall back to KSM_OIDC_TOKEN.
    beforeEach(() => {
        process.env.KSM_OIDC_TOKEN = TOKEN
    })

    test('a file that holds a config JSON is rejected as not a JWT', async () => {
        const file = useTokenFile('config.json')
        fs.writeFileSync(file, JSON.stringify({...oidcConfig(), appKey: 'FAKE-APP-KEY-WP01'}))
        await expectRejected({}, FILE_SHAPE_ERROR)
    })

    test('a UTF-16 file with a byte order mark is rejected as not a JWT', async () => {
        const file = useTokenFile('token')
        fs.writeFileSync(file, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(FILE_TOKEN, 'utf16le')]))
        await expectRejected({}, FILE_SHAPE_ERROR)
    })

    test('a UTF-8 byte order mark and a CRLF are trimmed from the file', async () => {
        fs.writeFileSync(useTokenFile('token'), `\uFEFF${FILE_TOKEN}\r\n`)
        expect(await sentToken()).toBe(FILE_TOKEN)
    })

    test('a missing file is rejected with the read error text and the error code', async () => {
        useTokenFile('missing')
        await expectRejected({}, fileError('could not be read (ENOENT)'))
    })

    // The root user can read a file with mode 000, so the test does not apply there.
    const unreadableTest = process.platform === 'win32' || process.getuid?.() === 0 ? test.skip : test
    unreadableTest('a file that the process cannot read is rejected with the read error text and the error code', async () => {
        const file = useTokenFile('token')
        fs.writeFileSync(file, FILE_TOKEN)
        fs.chmodSync(file, 0o000)
        await expectRejected({}, fileError('could not be read (EACCES)'))
    })

    test('an empty file is rejected with the empty text', async () => {
        fs.writeFileSync(useTokenFile('token'), ' \r\n')
        await expectRejected({}, fileError('is empty'))
    })

    test('a directory is rejected as not a regular file', async () => {
        process.env.KSM_OIDC_TOKEN_FILE = dir
        await expectRejected({}, fileError('is not a regular file'))
    })

    posixTest('a FIFO is rejected as not a regular file, and the SDK never opens it', () => {
        childProcess.execFileSync('mkfifo', [useTokenFile('token')])
        expect(runProbe()).toEqual({name: 'KeeperError', message: fileError('is not a regular file'), opened: 0, closed: 0, requests: 0})
    }, 20000)

    posixTest('a path that changes to a FIFO after the check is rejected, the open does not wait, and the descriptor is closed', () => {
        childProcess.execFileSync('mkfifo', [useTokenFile('token')])
        const regular = path.join(dir, 'regular')
        fs.writeFileSync(regular, FILE_TOKEN)
        // statSync sees the regular file, so the check passes and the open finds the FIFO.
        expect(runProbe(regular)).toEqual({name: 'KeeperError', message: fileError('is not a regular file'), opened: 1, closed: 1, requests: 0})
    }, 20000)

    posixTest('a device is rejected as not a regular file, and the SDK never opens it', async () => {
        process.env.KSM_OIDC_TOKEN_FILE = '/dev/null'
        const openSpy = jest.spyOn(fs, 'openSync')
        await expectRejected({}, fileError('is not a regular file'))
        expect(callsFor(openSpy, '/dev/null')).toHaveLength(0)
    })

    // open() on a socket fails, so only the check before the open gives this text. The socket is
    // in a short directory under /tmp, because a socket path has a length limit (about 104 bytes).
    posixTest('a socket is rejected as not a regular file', async () => {
        const socketDir = fs.mkdtempSync('/tmp/ksm-oidc-sock-')
        const server = net.createServer()
        try {
            process.env.KSM_OIDC_TOKEN_FILE = path.join(socketDir, 'token.sock')
            await new Promise<void>((resolve, reject) => {
                server.once('error', reject)
                server.listen(process.env.KSM_OIDC_TOKEN_FILE, resolve)
            })
            await expectRejected({}, fileError('is not a regular file'))
        } finally {
            if (server.listening) await new Promise<void>(resolve => server.close(() => resolve()))
            fs.rmSync(socketDir, {recursive: true, force: true})
        }
    })

    test('a file of exactly 16384 bytes that holds a JWT is sent', async () => {
        const token = tokenOfLength(16384)
        fs.writeFileSync(useTokenFile('token'), token)
        expect(await sentToken()).toBe(token)
    })

    // The file limit counts the whole file before the trim, so the line end counts too.
    test('a file of a 16384-character token and a line end is rejected as too large', async () => {
        fs.writeFileSync(useTokenFile('token'), `${tokenOfLength(16384)}\n`)
        await expectRejected({}, fileError('is larger than 16384 bytes'))
    })

    test('a file of 16385 bytes is rejected as too large, and the SDK never opens it', async () => {
        const file = useTokenFile('token')
        fs.writeFileSync(file, tokenOfLength(16385))
        const openSpy = jest.spyOn(fs, 'openSync')
        await expectRejected({}, fileError('is larger than 16384 bytes'))
        expect(callsFor(openSpy, file)).toHaveLength(0)
    })

    test('a file that grows after the size check is rejected as too large, the read stops at 16385 bytes, and the descriptor is closed', async () => {
        const file = useTokenFile('token')
        fs.writeFileSync(file, tokenOfLength(20000))
        // The size check sees 10 bytes. The read then finds more, as if the file grew.
        const realStatSync = fs.statSync
        jest.spyOn(fs, 'statSync').mockImplementation(((p: any, ...rest: any[]) => {
            const stats = (realStatSync as any)(p, ...rest)
            if (p === file) stats.size = 10
            return stats
        }) as any)
        const openSpy = jest.spyOn(fs, 'openSync')
        const readSpy = jest.spyOn(fs, 'readSync')
        const closeSpy = jest.spyOn(fs, 'closeSync')
        await expectRejected({}, fileError('is larger than 16384 bytes'))
        const opened = openSpy.mock.calls.flatMap(([p], i) => p === file ? [openSpy.mock.results[i].value] : [])
        expect(opened).toHaveLength(1)
        const bytesRead = readSpy.mock.calls.reduce((sum, [fd], i) => fd === opened[0] ? sum + readSpy.mock.results[i].value : sum, 0)
        expect(bytesRead).toBe(16385)
        expect(closeSpy.mock.calls.map(([fd]) => fd)).toContain(opened[0])
    })

    test('a file is read in full when the system returns it in parts', async () => {
        const token = tokenOfLength(5000)
        fs.writeFileSync(useTokenFile('token'), token)
        // Each read returns at most 1000 bytes, as a network file system can do.
        const realReadSync = fs.readSync
        jest.spyOn(fs, 'readSync').mockImplementation(((fd: any, buffer: any, offset: any, length: any, position: any) =>
            (realReadSync as any)(fd, buffer, offset, Math.min(length, 1000), position)) as any)
        expect(await sentToken()).toBe(token)
    })

    posixTest('a symlinked token, as Kubernetes projects it, is sent', async () => {
        // token -> ..data/token, and ..data -> ..2026_12_11_00_00_00.000000000 (a directory).
        const versioned = '..2026_12_11_00_00_00.000000000'
        fs.mkdirSync(path.join(dir, versioned))
        fs.writeFileSync(path.join(dir, versioned, 'token'), FILE_TOKEN)
        fs.symlinkSync(versioned, path.join(dir, '..data'))
        fs.symlinkSync(path.join('..data', 'token'), useTokenFile('token'))
        expect(await sentToken()).toBe(FILE_TOKEN)
    })
})
