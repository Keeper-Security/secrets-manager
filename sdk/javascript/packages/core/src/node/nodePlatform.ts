import {KeeperHttpResponse, KeyValueStorage, Platform} from '../platform'
import {deadlineSignal, timeoutError} from '../deadline'
import {privateDerToPublicRaw} from '../utils'
import {KeeperError, KeeperCryptoError} from '../errors'
import {isOidcTokenShape, OIDC_TOKEN_RULE} from '../oidcToken'
import {request, RequestOptions} from 'https'
import {
    createCipheriv,
    createDecipheriv,
    createECDH,
    createHash,
    createHmac,
    createSign,
    generateKeyPair,
    randomBytes
} from 'crypto'
import * as https from "https";
import {closeSync, constants, fstatSync, openSync, readSync, statSync} from 'fs'

let customProxyAgent: https.Agent | undefined;

const setCustomProxyAgent = (proxyAgent: https.Agent) => {
    customProxyAgent = proxyAgent
}

const bytesToBase64 = (data: Uint8Array): string => Buffer.from(data).toString('base64')

const base64ToBytes = (data: string): Uint8Array => {
    if (data == null) throw new KeeperError(`base64ToBytes: received ${data === null ? 'null' : 'undefined'}`)
    return Buffer.from(data, 'base64')
}

const bytesToString = (data: Uint8Array): string => Buffer.from(data).toString()

const stringToBytes = (data: string): Uint8Array => Buffer.from(data)

const getRandomBytes = (length: number): Uint8Array => randomBytes(length)

const keyCache: Record<string, Uint8Array> = {}

const loadKey = async (keyId: string, storage?: KeyValueStorage): Promise<Uint8Array> => {
    const cachedKey = keyCache[keyId]
    if (cachedKey) {
        return cachedKey
    }
    const keyBytes = storage
        ? await storage.getBytes(keyId)
        : undefined
    if (!keyBytes) {
        throw new KeeperCryptoError(`Unable to load the key ${keyId}`, 'missing-key', keyId)
    }
    keyCache[keyId] = keyBytes
    return keyBytes
}

const generateKeeperKeyPair = async (): Promise<Uint8Array> => new Promise<Uint8Array>((resolve, reject) => {
    generateKeyPair('ec', {
        namedCurve: 'prime256v1'
    }, (err, publicKey, privateKey) => {
        if (err) {
            reject(err)
        } else {
            resolve(privateKey.export({
                format: 'der',
                type: 'pkcs8'
            }))
        }
    })
})

const generatePrivateKey = async (keyId: string, storage: KeyValueStorage): Promise<void> => {
    const privateKeyDer = await generateKeeperKeyPair()
    keyCache[keyId] = privateKeyDer
    await storage.saveBytes(keyId, privateKeyDer)
}

const exportPublicKey = async (keyId: string, storage: KeyValueStorage): Promise<Uint8Array> => {
    const privateKeyDer = await loadKey(keyId, storage)
    return privateDerToPublicRaw(privateKeyDer)
}

const privateDerToPEM = (key: Uint8Array): string => {
    const rawPrivate = key.slice(36, 68)
    const rawPublic = key.slice(-65)
    const keyData1 = Buffer.of(0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20)
    const keyData2 = Buffer.of(0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0xa1, 0x44, 0x03, 0x42, 0x00)
    return `-----BEGIN EC PRIVATE KEY-----\n${bytesToBase64(Buffer.concat([keyData1, rawPrivate, keyData2, rawPublic]))}\n-----END EC PRIVATE KEY-----`
}

const sign = async (data: Uint8Array, keyId: string, storage: KeyValueStorage): Promise<Uint8Array> => {
    const privateKeyDer = await loadKey(keyId, storage)
    const key = privateDerToPEM(privateKeyDer)
    // TODO revert to using createPrivateKey when node 10 interop is not needed anymore
    // const key = createPrivateKey({
    //     key: Buffer.from(privateKeyDer),
    //     format: 'der',
    //     type: 'pkcs8',
    // })
    const sign = createSign('SHA256')
    sign.update(data)
    const sig = sign.sign(key)
    return sig
}

const importKey = async (keyId: string, key: Uint8Array, storage?: KeyValueStorage): Promise<void> => {
    keyCache[keyId] = key
    if (storage) {
        await storage.saveBytes(keyId, key)
    }
}

const encrypt = async (data: Uint8Array, keyId: string, storage?: KeyValueStorage, useCBC?: boolean): Promise<Uint8Array> => {
    const key = await loadKey(keyId, storage)
    return await _encrypt(data, key, useCBC)
}

const _encrypt = async (data: Uint8Array, key: Uint8Array, useCBC?: boolean): Promise<Uint8Array> => {
    if (useCBC) {
        return _encryptCBC(data, key)
    }
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', key, iv)
    const encrypted = Buffer.concat([cipher.update(data), cipher.final()])
    const tag = cipher.getAuthTag()
    return Buffer.concat([iv, encrypted, tag])
}

// AES-256-CBC carries no MAC: a decrypt failure here means malformed input, not a verified
// integrity failure, and a decrypt success proves nothing about integrity either (see
// KeeperCryptoError's 'format' vs 'integrity' in errors.ts). This mode exists only because the
// vault's wire format for shared-folder key wraps and folder data is fixed to CBC server-side
// (KSM-1267) - callers must not copy this mode into new code; prefer the AES-256-GCM path.
const _encryptCBC = (data: Uint8Array, key: Uint8Array): Uint8Array => {
    let iv = randomBytes(16);
    let cipher = createCipheriv("aes-256-cbc", key, iv).setAutoPadding(true);
    let encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
    return Buffer.concat([iv, encrypted]);
}

const _decrypt = async (data: Uint8Array, key: Uint8Array, useCBC?: boolean): Promise<Uint8Array> => {
    if (useCBC) {
        return _decryptCBC(data, key)
    }
    const iv = data.subarray(0, 12)
    const encrypted = data.subarray(12, data.length - 16)
    const tag = data.subarray(data.length - 16)
    const cipher = createDecipheriv('aes-256-gcm', key, iv, {authTagLength: 16})
    cipher.setAuthTag(tag)
    return Buffer.concat([cipher.update(encrypted), cipher.final()])
}

// See _encryptCBC above: no MAC, fixed server-side format, not a template for new code.
const _decryptCBC = (data: Uint8Array, key: Uint8Array): Uint8Array => {
    let iv = data.subarray(0, 16)
    let encrypted = data.subarray(16)
    let cipher = createDecipheriv("aes-256-cbc", key, iv).setAutoPadding(true)
    return Buffer.concat([cipher.update(encrypted), cipher.final()])
}

const UNWRAPPED_KEY_LENGTH = 32 // every key this SDK unwraps is AES-256

const unwrap = async (key: Uint8Array, keyId: string, unwrappingKeyId: string, storage?: KeyValueStorage, memoryOnly?: boolean, useCBC?: boolean): Promise<void> => {
    const cbcDecrypt = unwrappingKeyId === "appKey" ? false : useCBC
    const unwrappingKey = await loadKey(unwrappingKeyId, storage)
    const unwrappedKey = await _decrypt(key, unwrappingKey, cbcDecrypt)
    if (unwrappedKey.length !== UNWRAPPED_KEY_LENGTH) {
        // WebCrypto's unwrapKey/importKey only validates that a raw AES key is a valid AES size
        // (128/192/256 bits, i.e. 16/24/32 bytes) - it happily accepts a corrupted-but-plausible
        // 16- or 24-byte result, so the browser platform needs this same explicit AES-256 check
        // (see browserPlatform.ts's unwrap, which checks algorithm.length on the CryptoKey since
        // it never has the raw bytes). Without this check here, Node would cache a malformed key
        // and only fail later, at an unrelated call site, with a much harder to diagnose error.
        throw new Error(`Unwrapped key ${keyId} has invalid length ${unwrappedKey.length}, expected ${UNWRAPPED_KEY_LENGTH}`)
    }
    keyCache[keyId] = unwrappedKey
    if (memoryOnly) {
        return
    }
    if (storage) {
        await storage.saveBytes(keyId, unwrappedKey)
    }
}

const decrypt = async (data: Uint8Array, keyId: string, storage?: KeyValueStorage, useCBC?: boolean): Promise<Uint8Array> => {
    const key = await loadKey(keyId, storage)
    return await _decrypt(data, key, useCBC)
}

function hash(data: Uint8Array, tag: string): Promise<Uint8Array> {
    const hash = createHmac('sha512', data).update(tag).digest()
    return Promise.resolve(hash)
}

const publicEncrypt = async (data: Uint8Array, key: Uint8Array, id?: Uint8Array): Promise<Uint8Array> => {
    const ecdh = createECDH('prime256v1')
    ecdh.generateKeys()
    const ephemeralPublicKey = ecdh.getPublicKey()
    const sharedSecret = ecdh.computeSecret(key)
    const sharedSecretCombined = Buffer.concat([sharedSecret, id || new Uint8Array()])
    const symmetricKey = createHash('SHA256').update(sharedSecretCombined).digest()
    const encryptedData = await _encrypt(data, symmetricKey)
    return Buffer.concat([ephemeralPublicKey, encryptedData])
}

// onBodyDone runs when the exchange is genuinely over, not when the headers land: the deadline has
// to stay armed across the body or a server can send headers instantly and then stall or trickle
// forever. reject is wired to the response stream's own errors too, because once the response has
// started the request object no longer reports a mid-body socket failure and the promise would
// otherwise never settle.
const fetchData = (res, resolve, onBodyDone?: () => void, reject?: (reason: any) => void) => {
    const retVal: { statusCode: number, headers: any, data: Buffer | null } = {
        statusCode: res.statusCode,
        headers: res.headers,
        data: null
    }
    // Chunks are concatenated once at 'end' rather than on every 'data' event: re-copying the
    // whole accumulated buffer per chunk is O(n^2) in body size, which turns this file's own
    // deadline into a spurious timeout on a large-but-otherwise-healthy download.
    const chunks: Buffer[] = []
    res.on('data', data => {
        chunks.push(data)
    })
    res.on('error', (err) => {
        onBodyDone?.()
        reject?.(err)
    })
    res.on('end', () => {
        onBodyDone?.()
        if (chunks.length) {
            retVal.data = Buffer.concat(chunks)
        }
        resolve(retVal)
    })
}

// Wires both the request's own 'error' event and the abort signal itself onto a Node request
// object. request()/https.request() destroys the request and emits 'error' on it when the signal
// passed into its own options aborts, but only once a socket has been assigned - Node's
// ClientRequest.destroy() calls this.socket?.destroy(err), which is a no-op with no socket, so a
// request still waiting on a stalled proxy CONNECT or a saturated agent pool would otherwise never
// settle at all. The signal's own 'abort' listener is the unconditional path for that case. Both
// listeners are guarded against double-settlement, since a socket assigned just as the deadline
// fires can still race the two. signal.aborted is checked synchronously in the 'error' handler,
// mirroring browserPlatform.ts's asTimeout: a deadline firing is always our own timeout, so it
// gets our own message; any other failure passes through untouched. request()/https.request() can
// also throw synchronously (a malformed URL, for instance) before this ever runs; callers wrap
// that call in try/catch and clear() there too, since neither listener registered here would
// otherwise fire and the armed timer would leak for the full deadline window.
const armRequest = (
    req: { on(event: 'error', cb: (err: any) => void): void },
    signal: AbortSignal | undefined,
    ms: number,
    url: string,
    clear: () => void,
    reject: (reason: any) => void
): void => {
    let settled = false
    req.on('error', (err) => {
        if (settled) return
        settled = true
        clear()
        reject(signal?.aborted ? timeoutError(url, ms) : err)
    })
    signal?.addEventListener('abort', () => {
        if (settled) return
        settled = true
        clear()
        reject(timeoutError(url, ms))
    })
}

const get = (
    url: string,
    headers?: { [key: string]: string },
    timeoutMs?: number
): Promise<KeeperHttpResponse> => new Promise<KeeperHttpResponse>((resolve, reject) => {
    const {signal, timeoutMs: ms, clear} = deadlineSignal(timeoutMs)
    let get: ReturnType<typeof request>
    try {
        get = request(url, {
            method: 'get',
            headers: {
                'User-Agent': `Node/${process.version}`,
                ...headers
            },
            agent: getProxyAgent(),
            signal
        }, (res) => {
            fetchData(res, resolve, clear, reject)
        })
    } catch (e) {
        clear()
        reject(e)
        return
    }
    armRequest(get, signal, ms, url, clear, reject)
    get.end()
})

const post = (
    url: string,
    payload: Uint8Array,
    headers?: { [key: string]: string },
    allowUnverifiedCertificate?: boolean,
    timeoutMs?: number
): Promise<KeeperHttpResponse> => new Promise<KeeperHttpResponse>((resolve, reject) => {
    const {signal, timeoutMs: ms, clear} = deadlineSignal(timeoutMs)
    const options: RequestOptions = {
        rejectUnauthorized: !allowUnverifiedCertificate,
        agent: getProxyAgent(),
        signal
    }
    let post: ReturnType<typeof request>
    try {
        post = request(url, {
            method: 'post',
            ...options,
            headers: {
                'Content-Type': 'application/octet-stream',
                'Content-Length': payload.length,
                'User-Agent': `Node/${process.version}`,
                ...headers,
            },
        }, (res) => {
            fetchData(res, resolve, clear, reject)
        })
    } catch (e) {
        clear()
        reject(e)
        return
    }
    armRequest(post, signal, ms, url, clear, reject)
    post.write(payload)
    post.end()
})

const fileUpload = (
    url: string,
    uploadParameters: { [key: string]: string },
    data: Uint8Array,
    timeoutMs?: number
): Promise<any> => new Promise<any>((resolve, reject) => {
    const {signal, timeoutMs: ms, clear} = deadlineSignal(timeoutMs)
    const boundary = `----------${Date.now()}`
    const boundaryBytes = stringToBytes(`\r\n--${boundary}`)
    let post: ReturnType<typeof https.request>
    try {
        post = https.request(url, {
            method: "post",
            headers: {
                'Content-Type': `multipart/form-data; boundary=${boundary}`,
            },
            agent: getProxyAgent(),
            signal
        });
    } catch (e) {
        clear()
        reject(e)
        return
    }
    post.on('response', function (res: any) {
        // fileUpload resolves off headers alone and never reads the body, but the response object
        // is still an EventEmitter: a socket failure after this point emits 'error' on it, and with
        // no listener that throws instead of doing nothing, per Node's EventEmitter contract for
        // unhandled 'error' events.
        res.on('error', reject)
        // An unconsumed response body leaves the socket open (paused, not closed), which keeps
        // the event loop alive - a script with no other pending work never exits on its own after
        // a successful upload. resume() discards the body without buffering it; nothing here reads it.
        res.resume()
        clear()
        resolve({
            headers: res.headers,
            statusCode: res.statusCode,
            statusMessage: res.statusMessage
        })
    })
    armRequest(post, signal, ms, url, clear, reject)
    for (const key in uploadParameters) {
        post.write(boundaryBytes)
        post.write(stringToBytes(`\r\nContent-Disposition: form-data; name=\"${key}\"\r\n\r\n${uploadParameters[key]}`))
    }
    post.write(boundaryBytes)
    post.write(stringToBytes(`\r\nContent-Disposition: form-data; name=\"file\"\r\nContent-Type: application/octet-stream\r\n\r\n`))
    post.write(data)
    post.write(boundaryBytes)
    post.write(stringToBytes(`--\r\n`))
    post.end()
})

const cleanKeyCache = () => {
    for (const key in keyCache) {
        delete keyCache[key]
    }
}

const hasKeysCached = (): boolean => {
    return Object.keys(keyCache).length > 0
}

const getHmacDigest = async (algorithm: string, secret: Uint8Array, message: Uint8Array): Promise<Uint8Array> => {
    // although once part of Google Key Uri Format - https://github.com/google/google-authenticator/wiki/Key-Uri-Format/_history
    // removed MD5 as unreliable - only digests of length >= 20 can be used (MD5 has a digest length of 16)
    let digest = new Uint8Array()
    const algo = algorithm.toUpperCase().trim()
    if (['SHA1', 'SHA256', 'SHA512'].includes(algo))
        digest = createHmac(algo, secret).update(message).digest() as Uint8Array<ArrayBuffer>

    return Promise.resolve(digest)
}

// Returns a sufficiently random number in the range [0, max) i.e. 0 <= number < max
const getRandomNumber = async (n: number): Promise<number> => {
    const uint32Max = Math.pow(2, 32) - 1
    const limit = uint32Max - uint32Max % n
    let values = new Uint32Array(1)
    do {
        const randomBytes = getRandomBytes(4)
        values = new Uint32Array(randomBytes.buffer as ArrayBuffer)
    } while (values[0] > limit)
    return Promise.resolve(values[0] % n)
}

// Given a character set, this function will return one sufficiently random character from the charset.
const getRandomCharacterInCharset = async (charset: string): Promise<string> => {
    const count = charset.length
    const pos = await getRandomNumber(count)
    return Promise.resolve(charset[pos])
}

const getProxyAgent = (): https.Agent | undefined => {
    return customProxyAgent || undefined
}

// A valid token file is much smaller than this. The limit keeps a wrong path from filling memory.
const MAX_OIDC_TOKEN_FILE_BYTES = 16384

const oidcTokenFileError = (problem: string): KeeperError =>
    new KeeperError(`The OIDC token file named by KSM_OIDC_TOKEN_FILE ${problem}`)

const readOidcTokenFile = (tokenFile: string): string => {
    let fd: number | undefined
    try {
        // statSync follows symlinks, so a projected Kubernetes token (a symlink) still works.
        // A FIFO or a device fails this check and is never opened.
        const stats = statSync(tokenFile)
        if (!stats.isFile()) {
            throw oidcTokenFileError('is not a regular file')
        }
        if (stats.size > MAX_OIDC_TOKEN_FILE_BYTES) {
            throw oidcTokenFileError(`is larger than ${MAX_OIDC_TOKEN_FILE_BYTES} bytes`)
        }
        // The path can change after statSync. O_NONBLOCK keeps the open from waiting on a FIFO.
        // fstatSync then checks the file that is open.
        fd = openSync(tokenFile, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0))
        if (!fstatSync(fd).isFile()) {
            throw oidcTokenFileError('is not a regular file')
        }
        // Read at most one byte more than the limit, so a file that grew after statSync fails too.
        const buffer = Buffer.alloc(MAX_OIDC_TOKEN_FILE_BYTES + 1)
        let length = 0
        while (length < buffer.length) {
            const count = readSync(fd, buffer, length, buffer.length - length, null)
            if (count === 0) {
                break
            }
            length += count
        }
        if (length > MAX_OIDC_TOKEN_FILE_BYTES) {
            throw oidcTokenFileError(`is larger than ${MAX_OIDC_TOKEN_FILE_BYTES} bytes`)
        }
        return buffer.toString('utf8', 0, length)
    } catch (e) {
        if (e instanceof KeeperError) {
            throw e
        }
        // Any other error gets one fixed text with only the error code, such as ENOENT. The path
        // and the system message stay out of it.
        const code = (e as { code?: unknown } | null | undefined)?.code
        throw oidcTokenFileError(typeof code === 'string' && /^[A-Z][A-Z0-9_]*$/.test(code)
            ? `could not be read (${code})`
            : 'could not be read')
    } finally {
        if (fd !== undefined) {
            try {
                closeSync(fd)
            } catch {
                // The read is complete. A failed close does not change the result.
            }
        }
    }
}

// The file is read on every call so a rotated token (a projected Kubernetes token, for example)
// is picked up without a restart. An empty variable counts as not set. A set but bad file is an
// error: missing, unreadable, not a regular file, too large, empty, or not a JWT. It does not fall
// back to KSM_OIDC_TOKEN, because that would send a different identity than the one configured.
// A KSM_OIDC_TOKEN of only white space, or not a JWT, is an error too. This function checks the
// shape, so the message names the variable. Messages name the source and never the path, the
// content, or the underlying error text.
const oidcTokenFromEnvironment = async (): Promise<string | undefined> => {
    const tokenFile = process.env.KSM_OIDC_TOKEN_FILE
    if (tokenFile) {
        const token = readOidcTokenFile(tokenFile).trim()
        if (!token) {
            throw oidcTokenFileError('is empty')
        }
        if (!isOidcTokenShape(token)) {
            throw new KeeperError(`The OIDC token in the file named by KSM_OIDC_TOKEN_FILE is not a signed JWT (${OIDC_TOKEN_RULE})`)
        }
        return token
    }
    const value = process.env.KSM_OIDC_TOKEN
    if (!value) {
        return undefined
    }
    const token = value.trim()
    if (!token) {
        throw new KeeperError('The OIDC token in KSM_OIDC_TOKEN is empty')
    }
    if (!isOidcTokenShape(token)) {
        throw new KeeperError(`The OIDC token in KSM_OIDC_TOKEN is not a signed JWT (${OIDC_TOKEN_RULE})`)
    }
    return token
}

export const nodePlatform: Platform = {
    bytesToBase64: bytesToBase64,
    base64ToBytes: base64ToBytes,
    bytesToString: bytesToString,
    stringToBytes: stringToBytes,
    getRandomBytes: getRandomBytes,
    generatePrivateKey: generatePrivateKey,
    exportPublicKey: exportPublicKey,
    importKey: importKey,
    unwrap: unwrap,
    encrypt: encrypt,
    encryptWithKey: _encrypt,
    decrypt: decrypt,
    decryptWithKey: _decrypt,
    hash: hash,
    publicEncrypt: publicEncrypt,
    sign: sign,
    get: get,
    post: post,
    fileUpload: fileUpload,
    cleanKeyCache: cleanKeyCache,
    hasKeysCached: hasKeysCached,
    getHmacDigest: getHmacDigest,
    getRandomNumber: getRandomNumber,
    getRandomCharacterInCharset: getRandomCharacterInCharset,
    setCustomProxyAgent: setCustomProxyAgent,
    oidcTokenFromEnvironment: oidcTokenFromEnvironment
}