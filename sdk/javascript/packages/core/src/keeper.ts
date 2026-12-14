import {authorizationHeader, EncryptedPayload, KeeperHttpResponse, KeyValueStorage, platform, TransmissionKey} from './platform'
export {authorizationHeader} from './platform'
import {webSafe64FromBytes, webSafe64ToBytes, tryParseInt} from './utils'
import {parseNotation} from './notation'
import {KeeperError, KeeperThrottleError, KeeperCryptoError, KeeperCryptoFailureReason, KeeperDecryptionErrorInfo} from './errors'
import {validateTimeoutMs} from './deadline'
import {KEY_APP_KEY} from './cache'
import {isOidcTokenShape, OIDC_TOKEN_RULE} from './oidcToken'

export {KeyValueStorage} from './platform'

let packageVersion = '[VI]{version}[/VI]'
const KEY_HOSTNAME = 'hostname' // base url for the Secrets Manager service
const KEY_SERVER_PUBLIC_KEY_ID = 'serverPublicKeyId'
const KEY_SERVER_PUBLIC_KEY = 'serverPublicKey'
const KEY_CLIENT_ID = 'clientId'
const KEY_CLIENT_KEY = 'clientKey' // The key that is used to identify the client before public key
const KEY_OWNER_PUBLIC_KEY = 'appOwnerPublicKey' // The application owner public key, to create records
const KEY_PRIVATE_KEY = 'privateKey' // The client's private key
const KEY_AUTH_TYPE = 'authType' // 'oauth' marks a federated (OIDC) client, which has no private key
const AUTH_TYPE_OIDC = 'oauth'

// Throttle retry. The backend throttles HTTP 429 {"error":"throttled"}
// per clientId+endpoint (100 requests / 10s window; memcached TTL 10s that resets on every
// request, so the counter only clears after 10s of silence). The backend used HTTP 403 for
// this until 2026-06-15, when an unrelated login-security fix (KA-8807) changed the shared
// response code; the gate below accepts both statuses (KSM-1395) since a second, unconfirmed
// rate limiter might still use 403 (KSM-1386).
const MAX_THROTTLE_RETRIES = 5
// Bounds the server-key-rotation retry (postQuery's key-rotation branch, matched on
// `result_code` or the legacy `error` field, no custom key pinned): one legitimate rotation
// should resolve it, so this only needs to tolerate a little slack, not act as a real retry
// budget.
const MAX_KEY_ROTATION_RETRIES = 3
const BASE_THROTTLE_DELAY_SEC = 11 // 1s safety margin over the backend's 10s memcached TTL
const MAX_THROTTLE_DELAY_SEC = 176 // same ceiling the exponential branch reaches at the last retry (11 * 2**4)
// Caps how much of a non-200 response body gets decoded (not buffered - both platforms already
// buffer the whole body) to detect throttle/key-rotation. Any real throttle or key-rotation body
// is a small flat JSON object; this is generous headroom over that so a pathological or malicious
// oversized body can't force an unbounded string decode. The separate, much narrower 1000-byte
// truncation used below for the message in a thrown error serves a different purpose (bounding a
// human-readable snippet, not defending against unbounded decode), which is why the two caps
// differ by 65x rather than sharing one constant.
const MAX_ERROR_BODY_DECODE_BYTES = 65536
const CLIENT_ID_HASH_TAG = 'KEEPER_SECRETS_MANAGER_CLIENT_ID' // Tag for hashing the client key to client id

let keeperPublicKeys: Record<number, Uint8Array>

export const initialize = (pkgVersion?: string) => {
    if (pkgVersion) {
        packageVersion = pkgVersion
    }
    let keyNumber = 7
    keeperPublicKeys = [
        'BK9w6TZFxE6nFNbMfIpULCup2a8xc6w2tUTABjxny7yFmxW0dAEojwC6j6zb5nTlmb1dAx8nwo3qF7RPYGmloRM',
        'BKnhy0obglZJK-igwthNLdknoSXRrGB-mvFRzyb_L-DKKefWjYdFD2888qN1ROczz4n3keYSfKz9Koj90Z6w_tQ',
        'BAsPQdCpLIGXdWNLdAwx-3J5lNqUtKbaOMV56hUj8VzxE2USLHuHHuKDeno0ymJt-acxWV1xPlBfNUShhRTR77g',
        'BNYIh_Sv03nRZUUJveE8d2mxKLIDXv654UbshaItHrCJhd6cT7pdZ_XwbdyxAOCWMkBb9AZ4t1XRCsM8-wkEBRg',
        'BA6uNfeYSvqagwu4TOY6wFK4JyU5C200vJna0lH4PJ-SzGVXej8l9dElyQ58_ljfPs5Rq6zVVXpdDe8A7Y3WRhk',
        'BMjTIlXfohI8TDymsHxo0DqYysCy7yZGJ80WhgOBR4QUd6LBDA6-_318a-jCGW96zxXKMm8clDTKpE8w75KG-FY',
        'BJBDU1P1H21IwIdT2brKkPqbQR0Zl0TIHf7Bz_OO9jaNgIwydMkxt4GpBmkYoprZ_DHUGOrno2faB7pmTR7HhuI',
        'BJFF8j-dH7pDEw_U347w2CBM6xYM8Dk5fPPAktjib-opOqzvvbsER-WDHM4ONCSBf9O_obAHzCyygxmtpktDuiE',
        'BDKyWBvLbyZ-jMueORl3JwJnnEpCiZdN7yUvT0vOyjwpPBCDf6zfL4RWzvSkhAAFnwOni_1tQSl8dfXHbXqXsQ8',
        'BDXyZZnrl0tc2jdC5I61JjwkjK2kr7uet9tZjt8StTiJTAQQmnVOYBgbtP08PWDbecxnHghx3kJ8QXq1XE68y8c',
        'BFX68cb97m9_sweGdOVavFM3j5ot6gveg6xT4BtGahfGhKib-zdZyO9pwvv1cBda9ahkSzo1BQ4NVXp9qRyqVGU',
        'BNhngQqTT1bPKxGuB6FhbPTAeNVFl8PKGGSGo5W06xWIReutm6ix6JPivqnbvkydY-1uDQTr-5e6t70G01Bb5JA'
    ].reduce((keys, key) => {
        keys[keyNumber++] = webSafe64ToBytes(key)
        return keys
    }, {})
}

export type SecretManagerOptions = {
    storage: KeyValueStorage
    queryFunction?: (url: string, transmissionKey: TransmissionKey, payload: EncryptedPayload, allowUnverifiedCertificate?: boolean, timeoutMs?: number) => Promise<KeeperHttpResponse>
    allowUnverifiedCertificate?: boolean
    serverPublicKey?: string
    serverPublicKeyId?: string
    // Override the sleep between throttle retries (primarily for tests). Defaults to setTimeout.
    throttleSleep?: (milliseconds: number) => Promise<void>
    // Called for each item skipped because it could not be decrypted (currently: folders from
    // getFolders). Optional and additive: existing callers see no behavior change.
    // Throw from this callback to abort the call instead of returning a partial result (fail closed).
    onDecryptionError?: (info: KeeperDecryptionErrorInfo) => void
    requestTimeoutMs?: number
    /**
     * The OIDC token for a config with authType 'oauth'. Pass a string, or a function that returns a
     * string or a Promise of a string. The SDK calls the function for each request attempt. If you
     * do not pass this option, the SDK on Node reads KSM_OIDC_TOKEN_FILE, then KSM_OIDC_TOKEN.
     * In the browser, you must pass this option.
     */
    oidcToken?: string | (() => string | Promise<string>)
}

// Error classes live in a dependency-free module (errors.ts) to avoid a circular import with
// utils.ts/platform code that throws them; re-exported here so the public API is unchanged.
export {KeeperError, KeeperThrottleError, KeeperCryptoError, KeeperStorageError} from './errors'
export type {KeeperCryptoFailureReason, KeeperDecryptionErrorInfo} from './errors'

// Returns a jitter multiplier in [0, 0.25). One-sided so the delay never drops below the
// computed floor (retrying too soon just re-triggers the throttle); kept separate so
// concurrent clients desynchronize their retries. Unit tests exercise throttleDelay with a
// pinned jitter.
export const throttleJitter = (): number => Math.random() * 0.25

// Server error envelopes use `result_code` in newer responses and the legacy `error` field in
// older ones for the same discriminator; both throttle and key-rotation detection need whichever
// one is present, so this is shared rather than duplicated at each call site.
const resultCode = (obj: any): unknown => obj?.result_code ?? obj?.error

/**
 * If `body` is a backend throttle error (`result_code`/`error` === "throttled") returns its
 * `retry_after` in seconds (>= 0, capped at MAX_THROTTLE_DELAY_SEC); otherwise returns `null`
 * so the caller falls through to normal error handling. Non-JSON / non-object bodies return
 * `null`.
 */
export const parseThrottle = (body: string): number | null => {
    let obj: any
    try {
        obj = JSON.parse(body)
    } catch {
        return null
    }
    if (!obj || typeof obj !== 'object') {
        return null
    }
    if (resultCode(obj) !== 'throttled') {
        return null
    }
    const retryAfter = Number(obj.retry_after)
    return Number.isFinite(retryAfter) && retryAfter > 0 ? Math.min(retryAfter, MAX_THROTTLE_DELAY_SEC) : 0
}

/**
 * Computes the backoff delay (milliseconds) for a 0-based `attempt`: `retryAfter` seconds when
 * provided (> 0), otherwise exponential backoff (BASE_THROTTLE_DELAY_SEC * 2**attempt -> 11, 22,
 * 44, 88, 176s). The `jitter` fraction (typically in [0, 0.25)) is then applied.
 */
export const throttleDelay = (attempt: number, retryAfter: number, jitter: number = throttleJitter()): number => {
    const baseSec = retryAfter > 0 ? retryAfter : BASE_THROTTLE_DELAY_SEC * Math.pow(2, attempt)
    const sec = baseSec + baseSec * jitter
    return Math.max(sec, 0) * 1000
}

export type QueryOptions = {
    recordsFilter?: string[]
    foldersFilter?: string[]
    requestLinks?: boolean
}

export type CreateOptions = {
    folderUid: string
    subFolderUid?: string
}

export type UpdateOptions = {
    transactionType?: UpdateTransactionType
    links2Remove?: string[]
}

export enum UpdateTransactionType {
    General = "general",
    Rotation = "rotation"
}

type AnyPayload =
    GetPayload
    | DeletePayload
    | DeleteFolderPayload
    | UpdatePayload
    | CompleteTransactionPayload
    | CreatePayload
    | CreateFolderPayload
    | UpdateFolderPayload
    | FileUploadPayload

type CommonPayload = {
    clientVersion: string
    clientId: string
}

type GetPayload = CommonPayload & {
    publicKey?: string   // passed once when binding
    requestedRecords?: string[] // only return these records
    requestedFolders?: string[] // only return these folders
    requestLinks?: boolean
}

type DeletePayload = CommonPayload & {
    recordUids: string[]
}

type DeleteFolderPayload = CommonPayload & {
    folderUids: string[]
    forceDeletion: boolean
}

type UpdatePayload = CommonPayload & {
    recordUid: string
    data: string
    revision: number
    transactionType?: UpdateTransactionType
    links2Remove?: string[]
}

type CompleteTransactionPayload = CommonPayload & {
    recordUid: string
}

type CreatePayload = CommonPayload & {
    recordUid: string
    recordKey: string
    folderUid: string
    folderKey?: string   // absent for an NSF (Keeper Drive) record, whose recordKey is already wrapped with the folder key
    data: string,
    subFolderUid?: string
}

type CreateFolderPayload = CommonPayload & {
    folderUid: string
    sharedFolderUid: string
    sharedFolderKey: string
    data: string
    parentUid?: string
}

type UpdateFolderPayload = CommonPayload & {
    folderUid: string
    data: string
}

type FileUploadPayload = CommonPayload & {
    fileRecordUid: string
    fileRecordKey: string
    fileRecordData: string
    ownerRecordUid: string
    ownerRecordData: string
    ownerRecordRevision: number
    linkKey: string
    fileSize: number
}

type SecretsManagerDeleteResponseRecord = {
    errorMessage: string
    recordUid: string
    responseCode: string
}

type SecretsManagerDeleteResponseFolder =  {
    errorMessage: string
    folderUid: string
    responseCode: string
}

type SecretsManagerResponseFolder = {
    folderUid: string
    folderKey: string
    data: string
    parent: string
    revision: number
    records: SecretsManagerResponseRecord[]
}

type SecretsManagerResponseRecord = {
    recordUid: string
    recordKey: string
    data: string
    revision: number
    files: SecretsManagerResponseFile[]
    innerFolderUid: string
    links?: KeeperRecordLinkRaw[]
}

type KeeperRecordLinkRaw = {
    recordUid: string
    data?: string
    path?: string
}

type SecretsManagerResponseFile = {
    fileUid: string
    fileKey: string
    data: string
    url: string
    thumbnailUrl: string
}

type SecretsManagerResponse = {
    appData: string
    encryptedAppKey?: string  // received only on the first response
    appOwnerPublicKey?: string   // received only on the first response
    folders: SecretsManagerResponseFolder[]
    records: SecretsManagerResponseRecord[]
    expiresOn: number
    warnings: string[]
    extra?: {}
}

type SecretsManagerDeleteResponse = {
    records: SecretsManagerDeleteResponseRecord[]
    folders: SecretsManagerDeleteResponseFolder[]
}

type SecretsManagerAddFileResponse = {
    url: string
    parameters: string
    successStatusCode: number
}

export type KeeperSecrets = {
    appData: {
        title: string
        type: string
    }
    expiresOn?: Date
    records: KeeperRecord[]
    warnings?: string[]
    extra?: {}
}

export type KeeperRecord = {
    recordUid: string
    folderUid?: string
    innerFolderUid?: string
    data: any
    revision: number
    files?: KeeperFile[]
    links?: KeeperRecordLinkRaw[]
    isDrive?: boolean   // true when the record sits in an NSF (Keeper Drive) folder
}

export type KeeperFolder = {
    folderUid: string
    parentUid?: string
    name?: string
    // Which cipher this folder's own key and data use. Not a folder-kind marker: a classic
    // subfolder written by another SDK's earlier 18.0.0 build is GCM too, so do not read this
    // as "Keeper Drive folder".
    // On a top-level folder it names only the data cipher. The app key always wraps that folder
    // key with GCM.
    useGcm?: boolean
    // The complete decrypted folder JSON, for example the name and the color. updateFolder copies
    // it and changes only the name, so the other fields stay.
    data?: Record<string, unknown>
    isDrive?: boolean   // true for an NSF (Keeper Drive) folder; only getFolders(options, true) sets it
}

export type KeeperFile = {
    fileUid: string
    data: any
    url?: string
    thumbnailUrl?: string
}

export type KeeperFileUpload = {
    name: string
    title: string
    type?: string
    data: Uint8Array
}

type KeeperApiError = {
    error?: string
    result_code?: string
    key_id?: number
}

export class KeeperRecordLink {
    readonly recordUid: string
    readonly data: string | undefined
    readonly path: string | undefined
    private readonly ownerRecordUid: string

    constructor(raw: KeeperRecordLinkRaw, ownerRecordUid: string) {
        this.recordUid = raw.recordUid
        this.data = raw.data
        this.path = raw.path
        this.ownerRecordUid = ownerRecordUid
    }

    toString(): string {
        return `[KeeperRecordLink: recordUid=${this.recordUid}, path=${this.path}]`
    }

    private _parseJsonData(): Record<string, unknown> | null {
        const decoded = this.getDecodedData()
        if (decoded == null) return null
        if (!decoded.startsWith('{') && !decoded.startsWith('[')) return null
        try {
            const parsed = JSON.parse(decoded)
            return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
                ? parsed as Record<string, unknown>
                : null
        } catch {
            return null
        }
    }

    private _getBooleanValue(key: string, checkAllowedSettings = false): boolean {
        const parsed = this._parseJsonData()
        if (parsed == null) return false
        const value = parsed[key]
        if (typeof value === 'boolean') return value
        if (checkAllowedSettings) {
            const allowedSettings = parsed['allowedSettings']
            if (typeof allowedSettings === 'object' && allowedSettings !== null) {
                const nested = (allowedSettings as Record<string, unknown>)[key]
                if (typeof nested === 'boolean') return nested
            }
        }
        return false
    }

    private _getIntValue(key: string): number | null {
        const parsed = this._parseJsonData()
        const value = parsed ? parsed[key] : undefined
        return typeof value === 'number' && !Number.isNaN(value) ? Math.trunc(value) : null
    }

    // The leading-character check alone is not enough: encrypted data has roughly a 1-in-128
    // chance of coincidentally decoding to a leading '{' or '[' byte, which would otherwise get
    // misread as plaintext JSON. Requiring an actual successful parse closes that gap.
    private static _isReadableJson(text: string): boolean {
        if (!(text.startsWith('{') || text.startsWith('['))) return false
        try {
            JSON.parse(text)
            return true
        } catch {
            return false
        }
    }

    private static _isPrintableText(text: string): boolean {
        if (!text) return false
        const sample = text.slice(0, 100)
        let printable = 0
        for (const c of sample) {
            const code = c.charCodeAt(0)
            if ((code >= 0x20 && code <= 0x7e) || c === '\n' || c === '\r' || c === '\t') printable++
        }
        return printable / sample.length > 0.9
    }

    private static _parseJsonToRecord(jsonStr: string): Record<string, unknown> | null {
        try {
            const parsed = JSON.parse(jsonStr)
            return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
                ? parsed as Record<string, unknown>
                : null
        } catch {
            return null
        }
    }

    isAdminUser(): boolean { return this._getBooleanValue('is_admin') }
    isLaunchCredential(): boolean { return this._getBooleanValue('is_launch_credential') }
    isIamUser(): boolean { return this._getBooleanValue('is_iam_user') }
    belongsTo(): boolean { return this._getBooleanValue('belongs_to') }
    noUpdateServices(): boolean { return this._getBooleanValue('no_update_services') }
    allowsRotation(): boolean { return this._getBooleanValue('rotation', true) }
    allowsConnections(): boolean { return this._getBooleanValue('connections', true) }
    allowsPortForwards(): boolean { return this._getBooleanValue('portForwards', true) }
    allowsSessionRecording(): boolean { return this._getBooleanValue('sessionRecording', true) }
    allowsTypescriptRecording(): boolean { return this._getBooleanValue('typescriptRecording', true) }
    allowsRemoteBrowserIsolation(): boolean { return this._getBooleanValue('remoteBrowserIsolation', true) }
    aiEnabled(): boolean { return this._getBooleanValue('aiEnabled', true) }
    aiSessionTerminate(): boolean { return this._getBooleanValue('aiSessionTerminate', true) }
    rotatesOnTermination(): boolean { return this._getBooleanValue('rotateOnTermination') }

    getLinkDataVersion(): number | null { return this._getIntValue('version') }

    getDecodedData(): string | null {
        if (this.data == null) return null
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(this.data)) return null
        try {
            return platform.bytesToString(platform.base64ToBytes(this.data))
        } catch {
            return null
        }
    }

    hasReadableData(): boolean {
        const decoded = this.getDecodedData()
        return decoded != null && KeeperRecordLink._isReadableJson(decoded)
    }

    mightBeEncrypted(): boolean {
        return this.path === 'ai_settings' || this.path === 'jit_settings'
    }

    hasEncryptedData(): boolean {
        const decoded = this.getDecodedData()
        if (decoded == null) return false
        if (KeeperRecordLink._isReadableJson(decoded)) return false
        return !KeeperRecordLink._isPrintableText(decoded)
    }

    async getDecryptedData(recordKey?: Uint8Array): Promise<string | null> {
        if (this.data == null) return null
        try {
            const encrypted = platform.base64ToBytes(this.data)
            const decrypted = recordKey
                ? await platform.decryptWithKey(encrypted, recordKey)
                : await platform.decrypt(encrypted, this.ownerRecordUid)
            return platform.bytesToString(decrypted)
        } catch {
            return null
        }
    }

    async getLinkData(recordKey?: Uint8Array): Promise<Record<string, unknown> | null> {
        const decoded = this.getDecodedData()
        if (decoded == null) return null
        if (KeeperRecordLink._isReadableJson(decoded)) {
            const parsed = KeeperRecordLink._parseJsonToRecord(decoded)
            if (parsed != null) return parsed
        }
        const decrypted = await this.getDecryptedData(recordKey)
        if (decrypted == null) return null
        return KeeperRecordLink._parseJsonToRecord(decrypted)
    }

    async getAiSettingsData(recordKey?: Uint8Array): Promise<Record<string, unknown> | null> {
        return this.getSettingsForPath('ai_settings', recordKey)
    }

    async getJitSettingsData(recordKey?: Uint8Array): Promise<Record<string, unknown> | null> {
        return this.getSettingsForPath('jit_settings', recordKey)
    }

    async getMetaData(recordKey?: Uint8Array): Promise<Record<string, unknown> | null> {
        return this.getSettingsForPath('meta', recordKey)
    }

    async getSettingsForPath(settingsPath: string, recordKey?: Uint8Array): Promise<Record<string, unknown> | null> {
        if (this.path !== settingsPath) return null
        return this.getLinkData(recordKey)
    }

    getAllowedSettings(): Record<string, unknown> {
        const parsed = this._parseJsonData()
        const s = parsed ? parsed['allowedSettings'] : undefined
        return (typeof s === 'object' && s !== null && !Array.isArray(s))
            ? s as Record<string, unknown>
            : {}
    }

    getRotationSettings(): Record<string, unknown> | null {
        const parsed = this._parseJsonData()
        const s = parsed ? parsed['rotation_settings'] : undefined
        return (typeof s === 'object' && s !== null && !Array.isArray(s))
            ? s as Record<string, unknown>
            : null
    }
}

export function getLinks(record: KeeperRecord): KeeperRecordLink[] {
    const raw = record.links || []
    return raw
        .filter(link => typeof link.recordUid === 'string' && link.recordUid.length > 0)
        .map(link => new KeeperRecordLink(link, record.recordUid))
}

const getUidBytes = (): Uint8Array => {
    const dash = new Uint8Array([0b1111_1000, 0b0111_1111])
    let bytes = new Uint8Array(16)
    for (let i = 0; i < 8; i++) {
        bytes = platform.getRandomBytes(16) as Uint8Array<ArrayBuffer>
        if ((dash[0] & bytes[0]) != dash[0]) break
    }
    if ((dash[0] & bytes[0]) == dash[0])
        bytes[0] = bytes[0] & dash[1]

    return bytes
}

// Only the exact value 'oauth' marks an OIDC config. A case or space variant of it is an error, so
// the SDK does not sign requests for a mistyped OIDC config. Other values sign as before.
const isOidcStorage = async (storage: KeyValueStorage): Promise<boolean> => {
    const authType = await storage.getString(KEY_AUTH_TYPE)
    if (authType === AUTH_TYPE_OIDC) {
        return true
    }
    if (typeof authType === 'string' && authType.trim().toLowerCase() === AUTH_TYPE_OIDC) {
        throw new KeeperError("The authType in the configuration must be 'oauth' in lowercase, with no spaces")
    }
    return false
}

const oidcOwnerKeyWarned = new WeakSet<KeyValueStorage>()

// Checked before any key export or request: an OIDC config has no private key to fall back on, so
// a missing clientId or appKey would otherwise surface as an unrelated crypto error.
const assertOidcStorage = async (storage: KeyValueStorage): Promise<void> => {
    if (!await storage.getString(KEY_CLIENT_ID)) {
        throw new KeeperError('The OIDC configuration is missing clientId')
    }
    if (!await storage.getBytes(KEY_APP_KEY)) {
        throw new KeeperError('The OIDC configuration is missing appKey')
    }
    if (!await storage.getString(KEY_OWNER_PUBLIC_KEY) && !oidcOwnerKeyWarned.has(storage)) {
        oidcOwnerKeyWarned.add(storage)
        console.warn('WARNING: The OIDC configuration has no appOwnerPublicKey. Reads work, but creating records in classic shared folders and uploading files will fail.')
    }
}

// Order: the oidcToken option, then KSM_OIDC_TOKEN_FILE, then KSM_OIDC_TOKEN (Node only). Runs for
// every attempt so a rotated token is never reused. An oidcToken of undefined counts as not passed.
// Returns the trimmed token. Messages name the source, never the value. An error that the oidcToken
// function or the platform throws passes through unchanged.
const resolveOidcToken = async (option: SecretManagerOptions['oidcToken']): Promise<string> => {
    let token: string
    let source: string
    if (option === undefined) {
        if (!platform.oidcTokenFromEnvironment) {
            throw new KeeperError('No OIDC token source is configured. Pass the oidcToken option')
        }
        const value: unknown = await platform.oidcTokenFromEnvironment()
        if (typeof value !== 'string' || value.trim() === '') {
            throw new KeeperError('No OIDC token source is configured. Pass oidcToken, or set KSM_OIDC_TOKEN_FILE or KSM_OIDC_TOKEN')
        }
        token = value
        source = 'The OIDC token from KSM_OIDC_TOKEN_FILE or KSM_OIDC_TOKEN'
    } else if (typeof option === 'function') {
        const value: unknown = await option()
        if (typeof value !== 'string') {
            throw new KeeperError('The oidcToken function did not return a string')
        }
        token = value
        source = 'The token returned by the oidcToken function'
    } else if (typeof option === 'string') {
        token = option
        source = 'The oidcToken option'
    } else {
        throw new KeeperError('The oidcToken option is not a string or a function')
    }
    const trimmed = token.trim()
    if (trimmed === '') {
        throw new KeeperError(typeof option === 'function'
            ? 'The oidcToken function returned an empty token'
            : 'The oidcToken option is empty')
    }
    // The Node platform checks the shape of an environment token itself. This check also covers
    // a custom platform.
    if (!isOidcTokenShape(trimmed)) {
        throw new KeeperError(`${source} is not a signed JWT (${OIDC_TOKEN_RULE})`)
    }
    return trimmed
}

const prepareGetPayload = async (storage: KeyValueStorage, queryOptions?: QueryOptions): Promise<GetPayload> => {
    if (await isOidcStorage(storage)) {
        await assertOidcStorage(storage)
    }
    const clientId = await storage.getString(KEY_CLIENT_ID)
    if (!clientId) {
        throw new Error('Client Id is missing from the configuration')
    }
    const payload: GetPayload = {
        clientVersion: 'ms' + packageVersion,
        clientId: clientId
    }
    const appKey = await storage.getBytes(KEY_APP_KEY)
    if (!appKey) {
        const publicKey = await platform.exportPublicKey(KEY_PRIVATE_KEY, storage)
        payload.publicKey = platform.bytesToBase64(publicKey)
    }
    if (queryOptions?.recordsFilter) {
        payload.requestedRecords = queryOptions.recordsFilter
    }
    if (queryOptions?.foldersFilter) {
        payload.requestedFolders = queryOptions.foldersFilter
    }
    if( queryOptions?.requestLinks) {
        payload.requestLinks = queryOptions.requestLinks
    }
    return payload
}

// Runs first in each payload builder and before any config write. An OIDC config with a missing
// value fails here with a KeeperError. Other configs go on to their own checks.
const assertOidcIfNeeded = async (storage: KeyValueStorage): Promise<boolean> => {
    const oidc = await isOidcStorage(storage)
    if (oidc) {
        await assertOidcStorage(storage)
    }
    return oidc
}

const prepareUpdatePayload = async (storage: KeyValueStorage, record: KeeperRecord, updateOptions?: UpdateOptions): Promise<UpdatePayload> => {
    await assertOidcIfNeeded(storage)
    const clientId = await storage.getString(KEY_CLIENT_ID)
    if (!clientId) {
        throw new Error('Client Id is missing from the configuration')
    }
    const {transactionType, links2Remove} = updateOptions ?? {}
    if (links2Remove && links2Remove.length > 0) {
        const fields = record.data.fields;
        const fileRef = fields.find(x => x.type == 'fileRef');
        if (fileRef) {
            fileRef.value = fileRef.value.filter(uid => !links2Remove.includes(uid));
            if (fileRef.value.length === 0) {
                record.data.fields = fields.filter(x => x.type != 'fileRef');
            }
        }
    }
    const recordBytes = platform.stringToBytes(JSON.stringify(record.data))
    const encryptedRecord = await platform.encrypt(recordBytes, record.recordUid || KEY_APP_KEY)
    const payload: UpdatePayload = {
        clientVersion: 'ms' + packageVersion,
        clientId: clientId,
        recordUid: record.recordUid,
        data: webSafe64FromBytes(encryptedRecord),
        revision: record.revision
    }
    if (transactionType) {
        payload.transactionType = transactionType
    }
    if (links2Remove && links2Remove.length > 0) {
        payload.links2Remove = links2Remove
    }
    return payload
}

const prepareCompleteTransactionPayload = async (storage: KeyValueStorage, recordUid: string): Promise<CompleteTransactionPayload> => {
    await assertOidcIfNeeded(storage)
    const clientId = await storage.getString(KEY_CLIENT_ID)
    if (!clientId) {
        throw new Error('Client Id is missing from the configuration')
    }
    const payload: CompleteTransactionPayload =  {
        clientVersion: 'ms' + packageVersion,
        clientId: clientId,
        recordUid: recordUid,
    }
    return payload
}

const prepareDeletePayload = async (storage: KeyValueStorage, recordUids: string[]): Promise<DeletePayload> => {
    await assertOidcIfNeeded(storage)
    const clientId = await storage.getString(KEY_CLIENT_ID)
    if (!clientId) {
        throw new Error('Client Id is missing from the configuration')
    }
    return {
        clientVersion: 'ms' + packageVersion,
        clientId: clientId,
        recordUids: recordUids
    }
}

const prepareDeleteFolderPayload = async (storage: KeyValueStorage, folderUids: string[], forceDeletion: boolean = false): Promise<DeleteFolderPayload> => {
    await assertOidcIfNeeded(storage)
    const clientId = await storage.getString(KEY_CLIENT_ID)
    if (!clientId) {
        throw new Error('Client Id is missing from the configuration')
    }
    return {
        clientVersion: 'ms' + packageVersion,
        clientId: clientId,
        folderUids: folderUids,
        forceDeletion: forceDeletion
    }
}

const DRIVE_FOLDER_CREATE_REFUSED = 'Unable to create folder - the SDK cannot create a folder in an NSF (Keeper Drive) folder.'
const DRIVE_FOLDER_UPDATE_REFUSED = 'Unable to update folder - the SDK cannot update an NSF (Keeper Drive) folder.'

const DRIVE_FOLDER_HINT = 'An NSF (Keeper Drive) folder must be shared directly to the application and hold at least one record.'

const OIDC_OWNER_KEY_MISSING = 'The OIDC configuration has no appOwnerPublicKey. The SDK needs it to create a record in a classic shared folder or to upload a file.'

// create_secret rejects an NSF record body shorter than 412 encrypted bytes: 384 padded bytes plus
// the 12-byte nonce and 16-byte tag. Spaces keep the padded JSON parseable.
const padDriveRecord = (recordBytes: Uint8Array): Uint8Array => {
    const padded = new Uint8Array(Math.ceil(Math.max(384, recordBytes.length) / 16) * 16).fill(0x20)
    padded.set(recordBytes)
    return padded
}

// driveKeyUid is set for a record created in an NSF folder: the record key is wrapped with that
// folder's key (AES-GCM) and the owner public key is not used.
const prepareCreatePayload = async (storage: KeyValueStorage, createOptions: CreateOptions, recordData: any, driveKeyUid?: string): Promise<CreatePayload> => {
    await assertOidcIfNeeded(storage)
    const clientId = await storage.getString(KEY_CLIENT_ID)
    if (!clientId) {
        throw new Error('Client Id is missing from the configuration')
    }
    if (driveKeyUid) {
        const driveRecordKey = platform.getRandomBytes(32)
        return {
            clientVersion: 'ms' + packageVersion,
            clientId: clientId,
            recordUid: webSafe64FromBytes(getUidBytes()),
            recordKey: platform.bytesToBase64(await platform.encrypt(driveRecordKey, driveKeyUid)),
            folderUid: createOptions.folderUid,
            data: webSafe64FromBytes(await platform.encryptWithKey(padDriveRecord(platform.stringToBytes(JSON.stringify(recordData))), driveRecordKey)),
            subFolderUid: createOptions.subFolderUid
        }
    }
    const ownerPublicKey = await storage.getBytes(KEY_OWNER_PUBLIC_KEY)
    if (!ownerPublicKey) {
        if (await isOidcStorage(storage)) {
            throw new KeeperError(OIDC_OWNER_KEY_MISSING)
        }
        throw new Error('Application owner public key is missing from the configuration')
    }
    const recordBytes = platform.stringToBytes(JSON.stringify(recordData))
    const recordKey = platform.getRandomBytes(32)
    const recordUid = getUidBytes()
    const encryptedRecord = await platform.encryptWithKey(recordBytes, recordKey)
    const encryptedRecordKey = await platform.publicEncrypt(recordKey, ownerPublicKey)
    const encryptedFolderKey = await platform.encrypt(recordKey, createOptions.folderUid)
    return {
        clientVersion: 'ms' + packageVersion,
        clientId: clientId,
        recordUid: webSafe64FromBytes(recordUid),
        recordKey: platform.bytesToBase64(encryptedRecordKey),
        folderUid: createOptions.folderUid,
        folderKey: platform.bytesToBase64(encryptedFolderKey),
        data: webSafe64FromBytes(encryptedRecord),
        subFolderUid: createOptions.subFolderUid
    }
}

const prepareCreateFolderPayload = async (storage: KeyValueStorage, createOptions: CreateOptions, folderName: string): Promise<CreateFolderPayload> => {
    await assertOidcIfNeeded(storage)
    const clientId = await storage.getString(KEY_CLIENT_ID)
    if (!clientId) {
        throw new Error('Client Id is missing from the configuration')
    }
    const folderDataBytes = platform.stringToBytes(JSON.stringify({
        name: folderName
    }))
    const folderKey = platform.getRandomBytes(32)
    const folderUid = getUidBytes()
    // CBC on purpose, for the classic shared folder this call targets. Do not switch it to GCM: the
    // server accepts a GCM key here but stores it under the CBC key type, and Commander and 17.x
    // readers then cannot unwrap the subfolder (it shows a blank name). GCM is only for a Keeper
    // Drive parent, which needs its own detection and payload.
    const encryptedFolderData = await platform.encryptWithKey(folderDataBytes, folderKey, true)
    const encryptedFolderKey = await platform.encrypt(folderKey, createOptions.folderUid, undefined, true)
    return {
        clientVersion: 'ms' + packageVersion,
        clientId: clientId,
        folderUid: webSafe64FromBytes(folderUid),
        sharedFolderUid: createOptions.folderUid,
        sharedFolderKey: webSafe64FromBytes(encryptedFolderKey),
        data: webSafe64FromBytes(encryptedFolderData),
        parentUid: createOptions.subFolderUid
    }
}

// True for a non-null object that is not an array, for example a parsed JSON object.
const isPlainJsonObject = (value: unknown): value is Record<string, unknown> =>
    typeof value === 'object' && value !== null && !Array.isArray(value)

// Supply the complete folderData to keep its other fields. Without it, the payload holds only the name.
const prepareUpdateFolderPayload = async (storage: KeyValueStorage, folderUid: string, folderName: string, useGcm?: boolean, folderData?: Record<string, unknown>): Promise<UpdateFolderPayload> => {
    await assertOidcIfNeeded(storage)
    const clientId = await storage.getString(KEY_CLIENT_ID)
    if (!clientId) {
        throw new Error('Client Id is missing from the configuration')
    }
    // A JSON copy keeps every key, including an own "__proto__" key, and does not change folderData.
    // Do not use object spread here: the es6 build target compiles it to Object.assign, which
    // drops an own "__proto__" key.
    const updatedData = JSON.parse(JSON.stringify(folderData ?? {}))
    updatedData.name = folderName
    const folderDataBytes = platform.stringToBytes(JSON.stringify(updatedData))
    // Must match the cipher the folder was written with: CBC data on a GCM folder is read back corrupted.
    const encryptedFolderData = await platform.encrypt(folderDataBytes, folderUid, undefined, !useGcm)
    return {
        clientVersion: 'ms' + packageVersion,
        clientId: clientId,
        folderUid: folderUid,
        data: webSafe64FromBytes(encryptedFolderData)
    }
}

const prepareFileUploadPayload = async (storage: KeyValueStorage, ownerRecord: KeeperRecord, file: KeeperFileUpload): Promise<{
    payload: FileUploadPayload,
    encryptedFileData: Uint8Array
}> => {
    await assertOidcIfNeeded(storage)
    const clientId = await storage.getString(KEY_CLIENT_ID)
    if (!clientId) {
        throw new Error('Client Id is missing from the configuration')
    }
    const ownerPublicKey = await storage.getBytes(KEY_OWNER_PUBLIC_KEY)
    if (!ownerPublicKey) {
        if (await isOidcStorage(storage)) {
            throw new KeeperError(OIDC_OWNER_KEY_MISSING)
        }
        throw new Error('Application owner public key is missing from the configuration')
    }
    const fileData = {
        name: file.name,
        size: file.data.length,
        title: file.title,
        lastModified: new Date().getTime(),
        type: file.type
    }
    const fileRecordBytes = platform.stringToBytes(JSON.stringify(fileData))
    const fileRecordKey = platform.getRandomBytes(32)
    const fileRecordUid = webSafe64FromBytes(platform.getRandomBytes(16))
    const encryptedFileRecord = await platform.encryptWithKey(fileRecordBytes, fileRecordKey)
    const encryptedFileRecordKey = await platform.publicEncrypt(fileRecordKey, ownerPublicKey)
    const encryptedLinkKey = await platform.encrypt(fileRecordKey, ownerRecord.recordUid || KEY_APP_KEY)
    const encryptedFileData = await platform.encryptWithKey(file.data, fileRecordKey)

    let fileRef = ownerRecord.data.fields.find(x => x.type == 'fileRef')
    if (fileRef) {
        fileRef.value.push(fileRecordUid)
    } else {
        fileRef = {type: 'fileRef', value: [fileRecordUid]}
        ownerRecord.data.fields.push(fileRef)
    }
    const ownerRecordBytes = platform.stringToBytes(JSON.stringify(ownerRecord.data))
    const encryptedOwnerRecord = await platform.encrypt(ownerRecordBytes, ownerRecord.recordUid || KEY_APP_KEY)

    return {
        payload: {
            clientVersion: 'ms' + packageVersion,
            clientId: clientId,
            fileRecordUid: fileRecordUid,
            fileRecordKey: platform.bytesToBase64(encryptedFileRecordKey),
            fileRecordData: webSafe64FromBytes(encryptedFileRecord),
            ownerRecordUid: ownerRecord.recordUid,
            ownerRecordData: webSafe64FromBytes(encryptedOwnerRecord),
            ownerRecordRevision: ownerRecord.revision,
            linkKey: platform.bytesToBase64(encryptedLinkKey),
            fileSize: encryptedFileData.length
        },
        encryptedFileData
    }
}

export const postFunction = async (url: string, transmissionKey: TransmissionKey, payload: EncryptedPayload, allowUnverifiedCertificate?: boolean, timeoutMs?: number): Promise<KeeperHttpResponse> => {
    return platform.post(url, payload.payload,
        {
            PublicKeyId: transmissionKey.publicKeyId.toString(),
            TransmissionKey: platform.bytesToBase64(transmissionKey.encryptedKey),
            Authorization: authorizationHeader(payload)
        }, allowUnverifiedCertificate, timeoutMs)
}

// A stored id outside the bundled table (e.g. an older SDK build persisted an unvalidated
// server-suggested key) must not permanently block every request. Falling back to this default
// key for that one call, instead of throwing, means the request still goes out and a future
// rotation hint (or a caller re-pinning a valid pair) can steer storage back to a valid id. This
// fallback is never persisted here - generateTransmissionKey is a read, and writing here could
// race a concurrent custom-key pin or a concurrent rotation write.
const DEFAULT_KEY_NUMBER = 7

// Serializes every read and write of the serverPublicKey/serverPublicKeyId pair against one
// queue per storage instance, closing the torn-pair race two concurrent calls sharing one
// SecretsManager/storage instance could otherwise hit (reproduced in 24 of 60 trials before
// this existed). Mirrors localConfigStorage.ts's mutateAndPersist chaining, minus its snapshot/
// rollback - there's no single in-memory blob to roll back, the invariant spans two storage keys
// across several call sites. A WeakMap, not a Map: keeper.ts doesn't own a storage instance's
// lifecycle, so a plain Map would leak one entry per instance forever.
//
// Scoped to same-process concurrency only. Two processes or tabs sharing one physical config is
// a separate, unclosed concern - most storage backends already do a non-transactional whole-
// config overwrite on every save regardless of this key pair, and each instance normally owns
// its own config anyway. Documented as an accepted boundary, not fixed.
const pendingServerKeyOperations = new WeakMap<KeyValueStorage, Promise<unknown>>()

// Generous vs. a normal storage round trip; only guards against a genuine hang (a caller-
// supplied or cloud KeyValueStorage backend that never settles), not slow-but-alive storage.
const SERIALIZED_STORAGE_OP_TIMEOUT_MS = 30_000

const serializeOn = <T>(storage: KeyValueStorage, fn: () => Promise<T>): Promise<T> => {
    const pending = pendingServerKeyOperations.get(storage) ?? Promise.resolve()
    const operation = pending.then(fn)
    // Chain variable only, never the caller's own await: a rejection here becomes a resolved
    // undefined so it can't poison later calls, and a timeout races out a hung predecessor so it
    // can't wedge the queue forever (at the cost of no longer serializing against it once the
    // timer wins). The timer is armed inside `pending.then(...)`, once this call's own turn
    // actually begins, not at the moment serializeOn() is called - arming it eagerly meant queue
    // backlog burned down the same clock meant to catch a genuinely hung fn(), so a call still
    // legitimately waiting behind others (not stuck) could have the mutex released out from
    // under it before its predecessor had even started running.
    let timer: ReturnType<typeof setTimeout>
    const settled = operation.then(() => undefined, () => undefined)
    const chained = pending.then(() => Promise.race([settled, new Promise<undefined>(resolve => {
        timer = setTimeout(() => resolve(undefined), SERIALIZED_STORAGE_OP_TIMEOUT_MS)
    })]))
    chained.then(() => clearTimeout(timer))
    pendingServerKeyOperations.set(storage, chained)
    return operation
}

// Shared by every call site that validates a caller-supplied serverPublicKeyId string. The
// postQuery rotation branch validates an already-parsed JSON number instead, a different input
// contract, so it stays separate rather than routing through this helper.
const parseServerKeyId = (serverPublicKeyId: string): number => {
    const parsedKeyId = Number(serverPublicKeyId)
    if (!Number.isInteger(parsedKeyId) || parsedKeyId <= 0) {
        throw new KeeperError(`serverPublicKeyId '${serverPublicKeyId}' must be a positive integer`)
    }
    return parsedKeyId
}

// "Not supplied" has to mean the same thing on every backend: inMemoryStorage collapses a
// stored '' back to undefined on read, but the cloud-backed KeyValueStorage implementations and
// browser secure-storage return a stored '' or null unchanged. `value` is widened to `unknown`
// because those same cloud backends round-trip a config through JSON.stringify/JSON.parse over a
// plain object, preserving a written number as a number rather than coercing it to a string - so
// a non-string value here is coerced via String(), not dropped, letting a value written before
// persistServerPublicKeyOptions guarded its own input type self-heal on the next read.
//
// Shared by KEY_SERVER_PUBLIC_KEY reads too: a corrupted, non-string serverPublicKey is now
// attempted (and fails loud) instead of silently falling back to the bundled default, matching
// how an already-string-but-garbage key has always behaved.
const readNormalizedString = async (storage: KeyValueStorage, key: string): Promise<string | undefined> => {
    const value: unknown = await storage.getString(key)
    if (value === undefined || value === null || value === '') {
        return undefined
    }
    return typeof value === 'string' ? value : String(value)
}

// This map holds a server key id that a rotation could not save, for each storage. An OIDC
// config can have no serverPublicKeyId, so a new storage starts at the default key id. In a
// read-only directory (a mounted Secret, for example), the save of the new id fails. Without
// this map, every call then starts at the default key id and fails the same way. Only OIDC
// configs add entries. A signature config still fails when the save fails.
//
// An entry applies only to the bundled keys. It applies only while the stored id is the id that
// the failed save left in storage. If another id is stored later, that stored id wins. A
// successful save removes the entry.
//
// The map also keeps a serverPublicKeyId option that an OIDC config could not save. The
// write-once rule then applies to that id, as it applies to a stored id.
const unsavedServerKeyIds = new WeakMap<KeyValueStorage, { stored: string | undefined, rotated: string }>()
// One warning for each storage, as for the missing appOwnerPublicKey.
const unsavedServerKeyIdWarned = new WeakSet<KeyValueStorage>()
const warnUnsavedServerKeyId = (storage: KeyValueStorage): void => {
    if (!unsavedServerKeyIdWarned.has(storage)) {
        unsavedServerKeyIdWarned.add(storage)
        console.warn('WARNING: Could not save the serverPublicKeyId to the configuration. The SDK keeps the id in memory only.')
    }
}

export const generateTransmissionKey = async (storage: KeyValueStorage): Promise<TransmissionKey> => serializeOn(storage, async () => {
    const transmissionKey = platform.getRandomBytes(32)
    const keyNumberString = await readNormalizedString(storage, KEY_SERVER_PUBLIC_KEY_ID)
    const customPublicKeyB64 = await readNormalizedString(storage, KEY_SERVER_PUBLIC_KEY)
    if (customPublicKeyB64) {
        // No safe fallback for a missing or corrupted id here: falling back to a bundled key
        // would mean silently encrypting with a key the caller didn't choose. Self-heals once
        // the caller supplies serverPublicKey and serverPublicKeyId together again.
        if (!keyNumberString) {
            throw new KeeperError('Stored serverPublicKey has no paired serverPublicKeyId; configuration is inconsistent')
        }
        const keyNumber = parseServerKeyId(keyNumberString)
        const customPublicKey = webSafe64ToBytes(customPublicKeyB64)
        const encryptedKey = await platform.publicEncrypt(transmissionKey, customPublicKey)
        return { publicKeyId: keyNumber, key: transmissionKey, encryptedKey }
    }
    // The custom-key branch above returns first, because a custom key pairs only with its own
    // stored id.
    const unsaved = unsavedServerKeyIds.get(storage)
    const idString = unsaved && unsaved.stored === keyNumberString ? unsaved.rotated : keyNumberString
    const keyNumber = idString ? Number(idString) : DEFAULT_KEY_NUMBER
    const effectiveKeyNumber = keyNumber in keeperPublicKeys ? keyNumber : DEFAULT_KEY_NUMBER
    const encryptedKey = await platform.publicEncrypt(transmissionKey, keeperPublicKeys[effectiveKeyNumber])
    return {
        publicKeyId: effectiveKeyNumber,
        key: transmissionKey,
        encryptedKey: encryptedKey
    }
})

const encryptAndSignPayload = async (storage: KeyValueStorage, transmissionKey: TransmissionKey, payload: GetPayload | UpdatePayload | FileUploadPayload, oidcToken?: string): Promise<EncryptedPayload> => {
    const payloadBytes = platform.stringToBytes(JSON.stringify(payload))
    const encryptedPayload = await platform.encryptWithKey(payloadBytes, transmissionKey.key)
    if (oidcToken !== undefined) {
        // No private key exists for an OIDC client, so nothing is signed. The token is encrypted
        // under this request's transmission key and never sent in the clear.
        const encryptedToken = await platform.encryptWithKey(platform.stringToBytes(oidcToken), transmissionKey.key)
        return {payload: encryptedPayload, signature: new Uint8Array(), authorization: `EncryptedBearer ${platform.bytesToBase64(encryptedToken)}`}
    }
    const signatureBase = new Uint8Array(transmissionKey.encryptedKey.length + encryptedPayload.length)
    signatureBase.set(transmissionKey.encryptedKey, 0)
    signatureBase.set(encryptedPayload, transmissionKey.encryptedKey.length)
    const signature = await platform.sign(signatureBase, KEY_PRIVATE_KEY, storage)
    return {payload: encryptedPayload, signature}
}

// Shared by postQuery, fetchAndDecryptSecrets, and initializeStorage's custom-key token branch -
// one place for this validation and serialization instead of three.
//
// A custom key is never valid without an id (no default custom key exists to fall back to), so
// this also closes "key-only rotation leaves a stale id" and "a caller replaying a stale
// options object silently reverts a server-driven correction" for the custom-key case.
//
// Still open: the same stale-options-object problem for a bundled-table, id-only pin (no custom
// key). postQuery's rotation branch writes the server-suggested id directly; a caller replaying
// an old `{serverPublicKeyId: '7'}` object after the server rotated to '8' will revert storage
// back to '7' on its next call. No fix here that isn't worse than the gap - either mutate an
// object the caller owns, or stop treating "id differs from stored" as caller intent, which
// breaks the legitimate case of a caller actually wanting to pin a different id.
const persistServerPublicKeyOptions = async (
    storage: KeyValueStorage,
    serverPublicKey: string | undefined,
    serverPublicKeyId: string | undefined
): Promise<void> => {
    // A public key is always a non-empty base64url string; null, 0, false and NaN are reachable
    // from a plain-JavaScript caller (no compile-time check) and must mean "not supplied", not
    // "a key was supplied" - otherwise a falsy value permanently fails every request instead of
    // being ignored.
    if (typeof serverPublicKey !== 'string' || serverPublicKey === '') {
        serverPublicKey = undefined
    }
    // Same reachability as above, but a key id's non-string case still needs to reach
    // parseServerKeyId rather than collapse straight to undefined - a caller-supplied number
    // (e.g. serverPublicKeyId: 20) is a legitimate id, just the wrong JS type. Widened to
    // `unknown` only to check the real runtime type without trusting the declared one; matches
    // readNormalizedString's own coercion for an id that reached storage before this guard
    // existed, so a value is never a non-string on either side of a write from here on.
    const rawServerPublicKeyId: unknown = serverPublicKeyId
    if (rawServerPublicKeyId === null || rawServerPublicKeyId === undefined) {
        serverPublicKeyId = undefined
    } else if (typeof rawServerPublicKeyId !== 'string') {
        serverPublicKeyId = String(rawServerPublicKeyId)
    }
    if (serverPublicKey === undefined && serverPublicKeyId === undefined) {
        return
    }
    return serializeOn(storage, async () => {
        if (serverPublicKey !== undefined) {
            const [storedKey, storedKeyId] = await Promise.all([
                readNormalizedString(storage, KEY_SERVER_PUBLIC_KEY),
                readNormalizedString(storage, KEY_SERVER_PUBLIC_KEY_ID)
            ])
            // Caller replayed the key that's already pinned: a no-op, not a repin, as long as
            // some id is already established for it - either the caller's id matches what's
            // stored, or the caller left the id out and relies on what's already stored. Checked
            // before the id-required throw below, so a replay of an already-consistent pin (an
            // IL5 token re-init, a config file read back, or a key-only options object when the
            // id already lives in storage) doesn't hard-fail on a call that changes nothing.
            if (storedKey === serverPublicKey &&
                (serverPublicKeyId === undefined ? storedKeyId !== undefined : storedKeyId === serverPublicKeyId)) {
                return
            }
            if (serverPublicKeyId === undefined) {
                throw new KeeperError('serverPublicKeyId is required when serverPublicKey is supplied')
            }
            parseServerKeyId(serverPublicKeyId)
            // Key before id: a partial failure between the two writes leaves an id with no key,
            // which generateTransmissionKey's bundled-key fallback branch reads as "no custom key
            // pinned" and silently falls through to encrypting with Keeper's own key while
            // reporting the stale id - a silent security downgrade. Key-then-id instead
            // leaves a key with no id on partial failure, which the custom-key branch's own guard
            // (`if (!keyNumberString) throw`, above) fails loud on. Neither write is atomic across
            // every storage backend; this only chooses which half of a partial failure survives.
            await storage.saveString(KEY_SERVER_PUBLIC_KEY, serverPublicKey)
            await storage.saveString(KEY_SERVER_PUBLIC_KEY_ID, serverPublicKeyId)
            return
        }
        // serverPublicKeyId alone: legitimate as a rotation-hint re-send when it matches what a
        // custom key is already pinned to, or as a fresh bundled-table pin. It can never change
        // an already-pinned custom key's id on its own - once a custom key is pinned, the id and
        // key can only change together, through the branch above - closing the gap where an
        // id-only call used to silently overwrite an unrelated, arbitrary id with no validation
        // once any custom key had ever been pinned.
        const parsedKeyId = parseServerKeyId(serverPublicKeyId as string)
        const storedKey = await readNormalizedString(storage, KEY_SERVER_PUBLIC_KEY)
        if (storedKey !== undefined) {
            const storedKeyId = await readNormalizedString(storage, KEY_SERVER_PUBLIC_KEY_ID)
            if (storedKeyId === serverPublicKeyId) {
                return
            }
            throw new KeeperError(`serverPublicKeyId '${serverPublicKeyId}' does not match the already-pinned custom key's id; supply serverPublicKey and serverPublicKeyId together to change both`)
        }
        if (!(parsedKeyId in keeperPublicKeys)) {
            const supported = Object.keys(keeperPublicKeys)
            throw new KeeperError(`serverPublicKeyId ${parsedKeyId} is not supported; this SDK version supports key ids ${supported[0]}-${supported[supported.length - 1]}`)
        }
        const storedKeyId = await readNormalizedString(storage, KEY_SERVER_PUBLIC_KEY_ID)
        if (storedKeyId === undefined) {
            // Write-once: once any id exists in storage - a prior caller pin or a server-driven
            // rotation - a bare id-only option is treated as a rotation-hint replay, not caller
            // intent to change an established pin. Otherwise a caller that keeps passing its
            // original options object would permanently undo a completed rotation, paying a
            // rejected round trip on every call forever. Known cost: a caller who legitimately
            // wants to move a bundled-table pin to a different id later can't do it through this
            // branch alone once any id is stored; they'd need the key+id branch above.
            // The same id in memory needs no new save. A different id in memory (from a
            // rotation) stays when the save fails, so the option does not undo the rotation.
            const unsaved = unsavedServerKeyIds.get(storage)
            const inMemory = unsaved !== undefined && unsaved.stored === storedKeyId
            if (inMemory && unsaved.rotated === serverPublicKeyId) {
                return
            }
            try {
                await storage.saveString(KEY_SERVER_PUBLIC_KEY_ID, serverPublicKeyId as string)
            } catch (e) {
                // A signature config fails with the save error. An OIDC config keeps the id in
                // memory (see unsavedServerKeyIds).
                if (!await isOidcStorage(storage).catch(() => false)) {
                    throw e
                }
                if (!inMemory) {
                    unsavedServerKeyIds.set(storage, {stored: storedKeyId, rotated: serverPublicKeyId as string})
                }
                warnUnsavedServerKeyId(storage)
            }
        }
    })
}

const postQuery = async (options: SecretManagerOptions, path: string, payload: AnyPayload, transport?: typeof postFunction): Promise<Uint8Array> => {
    // Validated before any storage write or payload encryption below, so a bad requestTimeoutMs
    // fails fast instead of mutating on-disk config first. Resolved once and reused across
    // retries rather than re-validating the same options.requestTimeoutMs on every iteration.
    const requestTimeoutMs = validateTimeoutMs(options.requestTimeoutMs)
    const oidc = await assertOidcIfNeeded(options.storage)
    await persistServerPublicKeyOptions(options.storage, options.serverPublicKey, options.serverPublicKeyId)
    const hostName = await options.storage.getString(KEY_HOSTNAME)
    if (!hostName) {
        throw new Error('hostname is missing from the configuration')
    }
    const url = `https://${hostName}/api/rest/sm/v1/${path}`
    const sleep = options.throttleSleep || ((ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms)))
    let throttleAttempt = 0
    let keyRotationAttempt = 0
    while (true) {
        const transmissionKey = await generateTransmissionKey(options.storage)
        const oidcToken = oidc ? await resolveOidcToken(options.oidcToken) : undefined
        const encryptedPayload = await encryptAndSignPayload(options.storage, transmissionKey, payload, oidcToken)
        const response = await (transport || options.queryFunction || postFunction)(url, transmissionKey, encryptedPayload, options.allowUnverifiedCertificate, requestTimeoutMs)
        if (response.statusCode !== 200) {
            // .length, not truthiness: browser's empty-body Uint8Array is still truthy, unlike Node's null.
            if (response.data && response.data.length > 0) {
                // Throttle/key-rotation detection runs on the full body (bounded by
                // MAX_ERROR_BODY_DECODE_BYTES) - slicing to 1000 bytes first can cut a large
                // response mid-document and make it fail JSON.parse, silently disabling retry or
                // rotation. The 1000-byte truncation below is computed lazily and only ever feeds
                // the final "response isn't recognized" throw at the end of this block - never
                // the throttle-exhausted or key-rotation-exhausted throws, which are synthetic
                // strings with no body content at all.
                const decodableBytes = response.data.slice(0, MAX_ERROR_BODY_DECODE_BYTES)
                const fullErrorMessage = platform.bytesToString(decodableBytes)
                // Throttle retry with exponential backoff + jitter. Checked before key-rotation
                // so that path is untouched. Gated on 403 or 429 so a response on neither status,
                // carrying a {"error":"throttled"} body, is not retried.
                if (response.statusCode === 403 || response.statusCode === 429) {
                    const retryAfter = parseThrottle(fullErrorMessage)
                    if (retryAfter !== null) {
                        if (throttleAttempt >= MAX_THROTTLE_RETRIES) {
                            throw new KeeperThrottleError(`Request throttled by Keeper backend; exhausted ${MAX_THROTTLE_RETRIES} retries`)
                        }
                        const delay = throttleDelay(throttleAttempt, retryAfter)
                        console.error(`WARNING: Request throttled (attempt ${throttleAttempt + 1}/${MAX_THROTTLE_RETRIES}); retrying in ${(delay / 1000).toFixed(1)}s`)
                        await sleep(delay)
                        throttleAttempt++
                        continue
                    }
                }
                let errorObj: KeeperApiError | null = null
                try { errorObj = JSON.parse(fullErrorMessage) } catch {}
                if (errorObj && resultCode(errorObj) === 'key') {
                    const suggestedKeyId = errorObj.key_id
                    // The whole check-then-write goes through the same per-storage queue as
                    // persistServerPublicKeyOptions and generateTransmissionKey - this write
                    // bypassed both of them, wired directly to storage, until now. Without the
                    // wrap, a concurrent call pinning a custom key between the customKey check
                    // and this write could still land a rotation-sourced id paired with a
                    // just-pinned key neither call actually intended.
                    await serializeOn(options.storage, async () => {
                        const customKey = await readNormalizedString(options.storage, KEY_SERVER_PUBLIC_KEY)
                        if (customKey) {
                            const currentKeyId = await readNormalizedString(options.storage, KEY_SERVER_PUBLIC_KEY_ID)
                            throw new KeeperError(`Server rejected the custom server public key (id ${currentKeyId ?? transmissionKey.publicKeyId}). The server suggested key id ${suggestedKeyId}. Please update your IL5 KSM configuration.`)
                        }
                        if (typeof suggestedKeyId !== 'number' || !Number.isInteger(suggestedKeyId) || suggestedKeyId <= 0) {
                            throw new KeeperError(`Server key error response contains invalid key_id: ${JSON.stringify(suggestedKeyId)}`)
                        }
                        if (!(suggestedKeyId in keeperPublicKeys)) {
                            const supported = Object.keys(keeperPublicKeys)
                            throw new KeeperError(`Server suggested unsupported key id ${suggestedKeyId}; this SDK version supports key ids ${supported[0]}-${supported[supported.length - 1]}`)
                        }
                        if (keyRotationAttempt >= MAX_KEY_ROTATION_RETRIES) {
                            throw new KeeperError(`Server key rotation exhausted ${MAX_KEY_ROTATION_RETRIES} retries; transmission key id ${transmissionKey.publicKeyId} was not accepted`)
                        }
                        try {
                            await options.storage.saveString(KEY_SERVER_PUBLIC_KEY_ID, suggestedKeyId.toString())
                            unsavedServerKeyIds.delete(options.storage)
                        } catch (e) {
                            // A signature config keeps the old behavior, and the call fails with the
                            // save error. An OIDC config keeps the new id in memory (see
                            // unsavedServerKeyIds). The warning does not include the error message,
                            // because that message holds the config name.
                            if (!oidc) {
                                throw e
                            }
                            // A failed read must not hide the save error.
                            let stored: string | undefined
                            try {
                                stored = await readNormalizedString(options.storage, KEY_SERVER_PUBLIC_KEY_ID)
                            } catch {
                                throw e
                            }
                            unsavedServerKeyIds.set(options.storage, {stored, rotated: suggestedKeyId.toString()})
                            warnUnsavedServerKeyId(options.storage)
                        }
                    })
                    keyRotationAttempt++
                    continue
                }
                if (oidc) {
                    const code = resultCode(errorObj)
                    if (typeof code === 'string' && code !== '') {
                        throw new KeeperError(oidcRejectionMessage(response.statusCode, code, (errorObj as any)?.message, options.oidcToken))
                    }
                    if (response.statusCode === 400 && /^\s*</.test(fullErrorMessage)) {
                        throw new KeeperError('The server rejected the request with HTTP 400 and an HTML page. A large OIDC token can cause this.')
                    }
                }
                throw new Error(platform.bytesToString(response.data.slice(0, 1000)))
            }
            throw new Error(`unknown ksm error, code ${response.statusCode}`)
        }
        return response.data && response.data.length > 0
            ? platform.decryptWithKey(response.data, transmissionKey.key)
            : new Uint8Array()
    }
}

// The text names the token source. The SDK never adds the token to it.
const oidcRejectionMessage = (status: number, code: string, message: unknown, option: SecretManagerOptions['oidcToken']): string => {
    let detail = ''
    if (typeof message === 'string' && message.trim() !== '') {
        detail = ': ' + message.trim().slice(0, 300).trimEnd().replace(/\.$/, '')
    }
    const source = typeof option === 'function'
        ? 'the oidcToken function'
        : option !== undefined ? 'the oidcToken option' : 'KSM_OIDC_TOKEN_FILE or KSM_OIDC_TOKEN'
    return 'The server rejected the OIDC request (HTTP ' + status + ', ' + code.slice(0, 100) + ')' + detail + '. The SDK sent the token from ' + source + '.'
}

// A JSON.parse SyntaxError message can hold a slice of the input. Here the input is decrypted
// data, so this function throws a fixed message and no text from the parser.
const parseDecryptedJson = (decrypted: Uint8Array, message: string, uid: string): any => {
    try {
        return JSON.parse(platform.bytesToString(decrypted))
    } catch {
        throw new KeeperCryptoError(message, 'malformed-data', uid)
    }
}

// This function gives the error text for a skip line. The line shows the message only for a
// KeeperError, so each KeeperError that these catch blocks can get must have fixed SDK text.
// A KeeperError sets its name, which stays correct when a bundler changes class names.
// The message of another error can hold decrypted data, so the line shows only the class name.
// Every thrown value gives a text, also null, a string, or an object with no prototype.
const skipErrorText = (e: unknown): string => {
    if (e instanceof KeeperError) return `${e.name}, ${e.message}`
    const name = (e as any)?.constructor?.name
    return typeof name === 'string' && name.length > 0 ? name : (e === null ? 'null' : typeof e)
}

const decryptRecord = async (record: SecretsManagerResponseRecord, storage?: KeyValueStorage): Promise<KeeperRecord> => {
    const decryptedRecord = await platform.decrypt(platform.base64ToBytes(record.data), record.recordUid || KEY_APP_KEY, storage)
    const keeperRecord: KeeperRecord = {
        recordUid: record.recordUid,
        data: parseDecryptedJson(decryptedRecord, `Record ${record.recordUid} decrypted data is not valid JSON`, record.recordUid),
        revision: record.revision,
    }
    if (record.innerFolderUid) {
        keeperRecord.innerFolderUid = record.innerFolderUid
    }
    if (record.files) {
        keeperRecord.files = []
        for (const file of record.files) {
            try {
                await platform.unwrap(platform.base64ToBytes(file.fileKey), file.fileUid, record.recordUid || KEY_APP_KEY)
                const decryptedFile = await platform.decrypt(platform.base64ToBytes(file.data), file.fileUid)
                keeperRecord.files.push({
                    fileUid: file.fileUid,
                    data: parseDecryptedJson(decryptedFile, `File ${file.fileUid} decrypted data is not valid JSON`, file.fileUid),
                    url: file.url,
                    thumbnailUrl: file.thumbnailUrl
                })
            } catch (e: Error | any) {
                console.error(`File ${file.fileUid} skipped due to error: ${skipErrorText(e)}`)
            }
        }
    }
    if (record.links) {
        keeperRecord.links = record.links
    }
    return keeperRecord
}

const fetchAndDecryptSecrets = async (options: SecretManagerOptions, queryOptions?: QueryOptions): Promise<{ secrets: KeeperSecrets, justBound: boolean, driveFolders: KeeperFolder[], folderKeyIds: Set<string> }> => {
    const storage = options.storage
    // Validated before the write below, not just inside postQuery's own later validation: this
    // write is deliberately unconditional on anything else in this function failing (an IL5
    // dynamic key discovered via a one-time token must persist even if, say, clientId then turns
    // out to be missing) - but a caller-input mistake like an unusable requestTimeoutMs is a
    // different kind of failure, one that should produce no side effects at all, not even this one.
    // The SDK checks an OIDC config first, so an invalid OIDC config gets no write.
    validateTimeoutMs(options.requestTimeoutMs)
    await assertOidcIfNeeded(storage)
    await persistServerPublicKeyOptions(storage, options.serverPublicKey, options.serverPublicKeyId)
    const payload = await prepareGetPayload(storage, queryOptions)
    const responseData = await postQuery(options, 'get_secret', payload)
    const response = JSON.parse(platform.bytesToString(responseData)) as SecretsManagerResponse

    const records: KeeperRecord[] = []
    let justBound = false
    if (response.encryptedAppKey) {
        justBound = true
        await platform.unwrap(platform.base64ToBytes(response.encryptedAppKey), KEY_APP_KEY, KEY_CLIENT_KEY, storage)
        await storage.delete(KEY_CLIENT_KEY)
        await storage.saveString(KEY_OWNER_PUBLIC_KEY, response.appOwnerPublicKey!)
    }
    const folderKeyIds = new Set<string>()
    // get_secret sends folder `data` (the name) only for an NSF folder; a classic folder entry has none.
    const driveFolderUids = new Set<string>((response.folders || []).filter(f => !!f.data).map(f => f.folderUid))
    if (response.folders) {
        for (const folder of response.folders) {
            try {
                if (!folder.folderKey) continue
                // Keep an AES-CBC copy of a classic folder key too. createFolder wraps a new subfolder
                // key with it, and the browser platform keeps that copy apart from the AES-GCM key.
                // An NSF folder (it has data) uses only AES-GCM, so its key gets no AES-CBC copy.
                await platform.unwrap(platform.base64ToBytes(folder.folderKey), folder.folderUid, KEY_APP_KEY, storage, true, !folder.data)
                folderKeyIds.add(folder.folderUid)
            } catch (e: Error | any) {
                // ignored here; the folders loop below re-attempts the same unwrap and logs the failure
            }
        }
    }
    if (response.records) {
        for (const record of response.records) {
            try {
                if (record.recordKey) {
                    // Records created outside the SDK in a shared folder arrive in the flat
                    // response.records[] with innerFolderUid set; their recordKey is wrapped
                    // with the folder key, not the app key.
                    const unwrappingKeyId = record.innerFolderUid && folderKeyIds.has(record.innerFolderUid)
                        ? record.innerFolderUid
                        : KEY_APP_KEY
                    await platform.unwrap(platform.base64ToBytes(record.recordKey), record.recordUid, unwrappingKeyId, storage, true)
                }
                const decryptedRecord = await decryptRecord(record, storage)
                if (record.innerFolderUid && folderKeyIds.has(record.innerFolderUid)) {
                    decryptedRecord.folderUid = record.innerFolderUid
                }
                if (record.innerFolderUid && driveFolderUids.has(record.innerFolderUid)) {
                    decryptedRecord.isDrive = true
                }
                records.push(decryptedRecord)
            } catch (e: Error | any) {
                console.error(`Record ${record.recordUid} skipped due to error: ${skipErrorText(e)}`)
            }
        }
    }
    const driveFolders: KeeperFolder[] = []
    if (response.folders) {
        for (const folder of response.folders) {
            try {
                if (!folder.folderKey) throw new Error(`Folder key missing for UID ${folder.folderUid}; reinitialize with a fresh One-Time Token`)
                // The same AES-CBC copy rule as in the first folders loop above.
                await platform.unwrap(platform.base64ToBytes(folder.folderKey), folder.folderUid, KEY_APP_KEY, storage, true, !folder.data)
                const isDrive = !!folder.data
                if (isDrive) {
                    driveFolders.push({
                        folderUid: folder.folderUid,
                        name: await decryptDriveFolderName(folder, storage),
                        useGcm: true,
                        isDrive: true
                    })
                }
                for (const record of folder.records) {
                    try {
                        if (!record.recordKey) throw new KeeperError(`Record key missing for UID ${record.recordUid} in folder ${folder.folderUid}`)
                        await platform.unwrap(platform.base64ToBytes(record.recordKey), record.recordUid, folder.folderUid)
                        const decryptedRecord = await decryptRecord(record)
                        decryptedRecord.folderUid = folder.folderUid
                        if (isDrive) {
                            decryptedRecord.isDrive = true
                        }
                        records.push(decryptedRecord)
                    } catch (e: Error | any) {
                        console.error(`Record ${record.recordUid} in folder ${folder.folderUid} skipped due to error: ${skipErrorText(e)}`)
                    }
                }
            } catch (e: Error | any) {
                console.error(`Folder ${folder.folderUid} skipped due to error: ${e.constructor.name}, ${e.message}`)
            }
        }
    }
    let appData
    if (response.appData) {
        const decryptedAppData = await platform.decrypt(webSafe64ToBytes(response.appData), KEY_APP_KEY, storage)
        try {
            appData = JSON.parse(platform.bytesToString(decryptedAppData))
        } catch {
            // The parser message can hold a slice of the decrypted text, so use a fixed message.
            throw new KeeperError('Application data is not valid JSON')
        }
    }
    const secrets: KeeperSecrets = {
        appData: appData,
        expiresOn: response.expiresOn > 0 ? new Date(response.expiresOn) : undefined,
        records: records
    }
    if (response.warnings && response.warnings.length > 0) {
        secrets.warnings = response.warnings
    }
    if (response.extra && Object.keys(response.extra).length > 0) {
        secrets.extra = response.extra
    }
    return {secrets, justBound, driveFolders, folderKeyIds}
}

// NSF folder names use AES-GCM. Return an empty name if the SDK cannot read the name.
const decryptDriveFolderName = async (folder: SecretsManagerResponseFolder, storage: KeyValueStorage): Promise<string> => {
    try {
        const decrypted = await tryDecryptGcmFolderData(platform.base64ToBytes(folder.data), folder.folderUid, storage)
        if (decrypted === undefined) {
            return ''
        }
        const data: unknown = JSON.parse(platform.bytesToString(decrypted))
        return isPlainJsonObject(data) && typeof data.name === 'string' ? data.name : ''
    } catch {
        return ''
    }
}

const getSharedFolderUid = (folders: SecretsManagerResponseFolder[], parent: string): string | undefined => {
    const visited = new Set<string>()
    while (!visited.has(parent)) {
        visited.add(parent)
        const parentFolder = folders.find(x => x.folderUid === parent)
        if (!parentFolder) {
            return undefined
        }
        if (parentFolder.parent) {
            parent = parentFolder.parent
        } else {
            return parent
        }
    }
    throw new Error(`Folder data inconsistent - parent cycle detected at folder UID ${parent}`)
};

// Converts a raw crypto/parse failure into a KeeperCryptoError classified by which mode this
// call site requested (CBC -> 'format', GCM -> 'integrity') - unless it is already a
// KeeperCryptoError (e.g. 'missing-key', thrown deep inside platform.unwrap/decrypt when the key
// itself can't be found), in which case that mode-independent classification is kept as is.
// Classifying by requested mode rather than by inspecting the thrown error is what keeps Node and
// the browser - whose crypto libraries throw differently-shaped errors for the same failure -
// agreeing on the classification (KSM-1267).
// Native crypto errors (OpenSSL in Node, WebCrypto in the browser) are not reliably `instanceof
// Error` in every host environment - notably, Node's own crypto bindings throw errors from a
// different realm than the one Jest's default test environment exposes as the global `Error`,
// so `instanceof Error` silently fails there even though `.message` is a plain string either way.
// Reading `.message` directly sidesteps that, on top of already being how every sibling catch
// block in this file (e.g. the console.error calls above) extracts a message from a caught error.
const errorMessage = (e: unknown): string => typeof (e as any)?.message === 'string' ? (e as any).message : String(e)

const classifyCryptoFailure = (e: unknown, modeFailure: KeeperCryptoFailureReason, uid: string): KeeperCryptoError =>
    e instanceof KeeperCryptoError ? e : new KeeperCryptoError(errorMessage(e), modeFailure, uid)

const runCrypto = async <T>(op: () => Promise<T>, modeFailure: KeeperCryptoFailureReason, uid: string): Promise<T> => {
    try {
        return await op()
    } catch (e) {
        throw classifyCryptoFailure(e, modeFailure, uid)
    }
}

// An AES-GCM value is a 12-byte nonce, the ciphertext and a 16-byte tag, so nothing shorter can be one.
const GCM_MIN_LENGTH = 28
// Bounds the decrypts spent on a long run of trailing zero bytes.
const MAX_GCM_TRIM_RETRIES = 255

// The server can pad AES-GCM data with zeros. Try the full value first.
// Then try each length from the end of the nonzero data. The tag can end in one or more zero bytes.
const tryDecryptGcmFolderData = async (data: Uint8Array, folderUid: string, storage: KeyValueStorage): Promise<Uint8Array | undefined> => {
    let trimmed = data.length
    while (trimmed > 0 && data[trimmed - 1] === 0) {
        trimmed--
    }
    const lengths = [data.length]
    for (let length = Math.max(trimmed, GCM_MIN_LENGTH), retries = 0; length < data.length && retries < MAX_GCM_TRIM_RETRIES; length++, retries++) {
        lengths.push(length)
    }
    for (const length of lengths) {
        if (length < GCM_MIN_LENGTH) {
            continue
        }
        try {
            return await platform.decrypt(data.subarray(0, length), folderUid, storage, false)
        } catch {
            // A failed tag check only means this length is not the real one.
        }
    }
    return undefined
}

// A top-level folder can use AES-GCM or AES-CBC. Use all the original bytes for AES-CBC.
const decryptRootFolderData = async (data: Uint8Array, folderUid: string, storage: KeyValueStorage): Promise<{decrypted: Uint8Array, useGcm: boolean}> => {
    const decrypted = await tryDecryptGcmFolderData(data, folderUid, storage)
    if (decrypted !== undefined) {
        return {decrypted, useGcm: true}
    }
    return {decrypted: await runCrypto(() => platform.decrypt(data, folderUid, storage, true), 'format', folderUid), useGcm: false}
}

const fetchAndDecryptFolders = async (options: SecretManagerOptions, callOnDecryptionError: boolean, transport?: typeof postFunction): Promise<{ folders: KeeperFolder[], justBound: boolean }> => {
    const storage = options.storage
    const payload = await prepareGetPayload(storage)
    const responseData = await postQuery(options, 'get_folders', payload, transport)
    const response = JSON.parse(platform.bytesToString(responseData)) as SecretsManagerResponse
    const justBound = !!response.encryptedAppKey
    if (response.encryptedAppKey) {
        await platform.unwrap(platform.base64ToBytes(response.encryptedAppKey), KEY_APP_KEY, KEY_CLIENT_KEY, storage)
        await storage.delete(KEY_CLIENT_KEY)
        if (response.appOwnerPublicKey) {
            await storage.saveString(KEY_OWNER_PUBLIC_KEY, response.appOwnerPublicKey)
        }
    }
    const folders: KeeperFolder[] = []
    const skippedUids: string[] = []
    if (response.folders) {
        for (const folder of response.folders) {
            try {
                if (!folder.folderKey) {
                    throw new KeeperCryptoError(`Folder key missing for UID ${folder.folderUid}`, 'missing-key', folder.folderUid)
                }
                let decryptedData: Uint8Array
                const decryptedFolder: KeeperFolder = {
                    folderUid: folder.folderUid
                }
                if (folder.parent) {
                    decryptedFolder.parentUid = folder.parent
                    const sharedFolderUid = getSharedFolderUid(response.folders, folder.parent)
                    if (!sharedFolderUid) {
                        throw new KeeperCryptoError(`Folder data inconsistent - unable to locate shared folder for ${folder.folderUid}`, 'missing-key', folder.folderUid)
                    }
                    // The wrapped key's length names its cipher: 60 bytes is AES-GCM (12-byte nonce +
                    // 32-byte key + 16-byte tag), 64 bytes is the legacy unauthenticated AES-256-CBC
                    // wrap that classic folders use. Keeper Drive subfolders, and classic ones written
                    // by other SDKs' earlier 18.0.0 builds, are GCM, so do not assume CBC here. Both
                    // lengths are fixed by the format, never ambiguous.
                    // A CBC failure is 'format' (CBC proves nothing about integrity); a GCM failure is
                    // 'integrity' because the tag check is a real authentication result.
                    // The decode is inside runCrypto because the browser's atob throws on invalid
                    // characters; unclassified, that surfaces as 'unknown' instead of 'format'.
                    const folderKeyBytes = await runCrypto(async () => platform.base64ToBytes(folder.folderKey), 'format', folder.folderUid)
                    const wrappedWithGcm = folderKeyBytes.length === 60
                    decryptedFolder.useGcm = wrappedWithGcm
                    await runCrypto(() => platform.unwrap(folderKeyBytes, folder.folderUid, sharedFolderUid, storage, true, !wrappedWithGcm), wrappedWithGcm ? 'integrity' : 'format', folder.folderUid)
                    // A CBC decrypt that succeeds on tampered ciphertext without recovering the original
                    // plaintext is caught below as 'malformed-data' rather than treated as a verified
                    // result - CBC success proves nothing about integrity.
                    decryptedData = await runCrypto(() => platform.decrypt(platform.base64ToBytes(folder.data), folder.folderUid, storage, !wrappedWithGcm), wrappedWithGcm ? 'integrity' : 'format', folder.folderUid)
                } else {
                    // unwrappingKeyId === appKey always forces the WRAPPING key to be loaded as
                    // GCM, regardless of useCBC (see nodePlatform.ts, browserPlatform.ts) - so this
                    // call never has a real CBC path for the folder key itself (KSM-1267). useCBC
                    // is still passed as true, though: on the browser platform it also makes
                    // unwrap() cache a second, CBC-mode copy of the just-unwrapped folder key
                    // (browserPlatform.ts's dual keyCache[keyId] / keyCache['cbc:'+keyId]), which
                    // the CBC fallback of decryptRootFolderData needs, since a WebCrypto CryptoKey
                    // is bound to one algorithm. Node's raw-byte keys need no second copy, so
                    // dropping this argument would silently break browser-only folder decryption.
                    await runCrypto(() => platform.unwrap(platform.base64ToBytes(folder.folderKey), folder.folderUid, KEY_APP_KEY, storage, true, true), 'integrity', folder.folderUid)
                    // The decode is inside runCrypto for the same reason as the subfolder key above.
                    const rootData = await runCrypto(async () => platform.base64ToBytes(folder.data), 'format', folder.folderUid)
                    const root = await decryptRootFolderData(rootData, folder.folderUid, storage)
                    decryptedData = root.decrypted
                    decryptedFolder.useGcm = root.useGcm
                }
                let parsedData: any
                try {
                    parsedData = JSON.parse(platform.bytesToString(decryptedData))
                    // Only data that the SDK decrypted and parsed becomes folder data. A placeholder
                    // for unreadable data must never become folder data, or a rename writes it back.
                    if (isPlainJsonObject(parsedData)) {
                        decryptedFolder.data = parsedData
                    }
                } catch {
                    if (folder.parent || !decryptedFolder.useGcm) {
                        throw new KeeperCryptoError(`Folder ${folder.folderUid} decrypted data is not valid JSON`, 'malformed-data', folder.folderUid)
                    }
                    // A passed GCM tag proves the holder of the folder key wrote these bytes, so a
                    // top-level GCM folder is kept with an empty name instead of dropped. The parse
                    // error is not kept because it would echo the bytes.
                    parsedData = {name: ''}
                }
                // Valid JSON that is not an object with a string name gets the same treatment for a
                // top-level GCM folder. Do not widen this to CBC or subfolders: their non-object case
                // is the 'unknown' skip that folderDecryptionErrors.test.ts pins.
                if (!folder.parent && decryptedFolder.useGcm && (parsedData === null || typeof parsedData !== 'object' || Array.isArray(parsedData) || typeof parsedData['name'] !== 'string')) {
                    parsedData = {name: ''}
                }
                decryptedFolder.name = parsedData['name']
                folders.push(decryptedFolder)
            } catch (e: Error | any) {
                const failure: KeeperCryptoFailureReason = e instanceof KeeperCryptoError ? e.failure : 'unknown'
                console.error(`Folder ${folder.folderUid} skipped due to error (${failure}): ${e.constructor.name}, ${e.message}`)
                skippedUids.push(folder.folderUid)
                if (callOnDecryptionError && options.onDecryptionError) {
                    // Not caught: throwing from the caller's callback aborts getFolders() instead
                    // of returning a partial result, letting a caller that needs strict integrity
                    // guarantees fail closed rather than silently continue on partial data.
                    options.onDecryptionError({uid: folder.folderUid, failure, message: e.message})
                }
            }
        }
    }
    if (skippedUids.length > 0) {
        console.error(`getFolders: ${skippedUids.length} of ${response.folders.length} folder(s) could not be decrypted and were omitted from the result: ${skippedUids.join(', ')}`)
    }
    return {folders, justBound}
}

export const getClientId = async (clientKey: string): Promise<string> => {
    const clientKeyHash = await platform.hash(webSafe64ToBytes(clientKey), CLIENT_ID_HASH_TAG)
    return platform.bytesToBase64(clientKeyHash)
}

export const initializeStorage = async (
    storage: KeyValueStorage,
    oneTimeToken: string,
    hostName?: string | 'keepersecurity.com' | 'keepersecurity.eu' | 'keepersecurity.au'
      ) => {
    if (await isOidcStorage(storage)) {
        throw new KeeperError('This storage holds an OIDC client, which does not use a one-time token')
    }
    const tokenParts = oneTimeToken.split(':')
    let host, clientKey
    if (tokenParts.length === 1) {
        if (!hostName) {
            throw new Error('The hostname must be present in the token or as a parameter')
        }
        host = hostName
        clientKey = oneTimeToken
    } else {
        host = {
            US: 'keepersecurity.com',
            EU: 'keepersecurity.eu',
            AU: 'keepersecurity.com.au',
            GOV: 'govcloud.keepersecurity.us',
            JP: 'keepersecurity.jp',
            CA: 'keepersecurity.ca',
            IL5: 'il5.keepersecurity.us'

        }[tokenParts[0].toUpperCase()]
        if (!host) {
            host = tokenParts[0]
        }
        clientKey = tokenParts[1]
        if (tokenParts[0].toUpperCase() === 'IL5') {
            if (tokenParts.length > 4) {
                throw new Error(`IL5 token has unexpected extra segments (${tokenParts.length} parts, expected 2 or 4)`)
            }
            if (tokenParts.length === 4) {
                const keyId = tokenParts[2]
                if (!/^\d+$/.test(keyId)) {
                    throw new Error(`IL5 token: serverPublicKeyId '${keyId}' must be a positive integer`)
                }
                if (tokenParts[3].length < 80) {
                    throw new Error(`IL5 token: serverPublicKey appears malformed`)
                }
                try {
                    await persistServerPublicKeyOptions(storage, tokenParts[3], keyId)
                } catch (e) {
                    // Matches the sibling checks' prefix above; a plain `new Error` here
                    // previously lost the KeeperError type.
                    throw new KeeperError(`IL5 token: ${e instanceof Error ? e.message : String(e)}`)
                }
            }
        }
    }
    const clientKeyBytes = webSafe64ToBytes(clientKey)
    const clientKeyHash = await platform.hash(clientKeyBytes, CLIENT_ID_HASH_TAG)
    const clientId = platform.bytesToBase64(clientKeyHash)
    const existingClientId = await storage.getString(KEY_CLIENT_ID)
    if (existingClientId) {
        if (existingClientId === clientId) {
            return  // the storage is already initialized
        }
        throw new Error(`The storage is already initialized with a different client Id (${existingClientId})`)
    }
    await storage.saveString(KEY_HOSTNAME, host)
    await storage.saveString(KEY_CLIENT_ID, clientId)
    await platform.importKey(KEY_CLIENT_KEY, clientKeyBytes, storage)
    await platform.generatePrivateKey(KEY_PRIVATE_KEY, storage)
}

export const getSecrets = async (options: SecretManagerOptions, recordsFilter?: string[]): Promise<KeeperSecrets> => {
    const queryOptions = recordsFilter
        ? {recordsFilter: recordsFilter}
        : undefined
    return getSecrets2(options, queryOptions)
}

export const getSecrets2 = async (options: SecretManagerOptions, queryOptions?: QueryOptions): Promise<KeeperSecrets> => {
    platform.cleanKeyCache()
    const {secrets, justBound} = await fetchAndDecryptSecrets(options, queryOptions)
    if (justBound) {
        try {
            await fetchAndDecryptSecrets(options, queryOptions)
        } catch (e) {
            console.error(e)
        }
    }
    return secrets
}

// The server finishes a new binding on the first request that carries no public key. Without the
// second request, a write right after the first folder read is refused. Its result is not used, and
// a failure there must not fail the read that succeeded. It runs without onDecryptionError, so the
// callback fires once per failed folder, not once per read. Unlike getFolders, this leaves the key
// cache alone, so a caller that still needs cached record keys can use it.
const fetchFoldersCompletingBind = async (options: SecretManagerOptions, callOnDecryptionError = true): Promise<KeeperFolder[]> => {
    const {folders, justBound} = await fetchAndDecryptFolders(options, callOnDecryptionError)
    if (justBound) {
        try {
            await fetchAndDecryptFolders(options, false)
        } catch (e) {
            console.error(e)
        }
    }
    return folders
}

// With includeNsf, also lists the NSF (Keeper Drive) folders shared to the application, marked
// isDrive and without a parentUid. get_folders cannot return them, so this sends one unfiltered
// get_secret: it downloads every record the application can access and fails above the server's
// 30,000-record limit. It does not list an empty NSF folder.
export const getFolders = async (options: SecretManagerOptions, includeNsf: boolean = false): Promise<KeeperFolder[]> => {
    platform.cleanKeyCache()
    const folders = await fetchFoldersCompletingBind(options)
    if (!includeNsf) {
        return folders
    }
    const {driveFolders} = await fetchAndDecryptSecrets(options)
    const driveByUid = new Map(driveFolders.map(f => [f.folderUid, f]))
    return folders.filter(f => !driveByUid.has(f.folderUid)).concat([...driveByUid.values()])
}

// tryGetNotationResults returns a string list with all values specified by the notation or empty list on error.
// It simply logs any errors and continue returning an empty string list on error.
export const tryGetNotationResults = async (options: SecretManagerOptions, notation: string): Promise<string[]> => {
    try {
        return await getNotationResults(options, notation)
    }
    catch (e)
    {
        console.error(e)
    }
    return [] as string[]
}

// Notation:
// keeper://<uid|title>/<field|custom_field>/<type|label>[INDEX][PROPERTY]
// keeper://<uid|title>/file/<filename|fileUID>
// Record title, field label, filename sections need to escape the delimiters /[]\ -> \/ \[ \] \\
//
// GetNotationResults returns selection of the value(s) from a single field as a string list.
// Multiple records or multiple fields found results in error.
// Use record UID or unique record titles and field labels so that notation finds a single record/field.
//
// If field has multiple values use indexes - numeric INDEX specifies the position in the value list
// and PROPERTY specifies a single JSON object property to extract (see examples below for usage)
// If no indexes are provided - whole value list is returned (same as [])
// If PROPERTY is provided then INDEX must be provided too - even if it's empty [] which means all
//
// Extracting two or more but not all field values simultaneously is not supported - use multiple notation requests.
//
// Files are returned as URL safe base64 encoded string of the binary content
//
// Note: Integrations and plugins usually return single string value - result[0] or ''
//
// Examples:
//  RECORD_UID/file/filename.ext             => ['URL Safe Base64 encoded binary content']
//  RECORD_UID/field/url                     => ['127.0.0.1', '127.0.0.2'] or [] if empty
//  RECORD_UID/field/url[]                   => ['127.0.0.1', '127.0.0.2'] or [] if empty
//  RECORD_UID/field/url[0]                  => ['127.0.0.1'] or error if empty
//  RECORD_UID/custom_field/name[first]      => Error, numeric index is required to access field property
//  RECORD_UID/custom_field/name[][last]     => ['Smith', 'Johnson']
//  RECORD_UID/custom_field/name[0][last]    => ['Smith']
//  RECORD_UID/custom_field/phone[0][number] => '555-5555555'
//  RECORD_UID/custom_field/phone[1][number] => '777-7777777'
//  RECORD_UID/custom_field/phone[]          => ['{\'number\': \'555-555...\'}', '{\'number\': \'777...\'}']
//  RECORD_UID/custom_field/phone[0]         => ['{\'number\': \'555-555...\'}']

// getNotationResults returns a string list with all values specified by the notation or throws an error.
// Use tryGetNotationResults() to just log errors and continue returning an empty string list on error.
export const getNotationResults = async (options: SecretManagerOptions, notation: string): Promise<string[]> => {
    let result: string[] = []

    const parsedNotation = parseNotation(notation) // prefix, record, selector, footer
    if (parsedNotation.length < 3)
        throw new Error(`Invalid notation ${notation}`)

    if (parsedNotation[1].text == null)
        throw new Error(`Invalid notation ${notation}`)
    const recordToken = parsedNotation[1].text[0] // UID or Title
    if (parsedNotation[2].text == null)
        throw new Error(`Invalid notation ${notation}`)
    const selector = parsedNotation[2].text[0] // type|title|notes or file|field|custom_field

    // to minimize traffic - if it looks like a Record UID try to pull a single record
    let records: KeeperRecord[] = []
    if (/^[A-Za-z0-9_-]{22}$/.test(recordToken)) {
        const secrets = await getSecrets(options, [recordToken])
        records = secrets.records
        // Remove duplicate UIDs - shortcuts/linked records both shared to same KSM App
        if (records.length > 1) {
            const seen = new Set<string>()
            records = records.filter(r => {
                if (seen.has(r.recordUid)) return false
                seen.add(r.recordUid)
                return true
            })
        }
    }

    // If RecordUID is not found - pull all records and search by title
    if (records.length < 1)
    {
        const secrets = await getSecrets(options)
        if (secrets?.records != null)
            records = await findSecretsByTitle(secrets.records, recordToken)
    }

    if (records.length > 1)
        throw new Error(`Notation error - multiple records match record '${recordToken}'`)
    if (records.length < 1)
        throw new Error(`Notation error - no records match record '${recordToken}'`)

    const record = records[0]
    const parameter = parsedNotation[2].parameter != null ? parsedNotation[2].parameter[0] : ''
    const index1 = parsedNotation[2].index1 != null ? parsedNotation[2].index1[0] : ''
    const index2 = parsedNotation[2].index2 != null ? parsedNotation[2].index2[0] : ''

    switch (selector.toLowerCase()) {
        case 'type': { if (record?.data?.type != null) result.push(record.data.type); break }
        case 'title': { if (record?.data?.title != null) result.push(record.data.title); break }
        case 'notes': { if (record?.data?.notes != null) result.push(record.data.notes); break }
        case 'file': {
            if (parameter == null)
                throw new Error(`Notation error - Missing required parameter: filename or file UID for files in record '${recordToken}'`)
            if ((record?.files?.length || 0) < 1)
                throw new Error(`Notation error - Record ${recordToken} has no file attachments.`)
            let files = record.files!.filter(x => parameter == x?.data?.name || parameter == x.fileUid)
            // file searches do not use indexes and rely on unique file names or fileUid
            const numFiles = (files == null ? 0 : files.length)
            if (numFiles > 1)
                throw new Error(`Notation error - Record ${recordToken} has multiple files matching the search criteria '${parameter}'`)
            if (numFiles < 1)
                throw new Error(`Notation error - Record ${recordToken} has no files matching the search criteria '${parameter}'`)
            const contents = await downloadFile(files[0], undefined, options)
            const text = webSafe64FromBytes(contents)
            result.push(text)
            break
        }
        case 'field':
        case 'custom_field': {
            if (parsedNotation[2].parameter == null)
                throw new Error('Notation error - Missing required parameter for the field (type or label): ex. /field/type or /custom_field/MyLabel')

            const fields = (selector.toLowerCase() == 'field' ? record.data.fields :
                            selector.toLowerCase() == 'custom_field' ? record.data.custom : null)
            if (!fields)
                throw new Error(`Notation error - Expected /field or /custom_field but found /${selector}`)

            const flds = fields.filter(x => parameter == x.type || parameter == x.label)
            if ((flds?.length || 0) > 1)
                throw new Error(`Notation error - Record ${recordToken} has multiple fields matching the search criteria '${parameter}'`)
            if ((flds?.length || 0) < 1)
                throw new Error(`Notation error - Record ${recordToken} has no fields matching the search criteria '${parameter}'`)
            const field = flds[0]
            //const fieldType = field?.type || ''

            const idx = tryParseInt(index1, -1) // -1 = full value
            // valid only if [] or missing - ex. /field/phone or /field/phone[]
            if (idx == -1 && !(parsedNotation[2].index1 == null || parsedNotation[2].index1[1] == '' || parsedNotation[2].index1[1] == '[]'))
                throw new Error(`Notation error - Invalid field index ${idx}.`)

            let values = (field?.value != null ? field.value as Object[] : [] as Object[])
            if (idx >= values.length)
                throw new Error(`Notation error - Field index out of bounds ${idx} >= ${values.length} for field ${parameter}`)
            if (idx >= 0) // single index
                values = [ values[idx] ]

            const fullObjValue = (parsedNotation[2].index2 == null || parsedNotation[2].index2[1] == '' || parsedNotation[2].index2[1] == '[]')
            let objPropertyName = ''
            if (parsedNotation[2].index2 != null)
                objPropertyName = parsedNotation[2].index2[0]

            const res: string[] = []
            for (let i = 0; i < values.length; i++) {
                const fldValue = values[i]
                // Do not throw here to allow for ex. field/name[][middle] to pull [middle] only where present
                // NB! Not all properties of a value are always required even when the field is marked as required
                // ex. On a required `name` field only 'first' and 'last' properties are required but not 'middle'
                // so missing property in a field value is not always an error
                if (fldValue == null)
                    console.log('Notation error - Empty field value for field ', parameter) // throw?

                if (fullObjValue) {
                    res.push(typeof fldValue === 'string' ? fldValue as string : JSON.stringify(fldValue))
                } else if (fldValue != null) {
                    if (objPropertyName in fldValue) {
                        let propKey = objPropertyName as keyof typeof fldValue
                        const propValue = fldValue[propKey]
                        res.push(typeof propValue === 'string' ? propValue as string : JSON.stringify(propValue))
                    } else
                    console.log(`Notation error - value object has no property '${objPropertyName}'`) // skip
                } else
                    console.log(`Notation error - Cannot extract property '${objPropertyName}' from null value.`)
            }

            if (res.length != values.length)
                console.log(`Notation warning - extracted ${res.length} out of ${values.length} values for '${objPropertyName}' property.`)
            if (res.length > 0)
                result.push.apply(result, res)
            break
        }
        default: { throw new Error(`Invalid notation ${notation}`) }
    }
    return result
}

export const findSecretsByTitle = async (records: KeeperRecord[], recordTitle: string): Promise<KeeperRecord[]> => {
    return records.filter(record => record.data.title === recordTitle)
}

export const findSecretByTitle = async (records: KeeperRecord[], recordTitle: string): Promise<KeeperRecord | undefined> => {
    return records.find(record => record.data.title === recordTitle)
}

export const getSecretsByTitle = async (options: SecretManagerOptions, recordTitle: string): Promise<KeeperRecord[]> => {
    const secrets  = await getSecrets(options)
    return secrets.records.filter(record => record.data.title === recordTitle)
}

export const getSecretByTitle = async (options: SecretManagerOptions, recordTitle: string): Promise<KeeperRecord | undefined> => {
    const secrets  = await getSecrets(options)
    return secrets.records.find(record => record.data.title === recordTitle)
}

export const updateSecret = async (options: SecretManagerOptions, record: KeeperRecord, transactionType?: UpdateTransactionType, links2Remove?: string[]): Promise<void> => {
    return updateSecret2(options, record, {transactionType,links2Remove})
}

export const updateSecret2 = async (options: SecretManagerOptions, record: KeeperRecord, updateOptions?: UpdateOptions): Promise<void> => {
    const payload = await prepareUpdatePayload(options.storage, record, updateOptions)
    await postQuery(options, 'update_secret', payload)
}

export const completeTransaction = async (options: SecretManagerOptions, recordUid: string, rollback: boolean = false): Promise<void> => {
    const payload = await prepareCompleteTransactionPayload(options.storage, recordUid)
    const route = (rollback ? "rollback_secret_update" : "finalize_secret_update")
    await postQuery(options, route, payload)
}

export const deleteSecret = async (options: SecretManagerOptions, recordUids: string[]): Promise<SecretsManagerDeleteResponse> => {
    const payload = await prepareDeletePayload(options.storage, recordUids)
    const responseData = await postQuery(options, 'delete_secret', payload)
    const response = JSON.parse(platform.bytesToString(responseData)) as SecretsManagerDeleteResponse
    for (const r of (response.records || [])) {
        if (r.responseCode !== 'ok') {
            console.error(`Failed to delete record ${r.recordUid}: ${r.responseCode} ${r.errorMessage}`)
        }
    }
    return response
}

const fetchFoldersForDelete = async (options: SecretManagerOptions): Promise<KeeperFolder[]> => {
    const {folders, justBound} = await fetchAndDecryptFolders(options, false, postFunction)
    if (justBound) {
        // Use the list from the request that completes the bind. Stop if that request fails.
        return (await fetchAndDecryptFolders(options, false, postFunction)).folders
    }
    return folders
}

// Send only subfolder UIDs from the live folder list. Use the default transport for all requests.
// This keeps the offline get_secret cache unchanged.
export const deleteFolder = async (options: SecretManagerOptions, folderUids: string[], forceDeletion?: boolean): Promise<SecretsManagerDeleteResponse> => {
    const requested = [...new Set(folderUids)]
    // Do not call getFolders() here. It clears the record and file key cache.
    // Do not call onDecryptionError for this read. Skip the read if the input list is empty.
    const listed = new Map<string, string | undefined>(requested.length === 0 ? [] :
        (await fetchFoldersForDelete(options)).map(f => [f.folderUid, f.parentUid]))
    const refused = new Map<string, SecretsManagerDeleteResponseFolder>()
    const sendable: string[] = []
    for (const folderUid of requested) {
        if (!listed.has(folderUid)) {
            refused.set(folderUid, {folderUid, responseCode: 'doesnt_exist', errorMessage: `Folder [${folderUid}] is either not associated with this device, has already been deleted, could not be read, or is an NSF (Keeper Drive) folder.`})
        } else if (!listed.get(folderUid)) {
            refused.set(folderUid, {folderUid, responseCode: 'access_denied', errorMessage: `Folder [${folderUid}] is a shared folder and cannot be deleted`})
        } else {
            sendable.push(folderUid)
        }
    }
    let response: SecretsManagerDeleteResponse = {records: [], folders: []}
    // An empty list is still sent, so the server answers it as it always did.
    if (sendable.length > 0 || folderUids.length === 0) {
        const payload = await prepareDeleteFolderPayload(options.storage, sendable, forceDeletion)
        const responseData = await postQuery(options, 'delete_folder', payload, postFunction)
        response = JSON.parse(platform.bytesToString(responseData)) as SecretsManagerDeleteResponse
    }
    // One result per input position, repeats included. The first server result for a UID wins.
    const served = new Map<string, SecretsManagerDeleteResponseFolder>()
    for (const f of (response.folders || [])) {
        if (!served.has(f.folderUid)) {
            served.set(f.folderUid, f)
        }
    }
    const resultFor = (folderUid: string): SecretsManagerDeleteResponseFolder => {
        const result = refused.get(folderUid) ?? served.get(folderUid)
        if (result) {
            return result
        }
        console.error(`No delete result returned for folder ${folderUid}`)
        return {folderUid, responseCode: 'error', errorMessage: `Folder [${folderUid}] was sent, but the server returned no result for it.`}
    }
    const extras = (response.folders || []).filter(f => !requested.includes(f.folderUid))
    const folders = [...folderUids.map(resultFor), ...extras]
    for (const f of folders) {
        if (f.responseCode !== 'ok') {
            console.error(`Failed to delete folder ${f.folderUid}: ${f.responseCode} ${f.errorMessage}`)
        }
    }
    return {records: response.records || [], folders}
}

// Loads the target folders to learn which are NSF (get_folders does not list them) and to cache their keys.
// folderKeyIds holds the folders that the reply lists with a usable key. The reply never lists a classic
// subfolder, and it leaves out an NSF folder that holds no record.
// With a custom queryFunction, the lookup loads all folders, as the Python and Java SDKs do. That function,
// for example createCachingFunction, can keep the last reply for offline getSecrets() calls.
const lookupCreateFolders = async (options: SecretManagerOptions, folderUids: string[]): Promise<{driveFolders: KeeperFolder[], folderKeyIds: Set<string>}> => {
    const queryOptions: QueryOptions | undefined = options.queryFunction ? undefined : {foldersFilter: folderUids}
    let lookup = await fetchAndDecryptSecrets(options, queryOptions)
    if (lookup.justBound) {
        lookup = await fetchAndDecryptSecrets(options, queryOptions)
    }
    return {driveFolders: lookup.driveFolders, folderKeyIds: lookup.folderKeyIds}
}

const folderKeyNotFound = (folderUid: string): KeeperError =>
    new KeeperError(`Unable to create record - folder key for ${folderUid} not found. ${DRIVE_FOLDER_HINT}`)

export const createSecret = async (options: SecretManagerOptions, folderUid: string, recordData: any): Promise<string> => {
    const {driveFolders, folderKeyIds} = await lookupCreateFolders(options, [folderUid])
    if (!folderKeyIds.has(folderUid)) {
        throw folderKeyNotFound(folderUid)
    }
    const isDrive = driveFolders.some(f => f.folderUid === folderUid)
    const payload = await prepareCreatePayload(options.storage, {folderUid: folderUid}, recordData, isDrive ? folderUid : undefined)
    await postQuery(options, 'create_secret', payload)
    return payload.recordUid
}

export const createSecret2 = async (options: SecretManagerOptions, createOptions: CreateOptions, recordData: any): Promise<string> => {
    const target = createOptions.subFolderUid || createOptions.folderUid
    const {driveFolders, folderKeyIds} = await lookupCreateFolders(options, [...new Set([createOptions.folderUid, target])])
    const isDrive = (uid: string) => driveFolders.some(f => f.folderUid === uid)
    // The reply lists the shared folder, never a classic subfolder of it.
    if (!folderKeyIds.has(createOptions.folderUid)) {
        throw folderKeyNotFound(createOptions.folderUid)
    }
    // An NSF shared folder hands out no key for a classic subfolder inside it.
    if (isDrive(createOptions.folderUid) && !isDrive(target)) {
        throw folderKeyNotFound(target)
    }
    const payload = await prepareCreatePayload(options.storage, createOptions, recordData, isDrive(target) ? target : undefined)
    await postQuery(options, 'create_secret', payload)
    return payload.recordUid
}

// `folders` is the list from getFolders(options, true). The SDK refuses an NSF target only when
// that list marks it; without a list there is no NSF detection and no extra request. The server
// stays the authorization control.
export const createFolder = async (options: SecretManagerOptions, createOptions: CreateOptions, folderName: string, folders?: KeeperFolder[]): Promise<string> => {
    const isDriveTarget = (folders || []).some(f => f.isDrive && (f.folderUid === createOptions.folderUid || f.folderUid === createOptions.subFolderUid))
    if (isDriveTarget) {
        throw new KeeperError(DRIVE_FOLDER_CREATE_REFUSED)
    }
    if (!platform.hasKeysCached()) {
        await getSecrets(options) // need to warm up keys cache before posting a record
    }
    const payload = await prepareCreateFolderPayload(options.storage, createOptions, folderName)
    await postQuery(options, 'create_folder', payload)
    return payload.folderUid
}

// `folders` is the list getFolders() returned; pass it to skip the extra request this call makes
// when the list is omitted or empty. The folder's own entry supplies its cipher (useGcm), because
// the data must be written in the cipher the folder already uses. A folder missing from the list
// is refused, not guessed at: guessing CBC would corrupt a GCM folder's name.
//
// The rename changes only the name and keeps the other folder data, for example the color. A
// supplied entry can have no complete data or no useGcm. Also, the key cache can lack the folder
// key for the cipher of the entry. In each case, this call reads the folders one more time. It
// reads the folders at most once (a new client also gets the bind read). If the data is still not
// available, the call throws a KeeperError and sends no update. A supplied list must be current:
// an older list can overwrite a later change by another client.
export const updateFolder = async (options: SecretManagerOptions, folderUid: string, folderName: string, folders?: KeeperFolder[]): Promise<void> => {
    if ((folders || []).some(f => f.isDrive && f.folderUid === folderUid)) {
        throw new KeeperError(DRIVE_FOLDER_UPDATE_REFUSED)
    }
    if (!platform.hasKeysCached()) {
        await getSecrets(options) // need to warm up keys cache before posting a record
    }
    // fetchFoldersCompletingBind, not getFolders: getFolders clears the key cache first, which would
    // drop the record and file keys the caller cached with getSecrets and break later updates and
    // downloads, whether or not the rename succeeds.
    // Do not call onDecryptionError for this lookup. An error in a different folder must not stop
    // the rename. If the SDK cannot decrypt the target folder, the list does not include it.
    const readFolders = () => fetchFoldersCompletingBind(options, false)
    const findFolder = (list: KeeperFolder[]): KeeperFolder => {
        const found = list.find(f => f.folderUid === folderUid)
        if (!found) {
            throw new KeeperError(`Unable to update folder - folder ${folderUid} was not found in the folder list`)
        }
        return found
    }
    const listSupplied = !!folders && folders.length > 0
    let folder = findFolder(listSupplied ? folders! : await readFolders())
    let foldersRead = !listSupplied
    // A list that this call read is already current. Only a supplied list can be incomplete.
    // getFolders sets useGcm on every classic folder. An entry without useGcm does not name the
    // folder cipher, also when it has no parentUid, so read the folders again.
    if (listSupplied && (!isPlainJsonObject(folder.data) || folder.useGcm === undefined)) {
        folder = findFolder(await readFolders())
        foldersRead = true
    }
    const preparePayload = async (entry: KeeperFolder): Promise<UpdateFolderPayload> => {
        if (!isPlainJsonObject(entry.data)) {
            throw new KeeperError(`Unable to update folder - complete folder data for ${folderUid} not found`)
        }
        return prepareUpdateFolderPayload(options.storage, folderUid, folderName, entry.useGcm, entry.data)
    }
    let payload: UpdateFolderPayload
    try {
        payload = await preparePayload(folder)
    } catch (e) {
        // A supplied list holds no folder keys. getSecrets clears the key cache and loads no
        // subfolder key. So if the key is missing and this call did not read the folders yet, read
        // them once and use that entry.
        if (foldersRead || !(e instanceof KeeperCryptoError && e.failure === 'missing-key')) {
            throw e
        }
        payload = await preparePayload(findFolder(await readFolders()))
    }
    await postQuery(options, 'update_folder', payload)
}

// `timeoutMs` is the 2nd argument and `options` an additive 3rd: neither `downloadFile` nor
// `downloadThumbnail` has ever taken more than one argument in a published version, so no order
// here is a breaking change on its own. `options` lets a caller who configured requestTimeoutMs
// once get it applied here too, the way uploadFile already does; an explicit `timeoutMs` still
// wins when passed, for a single oversized file that needs longer than the configured default.
//
// options.allowUnverifiedCertificate is not honored here: platform.get has no such parameter,
// unlike platform.post.
export const downloadFile = async (file: KeeperFile, timeoutMs?: number, options?: SecretManagerOptions): Promise<Uint8Array> => {
    const fileResponse = await platform.get(file.url!, {}, validateTimeoutMs(timeoutMs ?? options?.requestTimeoutMs))
    return platform.decrypt(fileResponse.data, file.fileUid)
}

export const downloadThumbnail = async (file: KeeperFile, timeoutMs?: number, options?: SecretManagerOptions): Promise<Uint8Array> => {
    const fileResponse = await platform.get(file.thumbnailUrl!, {}, validateTimeoutMs(timeoutMs ?? options?.requestTimeoutMs))
    return platform.decrypt(fileResponse.data, file.fileUid)
}

export const uploadFile = async (options: SecretManagerOptions, ownerRecord: KeeperRecord, file: KeeperFileUpload, timeoutMs?: number): Promise<string> => {
    // Resolved before prepareFileUploadPayload/postQuery run: postQuery's 'add_file' call
    // allocates an upload placeholder URL on the backend, so validating this function's own
    // upload timeout only at the platform.fileUpload call below let a bad value fail after that
    // allocation already happened, leaving a fileRef pointing at content that was never uploaded.
    const resolvedUploadTimeoutMs = validateTimeoutMs(timeoutMs ?? options.requestTimeoutMs)
    const { payload, encryptedFileData } = await prepareFileUploadPayload(options.storage, ownerRecord, file)
    const responseData = await postQuery(options, 'add_file', payload)
    const response = JSON.parse(platform.bytesToString(responseData)) as SecretsManagerAddFileResponse
    const uploadResult = await platform.fileUpload(response.url, JSON.parse(response.parameters), encryptedFileData, resolvedUploadTimeoutMs)
    if (uploadResult.statusCode !== response.successStatusCode) {
        throw new Error(`Upload failed (${uploadResult.statusMessage}), code ${uploadResult.statusCode}`)
    }
    return payload.fileRecordUid
}

export const addCustomField = (record: KeeperRecord, field: KeeperRecordField): void => {
    if (record.data.custom == null || record.data.custom == undefined)
        record.data.custom = []
    record.data.custom.push(field)
}

export class KeeperRecordField {
    type: string = ''
    label?: string
}

export class LoginField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'login'
        this.value = [value]
      }
}

export type PasswordComplexity = {
    length?: number
    caps?: number
    lowercase?: number
    digits?: number
    special?: number
}

export class PasswordField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    enforceGeneration? : boolean
    complexity? : PasswordComplexity
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'password'
        this.value = [value]
      }
}

export class UrlField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'url'
        this.value = [value]
      }
}

// 'file' - obsolete and removed legacy field - "fldt_file": { key: 'file_or_photo', default: "File or Photo" },
export class FileRefField extends KeeperRecordField {
    required? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'fileRef'
        this.value = [value]
      }
}

export class OneTimeCodeField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'oneTimeCode'
        this.value = [value]
      }
}

export class OtpField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'otp'
        this.value = [value]
      }
}

export type Name = {
    first?: string
    middle?: string
    last?: string
}

export class NameField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: Name[]
    constructor(value: Name) {
        super()
        this.type = 'name'
        this.value = [value]
      }
}

export class BirthDateField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: number[]
    constructor(value: number) {
        super()
        this.type = 'birthDate'
        this.value = [value]
      }
}

export class DateField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: number[]
    constructor(value: number) {
        super()
        this.type = 'date'
        this.value = [value]
      }
}

export class ExpirationDateField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: number[]
    constructor(value: number) {
        super()
        this.type = 'expirationDate'
        this.value = [value]
      }
}

export class TextField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'text'
        this.value = [value]
      }
}

export type SecurityQuestion = {
    question?: string
    answer?: string
}

export class SecurityQuestionField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: SecurityQuestion[]
    constructor(value: SecurityQuestion) {
        super()
        this.type = 'securityQuestion'
        this.value = [value]
      }
}

export class MultilineField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'multiline'
        this.value = [value]
      }
}

export class EmailField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'email'
        this.value = [value]
      }
}

export class CardRefField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'cardRef'
        this.value = [value]
      }
}

export class AddressRefField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'addressRef'
        this.value = [value]
      }
}

export class PinCodeField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'pinCode'
        this.value = [value]
      }
}

export type Phone = {
    region?: string
    number?: string
    ext?: string
    type?: string
}

export class PhoneField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: Phone[]
    constructor(value: Phone) {
        super()
        this.type = 'phone'
        this.value = [value]
      }
}

export class SecretField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'secret'
        this.value = [value]
      }
}

export class SecureNoteField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'note'
        this.value = [value]
      }
}

export class AccountNumberField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'accountNumber'
        this.value = [value]
      }
}

export type PaymentCard = {
    cardNumber?: string
    cardExpirationDate?: string
    cardSecurityCode?: string
}

export class PaymentCardField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: PaymentCard[]
    constructor(value: PaymentCard) {
        super()
        this.type = 'paymentCard'
        this.value = [value]
      }
}

export type BankAccount = {
    accountType?: string
    routingNumber?: string
    accountNumber?: string
    otherType?: string
}

export class BankAccountField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: BankAccount[]
    constructor(value: BankAccount) {
        super()
        this.type = 'bankAccount'
        this.value = [value]
      }
}

export type KeyPair = {
    publicKey?: string
    privateKey?: string
}

export class KeyPairField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: KeyPair[]
    constructor(value: KeyPair) {
        super()
        this.type = 'keyPair'
        this.value = [value]
      }
}

export type Host = {
    hostName?: string
    port?: string
}

export class HostField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: Host[]
    constructor(value: Host) {
        super()
        this.type = 'host'
        this.value = [value]
      }
}

export type Address = {
    street1?: string
    street2?: string
    city?: string
    state?: string
    country?: string
    zip?: string
}

export class AddressField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: Address[]
    constructor(value: Address) {
        super()
        this.type = 'address'
        this.value = [value]
      }
}

export class LicenseNumberField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'licenseNumber'
        this.value = [value]
      }
}

export class RecordRefField extends KeeperRecordField {
    required? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'recordRef'
        this.value = [value]
      }
}

export type Schedule = {
    type?: string
    cron?: string
    // utcTime - replaced by time and tz
    time?: string
    tz?: string
    weekday?: string
    intervalCount?: number
}

export class ScheduleField extends KeeperRecordField {
    required? : boolean
    value?: Schedule[]
    constructor(value: Schedule) {
        super()
        this.type = 'schedule'
        this.value = [value]
      }
}

export type Script = {
    fileRef?: string
    command?: string
    recordRef?: string[]
}

export class ScriptField extends KeeperRecordField {
    required?: boolean
    privacyScreen?: boolean
    value?: Script[]
    constructor(value: Script) {
        super()
        this.type = 'script'
        this.value = [value]
      }
}

export class DirectoryTypeField extends KeeperRecordField {
    required? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'directoryType'
        this.value = [value]
      }
}

export class DatabaseTypeField extends KeeperRecordField {
    required? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'databaseType'
        this.value = [value]
      }
}

export class PamHostnameField extends KeeperRecordField {
    required? : boolean
    privacyScreen? : boolean
    value?: Host[]
    constructor(value: Host) {
        super()
        this.type = 'pamHostname'
        this.value = [value]
      }
}

export type AllowedSettings = {
    connections? : boolean
    portForwards? : boolean
    rotation? : boolean
    sessionRecording? : boolean
    typescriptRecording? : boolean
}

export type PamResource = {
    controllerUid?: string
    folderUid?: string
    resourceRef?: string[]
    allowedSettings?: AllowedSettings
}

export class PamResourceField extends KeeperRecordField {
    required? : boolean
    value?: PamResource[]
    constructor(value: PamResource) {
        super()
        this.type = 'pamResources'
        this.value = [value]
      }
}

export class CheckboxField extends KeeperRecordField {
    required? : boolean
    value?: boolean[]
    constructor(value: boolean) {
        super()
        this.type = 'checkbox'
        this.value = [value]
      }
}

export type PrivateKey = {
    crv?: string
    d?: string
    ext?: boolean
    key_ops?: string[]
    kty?: string
    x?: string
    y?: string
}

export type Passkey = {
    privateKey?: PrivateKey
    credentialId?: string
    signCount?: number
    userId?: string
    relyingParty?: string
    username?: string
    createdDate?: number
}

export class PasskeyField extends KeeperRecordField {
    required?: boolean
    value?: Passkey[]
    constructor(value: Passkey) {
        super()
        this.type = 'passkey'
        this.value = [value]
      }
}

export class IsSSIDHiddenField extends KeeperRecordField {
    required? : boolean
    value?: boolean[]
    constructor(value: boolean) {
        super()
        this.type = 'isSSIDHidden'
        this.value = [value]
      }
}

export class WifiEncryptionField extends KeeperRecordField {
    required? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'wifiEncryption'
        this.value = [value]
      }
}

export class DropdownField extends KeeperRecordField {
    required? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'dropdown'
        this.value = [value]
      }
}

export class RbiUrlField extends KeeperRecordField {
    required? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'rbiUrl'
        this.value = [value]
      }
}

export type AppFiller = {
    applicationTitle?: string
    contentFilter?: string
    macroSequence?: string
}

export class AppFillerField extends KeeperRecordField {
    required?: boolean
    privacyScreen? : boolean
    value?: AppFiller[]
    constructor(value: AppFiller) {
        super()
        this.type = 'appFiller'
        this.value = [value]
      }
}

export type PamRbiConnection = {
    protocol?: string
    userRecords?: string[]
    allowUrlManipulation?: boolean
    allowedUrlPatterns?: string
    allowedResourceUrlPatterns?: string
    httpCredentialsUid?: string
    autofillConfiguration?: string
}

export type PamRemoteBrowserSetting = {
    connection?: PamRbiConnection
}

export class PamRemoteBrowserSettingsField extends KeeperRecordField {
    required?: boolean
    value?: PamRemoteBrowserSetting[]
    constructor(value: PamRemoteBrowserSetting) {
        super()
        this.type = 'pamRemoteBrowserSettings'
        this.value = [value]
      }
}

export type PamSettingsConnection = {
    protocol?: string
    userRecords?: string[]
    security?: string
    ignoreCert?: boolean
    resizeMethod?: string
    colorScheme?: string
    dbConnectionMethod?: string
}

export type PamSettingsPortForward = {
    reusePort?: boolean
    port?: string
}

export type PamSetting = {
    portForward?: PamSettingsPortForward[]
    connection?: PamSettingsConnection[]
}

export class PamSettingsField extends KeeperRecordField {
    required?: boolean
    value?: PamSetting[]
    constructor(value: PamSetting) {
        super()
        this.type = 'pamSettings'
        this.value = [value]
      }
}

export class TrafficEncryptionSeedField extends KeeperRecordField {
    required? : boolean
    value?: string[]
    constructor(value: string) {
        super()
        this.type = 'trafficEncryptionSeed'
        this.value = [value]
      }
}

// List of retired field types:
// trafficEncryptionKey - replaced by trafficEncryptionSeed
// pamProvider - deprecated for legacy/internal use only
// controller - deprecated for legacy/internal use only
