import {spawn} from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const b64url = (text: string) => Buffer.from(text).toString('base64url')

// Fake values only.
const TOKEN_SIGNATURE = b64url('FAKE-SIGNATURE-SHARED')
const TOKEN = `${b64url('{"alg":"RS256","typ":"JWT"}')}.${b64url('{"iss":"FAKE-OIDC-SHARED"}')}.${TOKEN_SIGNATURE}`
const DIST = path.resolve(__dirname, '..', 'dist', 'index.cjs.js')
const CONFIG_NAME = 'ksm-config.json'

const CONFIG = {
    hostname: 'fake.keepersecurity.com',
    clientId: b64url('FAKE-CLIENT-ID-SHARED'),
    appKey: Buffer.alloc(32, 7).toString('base64'),
    appOwnerPublicKey: 'BFakeOwnerPublicKeyForTests',
    authType: 'oauth',
}

// Each child loads the SDK, writes a ready file, and waits for the go file. The parent writes the
// go file when both children are ready, so both start their requests at about the same time. The
// fake server asks for key id 8 once, then answers OK. The child checks that each request
// carries the token, and exits 0 only after two requests.
const CHILD_SCRIPT = `
const fs = require('fs')
const [dist, configPath, goFile] = process.argv.slice(2)
const sdk = require(dist)
const enc = new TextEncoder()
const waitForGo = async () => {
    fs.writeFileSync(goFile + '.ready.' + process.pid, '')
    const end = Date.now() + 10000
    while (!fs.existsSync(goFile)) {
        if (Date.now() > end) throw new Error('no go signal')
        await new Promise(resolve => setTimeout(resolve, 5))
    }
}
const main = async () => {
    await waitForGo()
    let calls = 0
    const storage = sdk.localConfigStorage(configPath)
    await sdk.getSecrets({
        storage,
        throttleSleep: async () => {},
        queryFunction: async (_url, tk, payload) => {
            calls++
            const header = payload.authorization || ''
            if (!header.startsWith('EncryptedBearer ')) throw new Error('no bearer header')
            const sent = sdk.platform.bytesToString(await sdk.platform.decryptWithKey(sdk.platform.base64ToBytes(header.slice(16)), tk.key))
            if (sent !== process.env.KSM_OIDC_TOKEN) throw new Error('the bearer does not hold the token')
            if (calls === 1) {
                return {statusCode: 400, data: enc.encode(JSON.stringify({error: 'key', key_id: 8})), headers: []}
            }
            if (tk.publicKeyId !== 8) throw new Error('unexpected key id')
            return {statusCode: 200, data: await sdk.platform.encryptWithKey(enc.encode('{}'), tk.key), headers: []}
        },
    })
    if (calls !== 2) throw new Error('unexpected request count')
    process.stdout.write('child done\\n')
}
main().then(() => process.exit(0), (e) => {
    process.stderr.write('child failed: ' + (e && e.message) + '\\n')
    process.exit(1)
})
`

type ChildResult = { code: number | null, signal: NodeJS.Signals | null, stdout: string, stderr: string }

const runChild = (script: string, configPath: string, goFile: string): Promise<ChildResult> => new Promise((resolve, reject) => {
    const env: NodeJS.ProcessEnv = {...process.env, KSM_OIDC_TOKEN: TOKEN}
    delete env.KSM_OIDC_TOKEN_FILE
    const child = spawn(process.execPath, [script, DIST, configPath, goFile], {env, stdio: ['ignore', 'pipe', 'pipe']})
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    const timer = setTimeout(() => child.kill('SIGKILL'), 20000)
    child.on('error', (e) => {
        clearTimeout(timer)
        reject(e)
    })
    child.on('close', (code, signal) => {
        clearTimeout(timer)
        resolve({code, signal, stdout, stderr})
    })
})

let tmpDir: string
let configDir: string
let savedEnv: { token?: string; file?: string }

beforeEach(() => {
    savedEnv = {token: process.env.KSM_OIDC_TOKEN, file: process.env.KSM_OIDC_TOKEN_FILE}
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ksm-oidc-shared-'))
    configDir = path.join(tmpDir, 'config')
    fs.mkdirSync(configDir)
})

afterEach(() => {
    delete process.env.KSM_OIDC_TOKEN
    delete process.env.KSM_OIDC_TOKEN_FILE
    if (savedEnv.token !== undefined) process.env.KSM_OIDC_TOKEN = savedEnv.token
    if (savedEnv.file !== undefined) process.env.KSM_OIDC_TOKEN_FILE = savedEnv.file
    fs.rmSync(tmpDir, {recursive: true, force: true})
})

describe('two processes share one OIDC config file', () => {
    test('both rotate the key id and the config stays valid', async () => {
        expect(fs.existsSync(DIST)).toBe(true)
        const configPath = path.join(configDir, CONFIG_NAME)
        fs.writeFileSync(configPath, JSON.stringify(CONFIG, null, 2), {mode: 0o600})
        const script = path.join(tmpDir, 'child.js')
        fs.writeFileSync(script, CHILD_SCRIPT)
        const goFile = path.join(tmpDir, 'go')

        const running = [runChild(script, configPath, goFile), runChild(script, configPath, goFile)]
        const readyBy = Date.now() + 15000
        while (fs.readdirSync(tmpDir).filter(name => name.startsWith('go.ready.')).length < 2 && Date.now() < readyBy) {
            await new Promise(resolve => setTimeout(resolve, 5))
        }
        fs.writeFileSync(goFile, '')
        const results = await Promise.all(running)

        for (const result of results) {
            expect({code: result.code, signal: result.signal, stderr: result.stderr}).toEqual({code: 0, signal: null, stderr: ''})
            expect(result.stdout).toBe('child done\n')
            for (const text of [result.stdout, result.stderr]) {
                expect(text).not.toContain(TOKEN)
                expect(text).not.toContain(TOKEN_SIGNATURE)
            }
        }

        const saved = JSON.parse(fs.readFileSync(configPath, 'utf8'))
        expect(saved).toEqual({...CONFIG, serverPublicKeyId: '8'})
        expect(fs.readdirSync(configDir)).toEqual([CONFIG_NAME])
    }, 30000)
})
