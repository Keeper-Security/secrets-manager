using NUnit.Framework;
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    // KSM-2090: federated (OIDC) clients. A configuration with authType "oauth" has no private key. Each
    // request carries an OIDC token encrypted with that request's transmission key as
    // "Authorization: EncryptedBearer <base64>". These tests drive the public API through a recording
    // query function that decrypts every request with the attempt's transmission key. They change
    // process-wide state (environment variables, Console.Error), so they do not run in parallel.
    [NonParallelizable]
    public class OidcTests
    {
        private const string Host = "oidc.example.invalid";
        private const string RecordUid = "OIDCRECORDUID000000000";

        // ------------------------------------------------------------ helpers

        // A token with the shape of a compact signed JWT. The backend checks the signature; the SDK only
        // checks the shape.
        private static string FakeJwt(string tag)
        {
            static string Enc(string s) => CryptoUtils.WebSafe64FromBytes(Encoding.UTF8.GetBytes(s));
            return Enc("{\"alg\":\"RS256\",\"typ\":\"JWT\"}") + "." + Enc("{\"sub\":\"" + tag + "\"}") + "." + Enc("signature-" + tag);
        }

        private static string B64(byte[] data) => CryptoUtils.BytesToBase64(data);

        private sealed class Request
        {
            public string Url;
            public string Authorization;
            public byte[] Signature;
            public int PublicKeyId;
            public string TransmissionKey;
            public string EncryptedKey;
            public string Token; // the decrypted bearer token, null when there is none
            public Dictionary<string, JsonElement> Body;
        }

        // Answers each request with the next queued reply. A reply is built with the attempt's
        // transmission key, so a success reply decrypts in the SDK. Thread safe.
        private sealed class Server
        {
            private readonly Queue<Func<TransmissionKey, Request, KeeperHttpResponse>> _replies = new();
            public readonly List<Request> Requests = new();
            public readonly List<string> Problems = new();
            public byte[] AppKey;

            public Task<KeeperHttpResponse> Run(string url, TransmissionKey tk, EncryptedPayload payload, string proxy)
            {
                var rq = new Request
                {
                    Url = url, Authorization = payload.Authorization, Signature = payload.Signature, PublicKeyId = tk.PublicKeyId,
                    TransmissionKey = B64(tk.Key), EncryptedKey = B64(tk.EncryptedKey),
                };
                try
                {
                    rq.Body = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(CryptoUtils.Decrypt(payload.Payload, tk.Key));
                }
                catch (Exception e)
                {
                    lock (Problems) Problems.Add("the body does not decrypt with the attempt's transmission key: " + e.GetType().Name);
                }
                if (payload.Authorization != null && payload.Authorization.StartsWith("EncryptedBearer "))
                {
                    try
                    {
                        var encrypted = Convert.FromBase64String(payload.Authorization.Substring("EncryptedBearer ".Length));
                        rq.Token = Encoding.UTF8.GetString(CryptoUtils.Decrypt(encrypted, tk.Key));
                    }
                    catch (Exception e)
                    {
                        lock (Problems) Problems.Add("the bearer does not decrypt with the attempt's transmission key: " + e.GetType().Name);
                    }
                }

                Func<TransmissionKey, Request, KeeperHttpResponse> next;
                lock (this)
                {
                    Requests.Add(rq);
                    if (_replies.Count == 0)
                    {
                        lock (Problems) Problems.Add($"unexpected request {Requests.Count} to {url}");
                        return Task.FromResult(new KeeperHttpResponse(Encoding.UTF8.GetBytes("{\"error\":\"test\",\"message\":\"no reply queued\"}"), true, 599));
                    }
                    next = _replies.Dequeue();
                }
                return Task.FromResult(next(tk, rq));
            }

            public Server Reply(Func<TransmissionKey, Request, KeeperHttpResponse> reply)
            {
                lock (this) _replies.Enqueue(reply);
                return this;
            }

            public Server Records() => Reply((tk, _) => RecordsReply(tk, AppKey));
            public Server Empty() => Reply((_, _) => new KeeperHttpResponse(Array.Empty<byte>(), false, 200));
            public Server Plain(int status, string body) => Reply((_, _) => new KeeperHttpResponse(Encoding.UTF8.GetBytes(body), true, status));
            public Server Throttled() => Plain(403, "{\"error\":\"throttled\",\"message\":\"throttled\"}");
            public Server KeyRotation(int keyId) => Plain(401, $"{{\"error\":\"key\",\"key_id\":{keyId}}}");
        }

        private const string RecordJson = "{\"title\":\"OIDC Record\",\"type\":\"login\",\"fields\":[{\"type\":\"login\",\"value\":[\"oidc-login\"]},{\"type\":\"password\",\"value\":[\"oidc-password\"]}],\"custom\":[]}";

        private static KeeperHttpResponse RecordsReply(TransmissionKey tk, byte[] appKey)
        {
            var recordKey = CryptoUtils.GetRandomBytes(32);
            var response = new SecretsManagerResponse
            {
                records = new[]
                {
                    new SecretsManagerResponseRecord
                    {
                        recordUid = RecordUid, recordKey = B64(CryptoUtils.Encrypt(recordKey, appKey)),
                        data = B64(CryptoUtils.Encrypt(Encoding.UTF8.GetBytes(RecordJson), recordKey)), revision = 1,
                    },
                },
            };
            return new KeeperHttpResponse(CryptoUtils.Encrypt(JsonUtils.SerializeJson(response), tk.Key), false, 200);
        }

        // A federated configuration as a JSON object.
        private static (Dictionary<string, string> Config, byte[] AppKey) OidcConfig(bool withOwnerKey = true)
        {
            var appKey = CryptoUtils.GetRandomBytes(32);
            var config = new Dictionary<string, string>
            {
                ["hostname"] = Host,
                ["clientId"] = B64(CryptoUtils.GetRandomBytes(64)),
                ["appKey"] = B64(appKey),
                ["authType"] = "oauth",
            };
            if (withOwnerKey)
            {
                config["appOwnerPublicKey"] = B64(CryptoUtils.ExportPublicKey(CryptoUtils.GenerateKeyPair()));
            }
            return (config, appKey);
        }

        private static string ToJson(Dictionary<string, string> config) => JsonSerializer.Serialize(config);

        private static SecretsManagerOptions Options(IKeyValueStorage storage, Server server) =>
            new SecretsManagerOptions(storage, server.Run, false, null, _ => Task.CompletedTask);

        private static (SecretsManagerOptions Options, Server Server, Dictionary<string, string> Config) Federated(
            string token = null, Func<Task<string>> function = null, bool withOwnerKey = true, IKeyValueStorage storage = null)
        {
            var (config, appKey) = OidcConfig(withOwnerKey);
            var server = new Server { AppKey = appKey };
            var options = Options(storage ?? new InMemoryStorage(ToJson(config)), server);
            options.OidcToken = token;
            options.OidcTokenFunction = function;
            return (options, server, config);
        }

        // A storage whose writes fail, like a mounted Kubernetes Secret. The test can change the stored
        // values, like an operator who updates the Secret.
        private sealed class ReadOnlyStorage : IKeyValueStorage
        {
            private readonly Dictionary<string, string> _values;
            public int WriteAttempts;

            public ReadOnlyStorage(Dictionary<string, string> values)
            {
                _values = new Dictionary<string, string>(values);
            }

            public void Set(string key, string value)
            {
                lock (_values) _values[key] = value;
            }

            public string GetString(string key)
            {
                lock (_values) return _values.TryGetValue(key, out var v) ? v : null;
            }

            public byte[] GetBytes(string key)
            {
                var v = GetString(key);
                return v == null ? null : CryptoUtils.Base64ToBytes(v);
            }

            public void SaveString(string key, string value) => Fail();
            public void SaveBytes(string key, byte[] value) => Fail();
            public void Delete(string key) => Fail();

            private void Fail()
            {
                System.Threading.Interlocked.Increment(ref WriteAttempts);
                throw new UnauthorizedAccessException("Read-only file system: /var/run/secrets/very-secret-config-path");
            }
        }

        private StringWriter _err;
        private StringWriter _out;
        private TextWriter _originalErr;
        private TextWriter _originalOut;
        private string _originalKsmConfig;
        private readonly List<string> _cleanup = new();

        private string Logs => _err.ToString() + _out.ToString();

        [SetUp]
        public void SetUp()
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            Environment.SetEnvironmentVariable(OidcAuth.EnvTokenFile, null);
            Environment.SetEnvironmentVariable(OidcAuth.EnvToken, null);
            _originalKsmConfig = Environment.GetEnvironmentVariable("KSM_CONFIG");
            _originalErr = Console.Error;
            _originalOut = Console.Out;
            _err = new StringWriter();
            _out = new StringWriter();
            Console.SetError(_err);
            Console.SetOut(_out);
        }

        [TearDown]
        public void TearDown()
        {
            Oidc.SkipPreOpenSizeCheck = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
            Oidc.ForceBlockingOpen = false;
            Console.SetError(_originalErr);
            Console.SetOut(_originalOut);
            Environment.SetEnvironmentVariable(OidcAuth.EnvTokenFile, null);
            Environment.SetEnvironmentVariable(OidcAuth.EnvToken, null);
            Environment.SetEnvironmentVariable("KSM_CONFIG", _originalKsmConfig);
            foreach (var path in _cleanup)
            {
                try
                {
                    if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                    {
                        Chmod(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                        foreach (var entry in Directory.Exists(path) ? Directory.GetFileSystemEntries(path) : Array.Empty<string>())
                        {
                            if (!new FileInfo(entry).Attributes.HasFlag(FileAttributes.ReparsePoint) && File.Exists(entry))
                                Chmod(entry, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                        }
                    }
                    if (Directory.Exists(path)) Directory.Delete(path, true);
                    else if (File.Exists(path)) File.Delete(path);
                }
                catch (Exception)
                {
                    // best effort
                }
            }
            _cleanup.Clear();
        }

        private string TempDir()
        {
            var dir = Path.Combine(Path.GetTempPath(), "ksm-oidc-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            _cleanup.Add(dir);
            return dir;
        }

        private static bool IsUnix => !RuntimeInformation.IsOSPlatform(OSPlatform.Windows);

        private static void Chmod(string path, UnixFileMode mode)
        {
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, mode);
        }

        private static bool IsRoot => IsUnix && GetEuid() == 0;

        // The C library of the test host: glibc, musl (Alpine names it by architecture) or macOS libSystem.
        private const string TestLibc = "ksm-oidc-test-libc";

        static OidcTests()
        {
            NativeLibrary.SetDllImportResolver(typeof(OidcTests).Assembly, (name, assembly, searchPath) =>
            {
                if (name != TestLibc) return IntPtr.Zero;
                var musl = RuntimeInformation.ProcessArchitecture switch
                {
                    Architecture.X64 => "libc.musl-x86_64.so.1",
                    Architecture.Arm64 => "libc.musl-aarch64.so.1",
                    Architecture.Arm => "libc.musl-armv7.so.1",
                    _ => "libc.musl-x86.so.1",
                };
                foreach (var candidate in new[] { "libc.so.6", musl, "libc", "/usr/lib/libSystem.B.dylib" })
                {
                    if (NativeLibrary.TryLoad(candidate, out var handle)) return handle;
                }
                return IntPtr.Zero;
            });
        }

        [DllImport(TestLibc, EntryPoint = "geteuid")] private static extern uint GetEuid();
        [DllImport(TestLibc, EntryPoint = "rename", SetLastError = true)] private static extern int Rename(string from, string to);
        [DllImport(TestLibc, EntryPoint = "mkfifo", SetLastError = true)] private static extern int Mkfifo(string path, uint mode);

        private static bool IsMusl => RuntimeInformation.IsOSPlatform(OSPlatform.Linux) && Directory.GetFiles("/lib", "ld-musl-*").Length > 0;

        // rename(2) replaces a symbolic link atomically, as the kubelet swaps ..data.
        private static void AtomicRename(string from, string to)
        {
            Assert.That(Rename(from, to), Is.EqualTo(0), "rename failed");
        }

        private static bool MakeFifo(string path)
        {
            try
            {
                return Mkfifo(path, Convert.ToUInt32("600", 8)) == 0;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private void AssertNoTokenLeak(string token, params string[] texts)
        {
            var parts = new[] { token }.Concat(token.Split('.')).ToArray();
            foreach (var text in texts.Append(Logs))
            {
                foreach (var part in parts)
                {
                    Assert.That(text, Does.Not.Contain(part), "the token (or a part of it) leaked");
                }
            }
        }

        private static async Task<Exception> Catch(Func<Task> action)
        {
            try
            {
                await action();
            }
            catch (Exception e)
            {
                return e;
            }
            Assert.Fail("an exception was expected");
            return null;
        }

        // ------------------------------------------------------------ request shape

        [Test]
        public async Task GetSecrets_SendsEncryptedBearer()
        {
            var token = FakeJwt("static");
            var (options, server, config) = Federated(token);
            server.Records();

            var secrets = await SecretsManagerClient.GetSecrets(options);

            Assert.That(server.Problems, Is.Empty);
            Assert.That(secrets.Records.Length, Is.EqualTo(1));
            Assert.That(secrets.Records[0].FieldValue("password").ToString(), Is.EqualTo("oidc-password"), "the record decrypts with the app key");
            var rq = server.Requests.Single();
            Assert.That(rq.Url, Is.EqualTo($"https://{Host}/api/rest/sm/v1/get_secret"));
            Assert.That(rq.Authorization, Does.StartWith("EncryptedBearer "));
            Assert.That(() => Convert.FromBase64String(rq.Authorization.Substring(16)), Throws.Nothing, "standard base64");
            Assert.That(rq.Token, Is.EqualTo(token));
            Assert.That(rq.Authorization, Does.Not.Contain(token), "the token is sent in the clear");
            Assert.That(rq.Signature, Is.Null, "a federated request is not signed");
            Assert.That(rq.Body.ContainsKey("publicKey"), Is.False, "no binding: no publicKey");
            Assert.That(rq.Body["clientId"].GetString(), Is.EqualTo(config["clientId"]));
            Assert.That(rq.PublicKeyId, Is.EqualTo(10));
            Assert.That(OidcAuth.IsOidcConfig(options.Storage), Is.True);
            AssertNoTokenLeak(token);
        }

        [Test]
        public async Task WritePaths_SendEncryptedBearer()
        {
            var token = FakeJwt("writes");
            var (options, server, _) = Federated(token);
            server.Records().Empty().Reply((tk, _) => new KeeperHttpResponse(CryptoUtils.Encrypt(Encoding.UTF8.GetBytes("{\"records\":[]}"), tk.Key), false, 200));

            var secrets = await SecretsManagerClient.GetSecrets(options);
            secrets.Records[0].UpdateFieldValue("password", "new-password");
            await SecretsManagerClient.UpdateSecret(options, secrets.Records[0]);
            await SecretsManagerClient.DeleteSecret(options, new[] { RecordUid });

            Assert.That(server.Problems, Is.Empty);
            Assert.That(server.Requests.Select(r => r.Url.Substring(r.Url.LastIndexOf('/') + 1)), Is.EqualTo(new[] { "get_secret", "update_secret", "delete_secret" }));
            foreach (var rq in server.Requests)
            {
                Assert.That(rq.Token, Is.EqualTo(token), rq.Url);
                Assert.That(rq.Signature, Is.Null, rq.Url);
                Assert.That(rq.Body.ContainsKey("publicKey"), Is.False, rq.Url);
            }
        }

        [Test]
        public async Task SignatureConfig_StillSigns_AndIgnoresTheTokenOption()
        {
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c", Host);
            var appKey = CryptoUtils.GetRandomBytes(32);
            storage.SaveBytes("appKey", appKey);
            var server = new Server { AppKey = appKey };
            var options = Options(storage, server);
            options.OidcToken = FakeJwt("ignored");
            server.Records().Records();

            await SecretsManagerClient.GetSecrets(options);
            await SecretsManagerClient.GetSecrets(options);

            foreach (var rq in server.Requests)
            {
                Assert.That(rq.Authorization, Is.Null);
                Assert.That(rq.Signature, Is.Not.Null.And.Not.Empty);
                Assert.That(rq.Token, Is.Null);
            }
            Assert.That(OidcAuth.IsOidcConfig(storage), Is.False);
            Assert.That(CountOf(Logs, "is not a federated"), Is.EqualTo(1), "one warning for an ignored token option");
        }

        private static int CountOf(string text, string part)
        {
            var count = 0;
            for (var i = text.IndexOf(part, StringComparison.Ordinal); i >= 0; i = text.IndexOf(part, i + part.Length, StringComparison.Ordinal)) count++;
            return count;
        }

        [Test]
        public async Task PostFunction_SendsTheEncryptedBearerHeader()
        {
            HttpListener listener = null;
            string url = null;
            for (var attempt = 0; attempt < 5 && listener == null; attempt++)
            {
                var probe = new TcpListener(IPAddress.Loopback, 0);
                probe.Start();
                var port = ((IPEndPoint)probe.LocalEndpoint).Port;
                probe.Stop();
                var candidate = new HttpListener();
                candidate.Prefixes.Add($"http://127.0.0.1:{port}/");
                try
                {
                    candidate.Start();
                    listener = candidate;
                    url = $"http://127.0.0.1:{port}/api/rest/sm/v1/get_secret";
                }
                catch (HttpListenerException)
                {
                    candidate.Close();
                }
            }
            if (listener == null) Assert.Inconclusive("A local HTTP listener did not start.");

            try
            {
                string authorization = null;
                var serve = Task.Run(async () =>
                {
                    var context = await listener.GetContextAsync();
                    authorization = context.Request.Headers["Authorization"];
                    await context.Request.InputStream.CopyToAsync(Stream.Null);
                    context.Response.StatusCode = 200;
                    context.Response.ContentLength64 = 0;
                    context.Response.Close();
                });
                var payload = new EncryptedPayload(new byte[] { 1, 2, 3 }, null, "EncryptedBearer QUJD");
                var call = Task.Run(() => SecretsManagerClient.PostFunction(url, new TransmissionKey(10, new byte[32], new byte[16]), payload, false));
                var finished = await Task.WhenAny(call, Task.Delay(TimeSpan.FromSeconds(20)));
                Assert.That(finished, Is.SameAs(call), "PostFunction did not return within 20 s");
                await serve;
                Assert.That(authorization, Is.EqualTo("EncryptedBearer QUJD"));
            }
            finally
            {
                listener.Close();
            }
        }

        [Test]
        public void EncryptedPayload_KeepsItsEarlierConstructor()
        {
            Assert.That(typeof(EncryptedPayload).GetConstructor(new[] { typeof(byte[]), typeof(byte[]) }), Is.Not.Null);
            Assert.That(new EncryptedPayload(new byte[1], new byte[1]).Authorization, Is.Null);
        }

        // ------------------------------------------------------------ token sources and retries

        [Test]
        public async Task TokenFunction_RunsOncePerAttempt_AcrossThrottleAndKeyRotation()
        {
            var issued = new List<string>();
            var (options, server, _) = Federated(function: async () =>
            {
                await Task.Yield();
                var token = FakeJwt("attempt-" + (issued.Count + 1));
                issued.Add(token);
                return "  " + token + "\n"; // surrounding whitespace is trimmed
            });
            server.Throttled().KeyRotation(12).Records();

            await SecretsManagerClient.GetSecrets(options);

            Assert.That(server.Problems, Is.Empty);
            Assert.That(server.Requests.Count, Is.EqualTo(3));
            Assert.That(issued.Count, Is.EqualTo(3), "one callback call per attempt");
            for (var i = 0; i < 3; i++)
            {
                Assert.That(server.Requests[i].Token, Is.EqualTo(issued[i]), $"attempt {i + 1} sends the token issued for it");
            }
            Assert.That(server.Requests.Select(r => r.PublicKeyId), Is.EqualTo(new[] { 10, 10, 12 }));
            Assert.That(server.Requests.Select(r => r.TransmissionKey).Distinct().Count(), Is.EqualTo(3), "each attempt has its own transmission key");
            Assert.That(server.Requests.Select(r => r.EncryptedKey).Distinct().Count(), Is.EqualTo(3));
            foreach (var token in issued) AssertNoTokenLeak(token);
        }

        [Test]
        public async Task TokenFile_IsReadForEveryRequest_FollowingTheProjectedTokenLinks()
        {
            if (!IsUnix) Assert.Ignore("needs symbolic links");
            var dir = TempDir();
            // A Kubernetes projected token: <mount>/token -> ..data/token -> ..<timestamp>/token
            var data1 = Path.Combine(dir, "..2026_12_18_01");
            var data2 = Path.Combine(dir, "..2026_12_18_02");
            Directory.CreateDirectory(data1);
            Directory.CreateDirectory(data2);
            var token1 = FakeJwt("file-1");
            var token2 = FakeJwt("file-2");
            File.WriteAllText(Path.Combine(data1, "token"), token1 + "\n");
            File.WriteAllText(Path.Combine(data2, "token"), token2);
            Directory.CreateSymbolicLink(Path.Combine(dir, "..data"), Path.GetFileName(data1));
            var tokenPath = Path.Combine(dir, "token");
            File.CreateSymbolicLink(tokenPath, Path.Combine("..data", "token"));
            Environment.SetEnvironmentVariable(OidcAuth.EnvTokenFile, tokenPath);
            Environment.SetEnvironmentVariable(OidcAuth.EnvToken, FakeJwt("env-loses"));

            var (options, server, _) = Federated();
            server.Records().Records();
            await SecretsManagerClient.GetSecrets(options);
            // Rotate the way the kubelet does: swap the ..data link atomically.
            Directory.CreateSymbolicLink(Path.Combine(dir, "..data_tmp"), Path.GetFileName(data2));
            AtomicRename(Path.Combine(dir, "..data_tmp"), Path.Combine(dir, "..data"));
            await SecretsManagerClient.GetSecrets(options);

            Assert.That(server.Problems, Is.Empty);
            Assert.That(server.Requests.Select(r => r.Token), Is.EqualTo(new[] { token1, token2 }), "the file content at each request");
            AssertNoTokenLeak(token1);
            AssertNoTokenLeak(token2);
            Assert.That(Logs, Does.Not.Contain(dir));
        }

        [Test]
        public async Task EnvToken_IsTheLastFallback_AndIsTrimmed()
        {
            var token = FakeJwt("env");
            Environment.SetEnvironmentVariable(OidcAuth.EnvToken, "\t" + token + "\n");
            Environment.SetEnvironmentVariable(OidcAuth.EnvTokenFile, "   "); // blank counts as not set
            var (options, server, _) = Federated();
            server.Records();

            await SecretsManagerClient.GetSecrets(options);

            Assert.That(server.Requests.Single().Token, Is.EqualTo(token));
        }

        [TestCase(true)]
        [TestCase(false)]
        public async Task Options_WinOverTheEnvironment(bool useFunction)
        {
            Environment.SetEnvironmentVariable(OidcAuth.EnvToken, FakeJwt("env"));
            var file = Path.Combine(TempDir(), "token");
            File.WriteAllText(file, FakeJwt("file"));
            Environment.SetEnvironmentVariable(OidcAuth.EnvTokenFile, file);
            var token = FakeJwt("option");
            var (options, server, _) = useFunction
                ? Federated(function: () => Task.FromResult(token))
                : Federated(token);
            server.Records();

            await SecretsManagerClient.GetSecrets(options);

            Assert.That(server.Requests.Single().Token, Is.EqualTo(token));
        }

        [Test]
        public async Task TokenFile_WinsOverTheEnvToken()
        {
            var token = FakeJwt("file");
            var file = Path.Combine(TempDir(), "token");
            File.WriteAllText(file, token + "\r\n");
            Environment.SetEnvironmentVariable(OidcAuth.EnvTokenFile, file);
            Environment.SetEnvironmentVariable(OidcAuth.EnvToken, FakeJwt("env"));
            var (options, server, _) = Federated();
            server.Records();

            await SecretsManagerClient.GetSecrets(options);

            Assert.That(server.Requests.Single().Token, Is.EqualTo(token));
        }

        // ------------------------------------------------------------ guards

        private static IEnumerable<TestCaseData> ConfigGuardCases()
        {
            yield return new TestCaseData("authType", "OAuth", "must be 'oauth' in lowercase").SetName("ConfigGuard_UppercaseAuthType");
            yield return new TestCaseData("authType", " oauth ", "must be 'oauth' in lowercase").SetName("ConfigGuard_PaddedAuthType");
            yield return new TestCaseData("authType", " OAuth ", "must be 'oauth' in lowercase").SetName("ConfigGuard_PaddedUppercaseAuthType");
            yield return new TestCaseData("clientId", null, "missing clientId").SetName("ConfigGuard_MissingClientId");
            yield return new TestCaseData("appKey", null, "missing appKey").SetName("ConfigGuard_MissingAppKey");
            yield return new TestCaseData("appKey", " ", "missing appKey").SetName("ConfigGuard_BlankAppKey");
        }

        [TestCaseSource(nameof(ConfigGuardCases))]
        public async Task ConfigGuards_FailBeforeAnyRequest(string key, string value, string expected)
        {
            var (config, appKey) = OidcConfig();
            if (value == null) config.Remove(key);
            else config[key] = value;
            var server = new Server { AppKey = appKey };
            var options = Options(new InMemoryStorage(ToJson(config)), server);
            options.OidcToken = FakeJwt("guard");

            var get = await Catch(() => SecretsManagerClient.GetSecrets(options));
            var folders = await Catch(() => SecretsManagerClient.GetFolders(options));
            var delete = await Catch(() => SecretsManagerClient.DeleteSecret(options, new[] { RecordUid }));

            foreach (var e in new[] { get, folders, delete })
            {
                Assert.That(e, Is.TypeOf<KeeperOidcException>());
                Assert.That(e.Message, Does.Contain(expected));
            }
            Assert.That(server.Requests, Is.Empty, "no request may be sent, so a mistyped federated config is never signed");
        }

        [Test]
        public async Task BothTokenOptions_AreAnError()
        {
            var (options, server, _) = Federated(FakeJwt("a"), () => Task.FromResult(FakeJwt("b")));

            var e = await Catch(() => SecretsManagerClient.GetSecrets(options));

            Assert.That(e, Is.TypeOf<KeeperOidcException>());
            Assert.That(e.Message, Does.Contain("not both"));
            Assert.That(server.Requests, Is.Empty);
        }

        [Test]
        public void OneTimeToken_IsRefused_BeforeAnythingIsWritten()
        {
            var (config, _) = OidcConfig();
            var path = Path.Combine(TempDir(), "ksm-config.json");
            File.WriteAllText(path, ToJson(config));
            var before = File.ReadAllBytes(path);

            var e = Assert.Throws<KeeperOidcException>(() =>
                SecretsManagerClient.InitializeStorage(new LocalConfigStorage(path), "US:YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c", "x.example"));
            Assert.That(e.Message, Does.Contain("one-time token cannot be used"));
            Assert.That(File.ReadAllBytes(path), Is.EqualTo(before), "the configuration changed");

            config["authType"] = "OAuth";
            var memory = new InMemoryStorage(ToJson(config));
            Assert.Throws<KeeperOidcException>(() => SecretsManagerClient.InitializeStorage(memory, "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c", "x.example"));
            Assert.That(memory.AsHashTable().Keys.Cast<string>().OrderBy(k => k), Is.EqualTo(config.Keys.OrderBy(k => k)));
        }

        private static IEnumerable<TestCaseData> TokenGuardCases()
        {
            var longToken = new string('a', OidcAuth.MaxTokenLength) + ".b.c";
            yield return new TestCaseData(null, null, null, "No OIDC token source is configured").SetName("TokenGuard_NoSource");
            yield return new TestCaseData(null, (Func<Task<string>>)(() => Task.FromResult("  ")), null, "from SecretsManagerOptions.OidcTokenFunction is empty").SetName("TokenGuard_FunctionEmpty");
            yield return new TestCaseData(null, (Func<Task<string>>)(() => Task.FromResult<string>(null)), null, "SecretsManagerOptions.OidcTokenFunction callback returned no token").SetName("TokenGuard_FunctionNull");
            yield return new TestCaseData(null, (Func<Task<string>>)(() => null), null, "SecretsManagerOptions.OidcTokenFunction callback returned no token").SetName("TokenGuard_FunctionNullTask");
            yield return new TestCaseData("", null, null, "from SecretsManagerOptions.OidcToken is empty").SetName("TokenGuard_OptionEmpty");
            yield return new TestCaseData("not-a-jwt", null, null, "from SecretsManagerOptions.OidcToken is not a signed JWT").SetName("TokenGuard_NotAJwt");
            yield return new TestCaseData("aaa.bbb", null, null, "is not a signed JWT").SetName("TokenGuard_TwoParts");
            yield return new TestCaseData("aaa.bbb.ccc.ddd", null, null, "is not a signed JWT").SetName("TokenGuard_FourParts");
            yield return new TestCaseData("aa+a.bbb.c/c", null, null, "is not a signed JWT").SetName("TokenGuard_BadCharacters");
            yield return new TestCaseData("aaa.bbb.ccc\nddd", null, null, "is not a signed JWT").SetName("TokenGuard_InnerLineBreak");
            yield return new TestCaseData("aaa..ccc", null, null, "is not a signed JWT").SetName("TokenGuard_EmptyPart");
            yield return new TestCaseData(longToken, null, null, "at most 16384 characters").SetName("TokenGuard_TooLong");
            yield return new TestCaseData(null, null, "plain-secret", "from KSM_OIDC_TOKEN is not a signed JWT").SetName("TokenGuard_EnvNotAJwt");
        }

        [TestCaseSource(nameof(TokenGuardCases))]
        public async Task TokenGuards_FailBeforeAnyRequest(string token, Func<Task<string>> function, string env, string expected)
        {
            Environment.SetEnvironmentVariable(OidcAuth.EnvToken, env);
            var (options, server, _) = Federated(token, function);

            var e = await Catch(() => SecretsManagerClient.GetSecrets(options));

            Assert.That(e, Is.InstanceOf<KeeperOidcException>());
            Assert.That(e.Message, Does.Contain(expected));
            Assert.That(server.Requests, Is.Empty, "a token guard must fail before any request");
            if (!string.IsNullOrWhiteSpace(token)) Assert.That(e.Message, Does.Not.Contain(token));
            if (env != null) Assert.That(e.Message, Does.Not.Contain(env));
        }

        [Test]
        public async Task TokenFunction_Failure_NamesTheSource_AndKeepsTheInnerException()
        {
            var (options, server, _) = Federated(function: () => throw new InvalidOperationException("idp down"));

            var e = (KeeperOidcException)await Catch(() => SecretsManagerClient.GetSecrets(options));

            Assert.That(e.Message, Does.Contain("SecretsManagerOptions.OidcTokenFunction callback failed"));
            Assert.That(e.TokenSource, Is.EqualTo("SecretsManagerOptions.OidcTokenFunction"));
            Assert.That(e.InnerException, Is.TypeOf<InvalidOperationException>());
            Assert.That(e.InnerException.Message, Is.EqualTo("idp down"));
            Assert.That(server.Requests, Is.Empty);
        }

        [Test]
        public async Task TokenFileGuards_FailWithoutFallback_AndNeverNameThePath()
        {
            var dir = TempDir();
            var cases = new List<(string Name, string Path, string Expected)>
            {
                ("missing file", Path.Combine(dir, "very-secret-path-name"), "KSM_OIDC_TOKEN_FILE does not exist"),
                ("directory", dir, "KSM_OIDC_TOKEN_FILE is not a regular file"),
            };
            var big = Path.Combine(dir, "big");
            File.WriteAllText(big, new string('a', OidcAuth.MaxTokenLength) + "\n");
            cases.Add(("too large including the line end", big, "larger than 16384 bytes"));
            var blank = Path.Combine(dir, "blank");
            File.WriteAllText(blank, " \n");
            cases.Add(("blank", blank, "from KSM_OIDC_TOKEN_FILE is empty"));
            var zero = Path.Combine(dir, "zero");
            File.WriteAllBytes(zero, Array.Empty<byte>());
            // Unix checks the size before opening (a FIFO also reports 0 bytes); Windows has no FIFOs at a
            // path, so it opens the file and reports the empty token itself.
            cases.Add(("zero bytes", zero, IsUnix ? "is empty or is not a regular file" : "from KSM_OIDC_TOKEN_FILE is empty"));
            var garbage = Path.Combine(dir, "garbage");
            File.WriteAllText(garbage, "file-content-marker");
            cases.Add(("not a JWT", garbage, "from KSM_OIDC_TOKEN_FILE is not a signed JWT"));
            if (IsUnix)
            {
                var fifo = Path.Combine(dir, "fifo");
                if (MakeFifo(fifo)) cases.Add(("fifo", fifo, "is not a regular file"));
                var fifoLink = Path.Combine(dir, "fifo-link");
                if (File.Exists(fifo))
                {
                    File.CreateSymbolicLink(fifoLink, "fifo");
                    cases.Add(("link to a fifo", fifoLink, "is not a regular file"));
                }
                if (File.Exists("/dev/zero")) cases.Add(("device", "/dev/zero", "is not a regular file"));
                var dangling = Path.Combine(dir, "dangling");
                File.CreateSymbolicLink(dangling, "no-such-target");
                cases.Add(("dangling link", dangling, "does not exist"));
                if (!IsRoot)
                {
                    var unreadable = Path.Combine(dir, "unreadable");
                    File.WriteAllText(unreadable, FakeJwt("x"));
                    Chmod(unreadable, UnixFileMode.None);
                    cases.Add(("unreadable", unreadable, "permission denied"));
                }
            }

            foreach (var (name, path, expected) in cases)
            {
                Environment.SetEnvironmentVariable(OidcAuth.EnvTokenFile, path);
                Environment.SetEnvironmentVariable(OidcAuth.EnvToken, FakeJwt("must-not-fall-back"));
                var (options, server, _) = Federated();
                var call = Task.Run(() => SecretsManagerClient.GetSecrets(options));
                var finished = await Task.WhenAny(call, Task.Delay(TimeSpan.FromSeconds(10)));
                Assert.That(finished, Is.SameAs(call), $"{name}: GetSecrets blocked reading the token file");
                var e = await Catch(() => call);
                Assert.That(e, Is.TypeOf<KeeperOidcException>(), name);
                Assert.That(e.Message, Does.Contain(expected), name);
                Assert.That(((KeeperOidcException)e).TokenSource, Is.EqualTo(OidcAuth.EnvTokenFile), name);
                Assert.That(e.Message, Does.Not.Contain(dir).And.Not.Contain("very-secret-path-name").And.Not.Contain("file-content-marker"), name);
                Assert.That(e.InnerException, Is.Null, $"{name}: no inner exception, whose message could name the path");
                Assert.That(server.Requests, Is.Empty, $"{name}: a bad token file must not fall back to KSM_OIDC_TOKEN");
            }
            Assert.That(Logs, Does.Not.Contain(dir));
        }

        [Test]
        public async Task TokenFile_ExactlyTheLimit_IsAccepted()
        {
            var token = new string('a', OidcAuth.MaxTokenLength - 4) + ".b.c";
            var file = Path.Combine(TempDir(), "exact");
            File.WriteAllText(file, token);
            Assert.That(new FileInfo(file).Length, Is.EqualTo(OidcAuth.MaxTokenLength));
            Environment.SetEnvironmentVariable(OidcAuth.EnvTokenFile, file);
            var (options, server, _) = Federated();
            server.Records();

            await SecretsManagerClient.GetSecrets(options);

            Assert.That(server.Requests.Single().Token, Is.EqualTo(token));
        }

        [Test]
        public async Task OpenedTokenFile_ThatIsAFifo_IsRejectedWithoutBlocking()
        {
            // The path can become a FIFO after the checks before the open. The open must not block, and the
            // open file is checked again.
            if (!IsUnix) Assert.Ignore("needs a FIFO");
            var fifo = Path.Combine(TempDir(), "fifo");
            if (!MakeFifo(fifo)) Assert.Ignore("mkfifo is not available");

            var read = Task.Run(() => Oidc.ReadOpenedTokenFile(fifo));
            var finished = await Task.WhenAny(read, Task.Delay(TimeSpan.FromSeconds(10)));

            Assert.That(finished, Is.SameAs(read), "the open blocked on a FIFO");
            var e = await Catch(() => read);
            Assert.That(e.Message, Does.Contain("is not a regular file"));
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux) || RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            {
                Assert.That(Oidc.LastOpenWasNonBlocking, Is.True, "the token file is opened with O_NONBLOCK");
            }
        }

        // A FIFO for the tests below. Unix only.
        private string FifoWithLink(out string link)
        {
            if (!IsUnix) Assert.Ignore("needs a FIFO");
            var dir = TempDir();
            var fifo = Path.Combine(dir, "fifo");
            if (!MakeFifo(fifo)) Assert.Fail("mkfifo failed");
            // A long link name: FileInfo.Length of a Unix link is the length of its target text, not 0.
            link = Path.Combine(dir, "token-link-to-a-fifo");
            File.CreateSymbolicLink(link, "fifo");
            return fifo;
        }

        // Runs a token file read that must not block. If it does block, a writer opens the FIFO so the
        // blocked thread ends and the test run can finish.
        private static async Task<Exception> ReadMustNotBlock(Func<string> read, string fifo)
        {
            var task = Task.Run(read);
            var finished = await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(10)));
            if (finished != task)
            {
                using (new FileStream(fifo, FileMode.Open, FileAccess.Write)) { }
                Assert.Fail("reading the token file blocked on a FIFO");
            }
            return await Catch(() => task);
        }

        [Test]
        public async Task TokenFile_ThatIsALinkToAFifo_FailsFast()
        {
            var fifo = FifoWithLink(out var link);
            Environment.SetEnvironmentVariable(OidcAuth.EnvTokenFile, link);
            Environment.SetEnvironmentVariable(OidcAuth.EnvToken, FakeJwt("must-not-fall-back"));
            var (options, server, _) = Federated();

            var e = await ReadMustNotBlock(() => { SecretsManagerClient.GetSecrets(options).GetAwaiter().GetResult(); return null; }, fifo);

            Assert.That(e, Is.TypeOf<KeeperOidcException>());
            Assert.That(e.Message, Does.Contain("is not a regular file"));
            Assert.That(server.Requests, Is.Empty);
        }

        [Test]
        public async Task PreOpenCheck_MeasuresTheLinkTarget_SoABlockingOpenNeverMeetsAFifo()
        {
            // Without the non-blocking open (a C library the SDK does not know), only the check before the
            // open keeps a FIFO out. It must measure the link target: the link itself has a size above 0.
            var fifo = FifoWithLink(out var link);
            Assert.That(new FileInfo(link).Length, Is.GreaterThan(0), "the premise: a Unix link reports its own length");
            Oidc.ForceBlockingOpen = true;

            var e = await ReadMustNotBlock(() => Oidc.ReadTokenFile(link), fifo);

            Assert.That(e.Message, Does.Contain("is empty or is not a regular file"));
        }

        [Test]
        public void PreOpenCheck_FollowsALinkChain_ToTheRealSize()
        {
            if (!IsUnix) Assert.Ignore("needs symbolic links");
            var dir = TempDir();
            var token = FakeJwt("chain");
            File.WriteAllText(Path.Combine(dir, "real"), token);
            File.CreateSymbolicLink(Path.Combine(dir, "middle"), "real");
            File.CreateSymbolicLink(Path.Combine(dir, "t"), "middle"); // its own length (6) is not the file's
            File.WriteAllText(Path.Combine(dir, "big"), new string('a', OidcAuth.MaxTokenLength + 1));
            File.CreateSymbolicLink(Path.Combine(dir, "b"), "big");
            File.CreateSymbolicLink(Path.Combine(dir, "loop1"), "loop2");
            File.CreateSymbolicLink(Path.Combine(dir, "loop2"), "loop1");
            Oidc.ForceBlockingOpen = true;

            Assert.That(Oidc.FinalLinkTarget(Path.Combine(dir, "t")), Is.EqualTo(Path.Combine(dir, "real")));
            Assert.That(Oidc.ReadTokenFile(Path.Combine(dir, "t")), Is.EqualTo(token));
            Assert.That(() => Oidc.ReadTokenFile(Path.Combine(dir, "b")), Throws.TypeOf<KeeperOidcException>().With.Message.Contains("larger than 16384 bytes"));
            Assert.That(() => Oidc.ReadTokenFile(Path.Combine(dir, "loop1")), Throws.TypeOf<KeeperOidcException>().With.Message.Contains("cannot be read"));
        }

        [Test]
        public void Libc_LoadsOnThisPlatform_AndReadsLinks()
        {
            // The non-blocking open and the readlink fallback need the C library: glibc, musl or libSystem.
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux) && !RuntimeInformation.IsOSPlatform(OSPlatform.OSX)) Assert.Ignore("Linux and macOS only");
            var dir = TempDir();
            File.WriteAllText(Path.Combine(dir, "reg"), "x");
            File.CreateSymbolicLink(Path.Combine(dir, "link"), "reg");

            Assert.That(Oidc.Libc.ReadLink(Path.Combine(dir, "link")), Is.EqualTo("reg"));
            Assert.That(Oidc.Libc.ReadLink(Path.Combine(dir, "reg")), Is.Null);
            Assert.That(Oidc.Libc.Loaded, Is.True, IsMusl ? "musl" : "glibc or libSystem");
        }

        [Test]
        public async Task WithoutThePreOpenSizeCheck_TheOpenedFileIsChecked()
        {
            // Windows skips the size check before the open (a link reports a size of 0 there, and there is no
            // FIFO at a path). The opened file's length and content still decide.
            Oidc.SkipPreOpenSizeCheck = true;
            var dir = TempDir();
            var token = FakeJwt("no-pre-check");
            File.WriteAllText(Path.Combine(dir, "real"), token);
            File.WriteAllBytes(Path.Combine(dir, "zero"), Array.Empty<byte>());
            File.WriteAllText(Path.Combine(dir, "big"), new string('a', OidcAuth.MaxTokenLength + 1));
            var file = Path.Combine(dir, "real");
            if (IsUnix)
            {
                File.CreateSymbolicLink(Path.Combine(dir, "link"), "real");
                file = Path.Combine(dir, "link");
            }

            Assert.That(Oidc.ReadTokenFile(file), Is.EqualTo(token));
            Assert.That(Oidc.ReadTokenFile(Path.Combine(dir, "zero")), Is.Empty, "an empty file reads as empty; the token check rejects it");
            Assert.That(() => Oidc.ReadTokenFile(Path.Combine(dir, "big")), Throws.TypeOf<KeeperOidcException>().With.Message.Contains("larger than 16384 bytes"));
            Assert.That(() => Oidc.ReadTokenFile(Path.Combine(dir, "missing")), Throws.TypeOf<KeeperOidcException>().With.Message.Contains("does not exist"));
            Assert.That(() => Oidc.ReadTokenFile(dir), Throws.TypeOf<KeeperOidcException>().With.Message.Contains("is not a regular file"));
            if (IsUnix)
            {
                var fifo = FifoWithLink(out var link);
                var e = await ReadMustNotBlock(() => Oidc.ReadTokenFile(link), fifo);
                Assert.That(e.Message, Does.Contain("is not a regular file"));
            }
        }

        // ------------------------------------------------------------ server errors

        private static IEnumerable<TestCaseData> RejectionCases()
        {
            yield return new TestCaseData(403, "access_denied", "Token is invalid", "audience (aud, which must be https://" + Host + ")");
            yield return new TestCaseData(500, "unknown", "Unable to verify token", "signing keys");
            yield return new TestCaseData(403, "access_denied", "Federated authentication is not available", "not enabled on this Keeper server");
            yield return new TestCaseData(403, "access_denied", "Federated authentication is only allowed for general clients", "federated client settings");
            yield return new TestCaseData(403, "access_denied", "Secrets Manager access is not allowed for this client", "federated client settings");
            yield return new TestCaseData(403, "access_denied", "Unable to validate Keeper application access", null);
        }

        [TestCaseSource(nameof(RejectionCases))]
        public async Task ServerRejections_KeepStatusCodeAndMessage_NameTheSource_AndAddAHint(int status, string code, string message, string hint)
        {
            var token = FakeJwt("rejected");
            var (options, server, _) = Federated(token);
            server.Plain(status, JsonSerializer.Serialize(new Dictionary<string, string> { ["error"] = code, ["message"] = message }));

            var e = await Catch(() => SecretsManagerClient.GetSecrets(options));

            var oe = e as KeeperOidcRequestException;
            Assert.That(oe, Is.Not.Null, $"got {e.GetType().Name}");
            Assert.That(oe, Is.InstanceOf<KeeperOidcException>());
            Assert.That(oe.StatusCode, Is.EqualTo(status));
            Assert.That(oe.ErrorCode, Is.EqualTo(code));
            Assert.That(oe.ServerMessage, Is.EqualTo(message));
            Assert.That(oe.TokenSource, Is.EqualTo("SecretsManagerOptions.OidcToken"));
            Assert.That(oe.Message, Does.Contain($"HTTP {status}, {code}").And.Contain(message).And.Contain("the token from SecretsManagerOptions.OidcToken"));
            if (hint != null)
            {
                Assert.That(oe.Hint, Does.Contain(hint));
                Assert.That(oe.Message, Does.Contain(hint));
            }
            else
            {
                Assert.That(oe.Hint, Is.Null);
            }
            Assert.That(server.Requests.Count, Is.EqualTo(1), "a rejection is not retried");
            AssertNoTokenLeak(token, oe.Message, oe.ToString());
        }

        [Test]
        public async Task ServerRejection_NamesAnEnvironmentSource()
        {
            var token = FakeJwt("env-rejected");
            Environment.SetEnvironmentVariable(OidcAuth.EnvToken, token);
            var (options, server, _) = Federated();
            server.Plain(403, "{\"error\":\"access_denied\",\"message\":\"Token is invalid\"}");

            var e = (KeeperOidcRequestException)await Catch(() => SecretsManagerClient.GetSecrets(options));

            Assert.That(e.TokenSource, Is.EqualTo(OidcAuth.EnvToken));
            Assert.That(e.Message, Does.Contain("the token from KSM_OIDC_TOKEN"));
            AssertNoTokenLeak(token, e.Message);
        }

        [Test]
        public async Task ServerRejection_ThatEchoesTheToken_DoesNotLeakIt()
        {
            var token = FakeJwt("echoed");
            var (options, server, _) = Federated(token);
            server.Plain(403, "{\"error\":\"access_denied\",\"message\":\"bad token " + token + " part " + token.Split('.')[1] + "\"}");

            var e = (KeeperOidcRequestException)await Catch(() => SecretsManagerClient.GetSecrets(options));

            AssertNoTokenLeak(token, e.Message, e.ServerMessage);
        }

        [Test]
        public async Task OversizedHeaderReply_GetsAHint()
        {
            var (options, server, _) = Federated(FakeJwt("big"));
            server.Plain(400, "<html><body>400 Request Header Or Cookie Too Large</body></html>");

            var e = (KeeperOidcRequestException)await Catch(() => SecretsManagerClient.GetSecrets(options));

            Assert.That(e.StatusCode, Is.EqualTo(400));
            Assert.That(e.ErrorCode, Is.Null);
            Assert.That(e.Message, Does.Contain("no error code").And.Contain("headers are too large"));
        }

        [Test]
        public async Task ThrottleExhausted_EveryRetryCarriesTheToken_AndNothingLeaks()
        {
            var token = FakeJwt("throttle");
            var (options, server, _) = Federated(token);
            for (var i = 0; i < 6; i++) server.Throttled();

            var e = await Catch(() => SecretsManagerClient.GetSecrets(options));

            Assert.That(e, Is.TypeOf<KeeperThrottleException>());
            Assert.That(server.Requests.Count, Is.EqualTo(6));
            Assert.That(server.Requests.Select(r => r.Token), Is.All.EqualTo(token));
            AssertNoTokenLeak(token, e.Message);
        }

        // ------------------------------------------------------------ server key id

        [Test]
        public async Task KeyRotation_OnAReadOnlyStorage_IsKeptInMemory_WithOneWriteAttempt()
        {
            var (config, appKey) = OidcConfig();
            var storage = new ReadOnlyStorage(config);
            var server = new Server { AppKey = appKey };
            var options = Options(storage, server);
            options.OidcToken = FakeJwt("ro");
            server.KeyRotation(15).Records().Records();

            await SecretsManagerClient.GetSecrets(options);
            await SecretsManagerClient.GetSecrets(options);

            Assert.That(server.Requests.Select(r => r.PublicKeyId), Is.EqualTo(new[] { 10, 15, 15 }), "the rotated id is kept in memory");
            Assert.That(storage.WriteAttempts, Is.EqualTo(1), "only the rotation tries to write");
            Assert.That(CountOf(Logs, "keeps the id in memory"), Is.EqualTo(1));
            Assert.That(Logs, Does.Not.Contain("very-secret-config-path"), "the warning holds no exception text");
        }

        [Test]
        public async Task KeyRotation_OnAReadOnlyConfigFile_IsKeptInMemory_AndTheFileDoesNotChange()
        {
            if (!IsUnix || IsRoot) Assert.Ignore("needs POSIX permissions and a non-root user");
            var (config, appKey) = OidcConfig();
            var dir = TempDir();
            var path = Path.Combine(dir, "ksm-config.json");
            File.WriteAllText(path, ToJson(config));
            Chmod(path, UnixFileMode.UserRead);
            Chmod(dir, UnixFileMode.UserRead | UnixFileMode.UserExecute); // like a Secret volume
            var before = File.ReadAllBytes(path);
            var server = new Server { AppKey = appKey };
            var options = Options(new LocalConfigStorage(path), server);
            options.OidcToken = FakeJwt("ro-file");
            server.KeyRotation(15).Records().Records();

            await SecretsManagerClient.GetSecrets(options);
            await SecretsManagerClient.GetSecrets(options);

            Assert.That(server.Requests.Select(r => r.PublicKeyId), Is.EqualTo(new[] { 10, 15, 15 }));
            Assert.That(CountOf(Logs, "keeps the id in memory"), Is.EqualTo(1));
            Assert.That(File.ReadAllBytes(path), Is.EqualTo(before), "the read-only configuration changed");
        }

        [Test]
        public async Task UnknownStoredKeyId_FallsBackToTheDefault_WithoutAWrite()
        {
            var (config, appKey) = OidcConfig();
            config["serverPublicKeyId"] = "99"; // written by a newer SDK, say
            var storage = new ReadOnlyStorage(config);
            var server = new Server { AppKey = appKey };
            var options = Options(storage, server);
            options.OidcToken = FakeJwt("unknown-id");
            server.Records();

            await SecretsManagerClient.GetSecrets(options);

            Assert.That(server.Requests.Single().PublicKeyId, Is.EqualTo(10));
            Assert.That(storage.WriteAttempts, Is.EqualTo(0), "the SDK tried to write the read-only federated configuration");
        }

        [Test]
        public async Task StoredKeyId_WinsAfterAnUnsavedRotation()
        {
            var (config, appKey) = OidcConfig();
            var storage = new ReadOnlyStorage(config);
            var server = new Server { AppKey = appKey };
            var options = Options(storage, server);
            options.OidcToken = FakeJwt("stored-wins");
            server.KeyRotation(15).Records().Records();

            await SecretsManagerClient.GetSecrets(options);
            // An operator updates the Secret with another key id: it now wins over the id in memory.
            storage.Set("serverPublicKeyId", "13");
            await SecretsManagerClient.GetSecrets(options);

            Assert.That(server.Requests.Select(r => r.PublicKeyId), Is.EqualTo(new[] { 10, 15, 13 }));
        }

        [Test]
        public async Task UnsavedRotation_IsThreadSafe()
        {
            var (config, appKey) = OidcConfig();
            var storage = new ReadOnlyStorage(config);
            var server = new Server { AppKey = appKey };
            var options = Options(storage, server);
            options.OidcToken = FakeJwt("threads");
            const int calls = 16;
            // Each request with the old id gets a rotation, each one with the new id gets the records.
            for (var i = 0; i < calls * 2; i++)
            {
                server.Reply((tk, rq) => rq.PublicKeyId == 15
                    ? RecordsReply(tk, appKey)
                    : new KeeperHttpResponse(Encoding.UTF8.GetBytes("{\"error\":\"key\",\"key_id\":15}"), true, 401));
            }

            var results = await Task.WhenAll(Enumerable.Range(0, calls).Select(_ => Task.Run(() => SecretsManagerClient.GetSecrets(options))));

            Assert.That(results.Select(r => r.Records.Length), Is.All.EqualTo(1));
            Assert.That(server.Problems, Is.Empty);
            Assert.That(CountOf(Logs, "keeps the id in memory"), Is.EqualTo(1));
        }

        [Test]
        public async Task FileConfig_KeepsAuthType_AndGainsNoKeyMaterial()
        {
            var (config, appKey) = OidcConfig();
            var path = Path.Combine(TempDir(), "ksm-config.json");
            File.WriteAllText(path, ToJson(config));
            var server = new Server { AppKey = appKey };
            var options = Options(new LocalConfigStorage(path), server);
            options.OidcToken = FakeJwt("rw");
            server.KeyRotation(9).Records();

            await SecretsManagerClient.GetSecrets(options);

            var saved = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path));
            Assert.That(saved["authType"], Is.EqualTo("oauth"));
            Assert.That(saved["serverPublicKeyId"], Is.EqualTo("9"));
            foreach (var key in new[] { "privateKey", "clientKey", "publicKey" })
            {
                Assert.That(saved.ContainsKey(key), Is.False, $"the federated config gained {key}");
            }
            Assert.That(server.Requests.Select(r => r.PublicKeyId), Is.EqualTo(new[] { 10, 9 }));
            // The rewritten file still loads as a federated configuration.
            Assert.That(OidcAuth.IsOidcConfig(new LocalConfigStorage(path)), Is.True);
        }

        [Test]
        public void EveryStorage_KeepsTheAuthTypeKey()
        {
            var (config, _) = OidcConfig();
            var json = ToJson(config);
            var fromJson = new InMemoryStorage(json);
            var fromBase64 = new InMemoryStorage(CryptoUtils.BytesToBase64(Encoding.UTF8.GetBytes(json)));
            var table = new Hashtable();
            foreach (var kv in config) table[kv.Key] = kv.Value;
            var fromTable = new InMemoryStorage(table);
            foreach (var storage in new[] { fromJson, fromBase64, fromTable })
            {
                Assert.That(storage.GetString("authType"), Is.EqualTo("oauth"));
                storage.SaveString("serverPublicKeyId", "11");
                Assert.That(storage.AsHashTable()["authType"], Is.EqualTo("oauth"), "the config the PowerShell module stores keeps authType");
                Assert.That(new InMemoryStorage(storage.AsHashTable()).GetString("authType"), Is.EqualTo("oauth"));
            }

            var path = Path.Combine(TempDir(), "ksm-config.json");
            File.WriteAllText(path, json);
            new LocalConfigStorage(path).SaveString("serverPublicKeyId", "11");
            Assert.That(new LocalConfigStorage(path).GetString("authType"), Is.EqualTo("oauth"));
        }

        [Test]
        public void KeyRotationLoop_IsCapped_ForAFederatedConfig()
        {
            var (options, server, _) = Federated(FakeJwt("loop"));
            for (var i = 0; i < 10; i++) server.KeyRotation(11 + i % 2);

            var e = Assert.ThrowsAsync<Exception>(() => SecretsManagerClient.GetSecrets(options));

            Assert.That(e.Message, Does.Contain("rotation did not complete"));
            Assert.That(server.Requests.Count, Is.EqualTo(4), "1 + 3 rotation retries");
        }

        [Test]
        public void KeyRotationLoop_IsCapped_ForASignatureConfig()
        {
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c", Host);
            storage.SaveBytes("appKey", new byte[32]);
            var server = new Server();
            for (var i = 0; i < 10; i++) server.KeyRotation(11 + i % 2);

            var e = Assert.ThrowsAsync<Exception>(() => SecretsManagerClient.GetSecrets(Options(storage, server)));

            Assert.That(e.Message, Does.Contain("rotation did not complete"));
            Assert.That(server.Requests.Count, Is.EqualTo(4), "1 + 3 rotation retries");
            Assert.That(server.Requests.Select(r => r.Signature), Is.All.Not.Null, "a key-pair config keeps signing");
            Assert.That(server.Requests.Select(r => r.Authorization), Is.All.Null);
        }

        [Test]
        public async Task KeyRotation_ToAnUnsupportedId_IsAnError()
        {
            var (options, server, _) = Federated(FakeJwt("unsupported-id"));
            server.KeyRotation(500);

            var e = await Catch(() => SecretsManagerClient.GetSecrets(options));

            Assert.That(e.Message, Does.Contain("public key id 500"));
            Assert.That(server.Requests.Count, Is.EqualTo(1));
            Assert.That(options.Storage.GetString("serverPublicKeyId"), Is.Null);
        }

        // ------------------------------------------------------------ config sources and owner key

        [Test]
        public async Task ConfigFromTheKsmConfigEnvironment_IsFederated()
        {
            var (config, appKey) = OidcConfig();
            Environment.SetEnvironmentVariable("KSM_CONFIG", CryptoUtils.BytesToBase64(Encoding.UTF8.GetBytes(ToJson(config))));
            var token = FakeJwt("ksm-config");
            var server = new Server { AppKey = appKey };
            var options = Options(new InMemoryStorage(Environment.GetEnvironmentVariable("KSM_CONFIG")), server);
            options.OidcToken = token;
            server.Records();

            Assert.That(OidcAuth.IsOidcConfig(options.Storage), Is.True);
            var secrets = await SecretsManagerClient.GetSecrets(options);

            Assert.That(secrets.Records.Length, Is.EqualTo(1));
            Assert.That(server.Requests.Single().Token, Is.EqualTo(token));
        }

        [Test]
        public async Task MissingOwnerKey_WarnsOnce_ReadsWork_AndCreateNeedsTheOwnerKey()
        {
            var (options, server, _) = Federated(FakeJwt("no-owner"), withOwnerKey: false);
            const string folderUid = "OIDCFOLDERUID000000000";
            var folderKey = CryptoUtils.GetRandomBytes(32);
            var recordKey = CryptoUtils.GetRandomBytes(32);
            server.Records().Reply((tk, _) =>
            {
                var response = new SecretsManagerResponse
                {
                    folders = new[]
                    {
                        new SecretsManagerResponseFolder
                        {
                            folderUid = folderUid, folderKey = B64(CryptoUtils.Encrypt(folderKey, server.AppKey)),
                            records = new[]
                            {
                                new SecretsManagerResponseRecord
                                {
                                    recordUid = RecordUid, recordKey = B64(CryptoUtils.Encrypt(recordKey, folderKey)),
                                    data = B64(CryptoUtils.Encrypt(Encoding.UTF8.GetBytes(RecordJson), recordKey)),
                                },
                            },
                        },
                    },
                };
                return new KeeperHttpResponse(CryptoUtils.Encrypt(JsonUtils.SerializeJson(response), tk.Key), false, 200);
            });

            var first = await SecretsManagerClient.GetSecrets(options);
            var inFolder = await SecretsManagerClient.GetSecrets(options);
            var e = await Catch(() => SecretsManagerClient.CreateSecret(options, folderUid,
                new KeeperRecordData { title = "new", type = "login", fields = Array.Empty<KeeperRecordField>() }, inFolder));

            Assert.That(first.Records.Length, Is.EqualTo(1), "reads work without appOwnerPublicKey");
            Assert.That(CountOf(Logs, "has no appOwnerPublicKey"), Is.EqualTo(1), "one warning");
            Assert.That(e.Message.ToLowerInvariant(), Does.Contain("owner public key"));
            Assert.That(server.Requests.Count, Is.EqualTo(2), "no create request is sent");
        }

        [Test]
        public void FollowUpOptions_KeepTheTokenOptions()
        {
            Func<Task<string>> function = () => Task.FromResult(FakeJwt("copy"));
            var options = new SecretsManagerOptions(new InMemoryStorage()) { OidcToken = "x", OidcTokenFunction = function };

            var copy = SecretsManagerClient.WithFollowUpWaitCap(options);

            Assert.That(copy.OidcToken, Is.EqualTo("x"));
            Assert.That(copy.OidcTokenFunction, Is.SameAs(function));
        }

        [Test]
        public void IsOidcConfig_IsTrueOnlyForTheExactValue()
        {
            Assert.That(OidcAuth.IsOidcConfig(null), Is.False);
            foreach (var (value, expected) in new[] { ("oauth", true), ("OAuth", false), (" oauth", false), ("signature", false), (null, false) })
            {
                var storage = new InMemoryStorage();
                if (value != null) storage.SaveString("authType", value);
                Assert.That(OidcAuth.IsOidcConfig(storage), Is.EqualTo(expected), value ?? "null");
            }
        }
    }
}
