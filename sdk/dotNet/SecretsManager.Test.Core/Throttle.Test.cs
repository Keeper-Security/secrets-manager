using NUnit.Framework;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    // Throttle retry with exponential backoff. Unit tests call the internal helpers (the SDK shows
    // them to this assembly through InternalsVisibleTo). End-to-end tests call the public API with a
    // mocked QueryFunction and a recording ThrottleSleep, so a retry never waits. Some tests change
    // static state (Console.Error and the transmission key stub), so this class does not run in parallel.
    [NonParallelizable]
    public class ThrottleTests
    {
        private const string FakeToken = "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";
        private const string FakeUid = "AAAAAAAAAAAAAAAAAAAAAA";

        // The server message carries this marker. No log line and no exception text may include it.
        private const string BodyMarker = "body-marker-7f3a";

        private static KeeperHttpResponse ThrottleResponse(int status, double? retryAfter = null)
        {
            var json = retryAfter.HasValue
                ? $"{{\"error\":\"throttled\",\"message\":\"{BodyMarker}\",\"retry_after\":{retryAfter.Value.ToString(CultureInfo.InvariantCulture)}}}"
                : $"{{\"error\":\"throttled\",\"message\":\"{BodyMarker}\"}}";
            return new KeeperHttpResponse(CryptoUtils.StringToBytes(json), true, status);
        }

        // --- unit: ThrottleDelayMs ---

        [Test]
        public void ThrottleDelay_ExponentialSequence_NoJitter()
        {
            var expected = new[] { 11000, 22000, 44000, 88000, 176000 };
            for (var attempt = 0; attempt < expected.Length; attempt++)
                Assert.That(SecretsManagerClient.ThrottleDelayMs(attempt, 0, 0), Is.EqualTo(expected[attempt]));
        }

        [Test]
        public void ThrottleDelay_RetryAfterPrecedence_And_NonPositiveIgnored()
        {
            Assert.That(SecretsManagerClient.ThrottleDelayMs(3, 7, 0), Is.EqualTo(7000));
            Assert.That(SecretsManagerClient.ThrottleDelayMs(0, 0, 0), Is.EqualTo(11000));
            Assert.That(SecretsManagerClient.ThrottleDelayMs(1, -5, 0), Is.EqualTo(22000));
        }

        [Test]
        public void ThrottleDelay_NegativeJitter_IsClampedToTheFloor()
        {
            var floors = new[] { 11000, 22000, 44000, 88000, 176000 };
            for (var attempt = 0; attempt < floors.Length; attempt++)
            {
                Assert.That(SecretsManagerClient.ThrottleDelayMs(attempt, 0, -0.25), Is.EqualTo(floors[attempt]));
                Assert.That(SecretsManagerClient.ThrottleDelayMs(attempt, 0, -1), Is.EqualTo(floors[attempt]));
                Assert.That(SecretsManagerClient.ThrottleDelayMs(attempt, 0, double.NaN), Is.EqualTo(floors[attempt]));
            }

            // A server retry_after above 0 is the base as well.
            Assert.That(SecretsManagerClient.ThrottleDelayMs(1, 3, -0.25), Is.EqualTo(3000));
        }

        [Test]
        public void ThrottleDelay_JitterAbove25Percent_IsClampedToTheLimit()
        {
            Assert.That(SecretsManagerClient.ThrottleDelayMs(0, 0, 0.25), Is.EqualTo(13750));
            Assert.That(SecretsManagerClient.ThrottleDelayMs(0, 0, 1), Is.EqualTo(13750));
            Assert.That(SecretsManagerClient.ThrottleDelayMs(0, 3, 0.25), Is.EqualTo(3750));
        }

        [Test]
        public void ThrottleDelay_RetryAfter_IsCappedBeforeJitter()
        {
            Assert.That(SecretsManagerClient.ThrottleDelayMs(0, 175, 0), Is.EqualTo(175000));
            Assert.That(SecretsManagerClient.ThrottleDelayMs(0, 176, 0), Is.EqualTo(176000));
            Assert.That(SecretsManagerClient.ThrottleDelayMs(0, 177, 0), Is.EqualTo(176000));
            Assert.That(SecretsManagerClient.ThrottleDelayMs(0, 100000, 0), Is.EqualTo(176000));
            Assert.That(SecretsManagerClient.ThrottleDelayMs(0, double.PositiveInfinity, 0), Is.EqualTo(176000));

            // The jitter is added after the cap, so the longest single wait is 220 s.
            Assert.That(SecretsManagerClient.ThrottleDelayMs(0, 100000, 0.25), Is.EqualTo(220000));
        }

        [Test]
        public void ThrottleJitter_Default_IsInZeroToQuarterRange()
        {
            var draws = Enumerable.Range(0, 10000).Select(_ => SecretsManagerClient.ThrottleJitter()).ToArray();

            Assert.That(draws.Min(), Is.GreaterThanOrEqualTo(0.0));
            Assert.That(draws.Max(), Is.LessThan(0.25));

            // The draws cover most of the range, so a constant function does not pass.
            Assert.That(draws.Max(), Is.GreaterThan(0.2));
            Assert.That(draws.Min(), Is.LessThan(0.05));
        }

        // A Random that notes when two threads are inside NextDouble at the same time. The pause keeps
        // each draw open. A second thread can then enter a draw that has no lock.
        private sealed class OverlapProbeRandom : Random
        {
            private int _inside;

            public volatile bool Overlapped;

            public override double NextDouble()
            {
                if (System.Threading.Interlocked.Increment(ref _inside) > 1) Overlapped = true;
                System.Threading.Thread.Sleep(50);
                System.Threading.Interlocked.Decrement(ref _inside);
                return 0.5;
            }
        }

        [Test]
        public void ThrottleJitter_Default_NeverRunsTwoDrawsAtOnce()
        {
            // Random is not thread safe. Several tasks of one process can draw at the same time.
            // This happens when they share a client and the backend throttles all of them.
            const int drawThreadCount = 5;
            var probe = new OverlapProbeRandom();
            var original = SecretsManagerClient.ThrottleRng;
            SecretsManagerClient.ThrottleRng = probe;
            try
            {
                var start = new System.Threading.Barrier(drawThreadCount);
                var draws = new double[drawThreadCount];
                var failures = new List<Exception>();
                var threads = Enumerable.Range(0, drawThreadCount).Select(i => new System.Threading.Thread(() =>
                {
                    try
                    {
                        start.SignalAndWait(TimeSpan.FromSeconds(30));
                        draws[i] = SecretsManagerClient.ThrottleJitter();
                    }
                    catch (Exception e)
                    {
                        lock (failures) failures.Add(e);
                    }
                })).ToArray();

                foreach (var thread in threads) thread.Start();
                foreach (var thread in threads) Assert.That(thread.Join(TimeSpan.FromSeconds(30)), Is.True, "a draw did not end");

                Assert.That(failures, Is.Empty);
                Assert.That(probe.Overlapped, Is.False);
                Assert.That(draws, Is.All.EqualTo(0.125)); // 0.5 of the 25% limit
            }
            finally
            {
                SecretsManagerClient.ThrottleRng = original;
            }
        }

        // --- unit: ParseThrottle ---

        [Test]
        public void ParseThrottle_Table()
        {
            Assert.That(SecretsManagerClient.ParseThrottle(CryptoUtils.StringToBytes("{\"error\":\"throttled\"}")), Is.EqualTo(0));
            Assert.That(SecretsManagerClient.ParseThrottle(CryptoUtils.StringToBytes("{\"result_code\":\"throttled\",\"retry_after\":5}")), Is.EqualTo(5));
            Assert.That(SecretsManagerClient.ParseThrottle(CryptoUtils.StringToBytes("{\"error\":\"throttled\",\"retry_after\":\"3\"}")), Is.EqualTo(3));
            Assert.That(SecretsManagerClient.ParseThrottle(CryptoUtils.StringToBytes("{\"error\":\"throttled\",\"retry_after\":-2}")), Is.EqualTo(0));
            Assert.That(SecretsManagerClient.ParseThrottle(CryptoUtils.StringToBytes("{\"error\":\"key\"}")), Is.Null);
            Assert.That(SecretsManagerClient.ParseThrottle(CryptoUtils.StringToBytes("{\"error\":123}")), Is.Null);
            Assert.That(SecretsManagerClient.ParseThrottle(CryptoUtils.StringToBytes("[\"throttled\"]")), Is.Null);
            Assert.That(SecretsManagerClient.ParseThrottle(CryptoUtils.StringToBytes("not json")), Is.Null);
            Assert.That(SecretsManagerClient.ParseThrottle(Array.Empty<byte>()), Is.Null);
        }

        // Returns a culture with a decimal comma. The culture data of the machine can lack it, for example
        // in the invariant globalization mode. The test is then inconclusive, not a false failure.
        private static CultureInfo CultureWithDecimalComma(string name)
        {
            try
            {
                var culture = CultureInfo.GetCultureInfo(name);
                if (culture.NumberFormat.NumberDecimalSeparator == ",") return culture;
            }
            catch (CultureNotFoundException)
            {
            }

            Assert.Inconclusive($"The machine has no data for the culture {name}.");
            return null;
        }

        [TestCase("de-DE")]
        [TestCase("fr-FR")]
        [TestCase("tr-TR")]
        public void ParseThrottle_StringRetryAfter_DoesNotUseTheCurrentCulture(string cultureName)
        {
            var culture = CultureWithDecimalComma(cultureName);
            var original = CultureInfo.CurrentCulture;
            CultureInfo.CurrentCulture = culture;
            try
            {
                // In every culture, the point is the decimal separator. A comma gives no hint.
                // The SDK then keeps the base wait.
                Assert.That(SecretsManagerClient.ParseThrottle(CryptoUtils.StringToBytes("{\"error\":\"throttled\",\"retry_after\":\"2.5\"}")), Is.EqualTo(2.5));
                Assert.That(SecretsManagerClient.ParseThrottle(CryptoUtils.StringToBytes("{\"error\":\"throttled\",\"retry_after\":\"2,5\"}")), Is.EqualTo(0));
                Assert.That(SecretsManagerClient.ParseThrottle(CryptoUtils.StringToBytes("{\"error\":\"throttled\",\"retry_after\":\"3\"}")), Is.EqualTo(3));
                Assert.That(SecretsManagerClient.ParseThrottle(CryptoUtils.StringToBytes("{\"error\":\"throttled\",\"retry_after\":2.5}")), Is.EqualTo(2.5));
            }
            finally
            {
                CultureInfo.CurrentCulture = original;
            }
        }

        // --- public API shape ---

        [Test]
        public void EarlierConstructorSignatures_StillExist()
        {
            // Code compiled against an earlier SDK version binds to these exact signatures.
            Assert.That(typeof(KeeperHttpResponse).GetConstructor(new[] { typeof(byte[]), typeof(bool) }), Is.Not.Null);
            Assert.That(typeof(SecretsManagerOptions).GetConstructor(
                new[] { typeof(IKeyValueStorage), typeof(QueryFunction), typeof(bool), typeof(string) }), Is.Not.Null);

            Assert.That(new KeeperHttpResponse(Array.Empty<byte>(), true).StatusCode, Is.EqualTo(0));
            Assert.That(new SecretsManagerOptions(new InMemoryStorage()).ThrottleSleep, Is.Null);
        }

        [Test]
        public void KeeperThrottleException_ExtendsException()
        {
            // The SDK has no public base exception, so the type derives from Exception directly.
            Assert.That(typeof(KeeperThrottleException).BaseType, Is.EqualTo(typeof(Exception)));
        }

        // --- end to end through the public API ---

        // A scripted backend. Each call returns the next step. After the last step, the last step repeats.
        private sealed class Script
        {
            private readonly Func<TransmissionKey, KeeperHttpResponse>[] _steps;

            public int Calls { get; private set; }

            public Script(params Func<TransmissionKey, KeeperHttpResponse>[] steps)
            {
                _steps = steps;
            }

            public Task<KeeperHttpResponse> Run(string url, TransmissionKey tk, EncryptedPayload payload, string proxy)
            {
                var step = _steps[Math.Min(Calls, _steps.Length - 1)];
                Calls++;
                return Task.FromResult(step(tk));
            }
        }

        private static Func<TransmissionKey, KeeperHttpResponse> Throttled(int status = 429, double? retryAfter = null)
        {
            return _ => ThrottleResponse(status, retryAfter);
        }

        private static Func<TransmissionKey, KeeperHttpResponse> Rotate()
        {
            return _ => new KeeperHttpResponse(CryptoUtils.StringToBytes("{\"key_id\":10,\"error\":\"key\"}"), true, 401);
        }

        private static Func<TransmissionKey, KeeperHttpResponse> Ok(string json = "{}")
        {
            return tk => new KeeperHttpResponse(CryptoUtils.Encrypt(CryptoUtils.StringToBytes(json), tk.Key), false, 200);
        }

        // The options record each wait in the sleeps list and do not wait. A test can pass its own
        // sleep function in place of the recording one.
        private static (SecretsManagerOptions options, List<int> sleeps) MakeOptions(QueryFunction queryFunction, Func<int, Task> sleep = null)
        {
            SecretsManagerClient.TransmissionKeyStub = null; // avoid static leakage from other tests
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            // Seed an app key so the (non-bound) empty success response decrypts without error; the
            // key itself is unused because the mocked responses carry no records.
            storage.SaveBytes("appKey", new byte[32]);
            var sleeps = new List<int>();
            var options = new SecretsManagerOptions(storage, queryFunction, false, null,
                sleep ?? (ms =>
                {
                    // The retry budget is 5. If the SDK waits 20 times, the retry counter has a defect.
                    // This guard makes the test fail at once, in place of a loop that never ends.
                    if (sleeps.Count >= 20) throw new InvalidOperationException("The SDK waited 20 times and did not stop");
                    sleeps.Add(ms);
                    return Task.CompletedTask;
                }));
            return (options, sleeps);
        }

        private static async Task<string> CaptureStandardError(Func<Task> action)
        {
            var original = Console.Error;
            var captured = new StringWriter();
            Console.SetError(captured);
            try
            {
                await action();
            }
            finally
            {
                Console.SetError(original);
            }

            return captured.ToString();
        }

        [TestCase(403)]
        [TestCase(429)]
        public async Task RetriesThenSucceeds(int status)
        {
            var script = new Script(Throttled(status), Ok());
            var (options, sleeps) = MakeOptions(script.Run);

            var secrets = await SecretsManagerClient.GetSecrets(options);

            Assert.That(secrets.Records, Is.Empty);
            Assert.That(script.Calls, Is.EqualTo(2));
            Assert.That(sleeps.Count, Is.EqualTo(1));
        }

        [TestCase(403)]
        [TestCase(429)]
        public void Exhaustion_ThrowsKeeperThrottleException(int status)
        {
            var script = new Script(Throttled(status));
            var (options, sleeps) = MakeOptions(script.Run);

            var ex = Assert.ThrowsAsync<KeeperThrottleException>(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(sleeps.Count, Is.EqualTo(5));
            Assert.That(script.Calls, Is.EqualTo(6)); // 5 retries + the final throttled response
            Assert.That(ex.Message, Does.Contain("5 retries"));
            Assert.That(ex.Message, Does.Not.Contain(BodyMarker));
        }

        [TestCase(403)]
        [TestCase(429)]
        public void RetryAfter_ReplacesTheBaseWait(int status)
        {
            var script = new Script(Throttled(status, 3), Throttled(status));
            var (options, sleeps) = MakeOptions(script.Run);

            Assert.ThrowsAsync<KeeperThrottleException>(async () => await SecretsManagerClient.GetSecrets(options));

            // retry_after = 3 s replaces the base of the first wait (11 s). Jitter adds 0 to 25%.
            Assert.That(sleeps[0], Is.InRange(3000, 3750));

            // The second response has no retry_after, so the second wait keeps its own base (22 s).
            Assert.That(sleeps[1], Is.InRange(22000, 27500));
        }

        [TestCase(176.0)]
        [TestCase(100000.0)]
        public async Task RetryAfter_AboveTheCap_WaitsAtMost220Seconds(double retryAfter)
        {
            var script = new Script(Throttled(429, retryAfter), Ok());
            var (options, sleeps) = MakeOptions(script.Run);

            await SecretsManagerClient.GetSecrets(options);

            // The cap is 176 s, and jitter adds 0 to 25%.
            Assert.That(sleeps[0], Is.InRange(176000, 220000));
        }

        [Test]
        public async Task DefaultJitter_NeverShortensTheWait()
        {
            for (var run = 0; run < 25; run++)
            {
                var script = new Script(Throttled(), Ok());
                var (options, sleeps) = MakeOptions(script.Run);

                await SecretsManagerClient.GetSecrets(options);

                Assert.That(sleeps[0], Is.InRange(11000, 13750), $"run {run}");
            }
        }

        [TestCase(403)]
        [TestCase(429)]
        public void NonThrottleBody_NotRetried(int status)
        {
            var (options, sleeps) = MakeOptions((url, tk, payload, proxy) =>
                Task.FromResult(new KeeperHttpResponse(
                    CryptoUtils.StringToBytes("{\"error\":\"access_denied\",\"message\":\"nope\"}"), true, status)));

            // Exactly System.Exception (not the derived KeeperThrottleException) and no retries.
            var ex = Assert.ThrowsAsync<Exception>(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(ex.Message, Does.Contain("access_denied"));
            Assert.That(sleeps.Count, Is.EqualTo(0));
        }

        [TestCase(0)]
        [TestCase(401)]
        [TestCase(500)]
        [TestCase(502)]
        [TestCase(503)]
        public void ThrottleBodyOnAnotherStatus_NotRetried(int status)
        {
            // Only HTTP 429 and 403 carry a throttle response. Status 0 means that the caller reports none.
            var (options, sleeps) = MakeOptions((url, tk, payload, proxy) =>
                Task.FromResult(new KeeperHttpResponse(
                    CryptoUtils.StringToBytes("{\"error\":\"throttled\"}"), true, status)));

            Assert.ThrowsAsync<Exception>(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(sleeps.Count, Is.EqualTo(0));
        }

        [Test]
        public async Task ThrottleThenKeyRotation_BothAreHandled()
        {
            var script = new Script(Throttled(), Rotate(), Ok());
            var (options, sleeps) = MakeOptions(script.Run);

            var secrets = await SecretsManagerClient.GetSecrets(options);

            Assert.That(secrets.Records, Is.Empty);
            Assert.That(script.Calls, Is.EqualTo(3));
            Assert.That(sleeps.Count, Is.EqualTo(1)); // a key rotation does not wait
            Assert.That(options.Storage.GetString("serverPublicKeyId"), Is.EqualTo("10"));
        }

        [Test]
        public void KeyRotation_DoesNotChangeTheRetryBudget()
        {
            // Three throttles, one rotation, then throttles without end. The budget counts the throttle
            // responses only: 5 retries, then the sixth throttle response ends the call.
            var script = new Script(Throttled(), Throttled(), Throttled(), Rotate(), Throttled());
            var (options, sleeps) = MakeOptions(script.Run);

            Assert.ThrowsAsync<KeeperThrottleException>(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(sleeps.Count, Is.EqualTo(5));
            Assert.That(script.Calls, Is.EqualTo(7)); // 6 throttle responses + 1 rotation
        }

        [Test]
        public async Task RetryBudget_StartsAgainForEachCall()
        {
            var script = new Script(Throttled(), Ok(), Throttled(), Ok());
            var (options, sleeps) = MakeOptions(script.Run);

            await SecretsManagerClient.GetSecrets(options);
            await SecretsManagerClient.GetSecrets(options);

            Assert.That(sleeps.Count, Is.EqualTo(2));
            Assert.That(sleeps[0], Is.InRange(11000, 13750));
            Assert.That(sleeps[1], Is.InRange(11000, 13750)); // not 22 s: the attempt counter starts again
        }

        [Test]
        public async Task WritePath_IsRetried()
        {
            var script = new Script(Throttled(), Ok("{\"records\":[]}"));
            var (options, sleeps) = MakeOptions(script.Run);

            await SecretsManagerClient.DeleteSecret(options, new[] { FakeUid });

            Assert.That(script.Calls, Is.EqualTo(2));
            Assert.That(sleeps.Count, Is.EqualTo(1));
        }

        [Test]
        public async Task Warning_GoesToStandardError_WithoutTheServerBody()
        {
            var script = new Script(Throttled(), Ok());
            var (options, _) = MakeOptions(script.Run);

            var text = await CaptureStandardError(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(text, Does.Contain("WARNING: Request throttled (attempt 1/5); retrying in"));
            Assert.That(text, Does.Not.Contain(BodyMarker));
        }

        [Test]
        public void MixedStatuses_ShareOneRetryBudget()
        {
            var script = new Script(
                Throttled(403), Throttled(429), Throttled(403), Throttled(429), Throttled(403), Throttled(429));
            var (options, sleeps) = MakeOptions(script.Run);

            Assert.ThrowsAsync<KeeperThrottleException>(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(script.Calls, Is.EqualTo(6)); // 5 retries + the final throttled response
            Assert.That(sleeps.Count, Is.EqualTo(5));
            for (var i = 0; i < sleeps.Count; i++)
            {
                // One counter serves both statuses: the bases are 11, 22, 44, 88, and 176 s.
                var baseMs = 11000 * (1 << i);
                Assert.That(sleeps[i], Is.InRange(baseMs, baseMs / 4 * 5), $"wait {i}");
            }
        }

        [Test]
        public void MalformedThrottleBody_NotRetried(
            [Values(403, 429)] int status,
            [Values("not json", "[]", "\"throttled\"", "")] string body)
        {
            var (options, sleeps) = MakeOptions((url, tk, payload, proxy) =>
                Task.FromResult(new KeeperHttpResponse(CryptoUtils.StringToBytes(body), true, status)));

            // Exactly System.Exception (not the derived KeeperThrottleException) and no retries.
            var ex = Assert.ThrowsAsync<Exception>(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(ex.Message, Is.EqualTo(body));
            Assert.That(sleeps.Count, Is.EqualTo(0));
        }

        [TestCase(true)]
        [TestCase(false)]
        public void ThrottleSleep_Exception_ReachesTheCaller(bool throwsBeforeItReturns)
        {
            var script = new Script(Throttled());
            var (options, _) = MakeOptions(script.Run, ms =>
            {
                if (throwsBeforeItReturns) throw new InvalidOperationException("stop-wait");
                return Task.FromException(new InvalidOperationException("stop-wait"));
            });

            var ex = Assert.ThrowsAsync<InvalidOperationException>(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(ex.Message, Is.EqualTo("stop-wait"));
            Assert.That(script.Calls, Is.EqualTo(1)); // the SDK sends no request after the failed wait
        }

        [Test]
        public async Task ThrottleSleep_Exception_InTheSecondRequestOfAFirstBind_IsLoggedNotThrown()
        {
            // The first request binds the client. The SDK then sends a second request, and it only
            // logs an error from that request. The README describes this case.
            var clientKey = CryptoUtils.WebSafe64ToBytes(FakeToken);
            var encryptedAppKey = CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(new byte[32], clientKey));
            var script = new Script(Ok($"{{\"encryptedAppKey\":\"{encryptedAppKey}\"}}"), Throttled());
            var (options, _) = MakeOptions(script.Run, ms => throw new InvalidOperationException("stop-wait"));

            KeeperSecrets secrets = null;
            var text = await CaptureStandardError(async () => secrets = await SecretsManagerClient.GetSecrets(options));

            Assert.That(secrets.Records, Is.Empty);
            Assert.That(script.Calls, Is.EqualTo(2));
            Assert.That(text, Does.Contain("Fetch after binding failed: InvalidOperationException"));
            // The log line holds the exception type only. It never holds the exception message.
            Assert.That(text, Does.Not.Contain("stop-wait"));
        }

        [TestCase("de-DE")]
        [TestCase("fr-FR")]
        [TestCase("tr-TR")]
        public async Task Warning_WaitSeconds_DoNotUseTheCurrentCulture(string cultureName)
        {
            var culture = CultureWithDecimalComma(cultureName);
            var original = CultureInfo.CurrentCulture;
            CultureInfo.CurrentCulture = culture;
            try
            {
                var script = new Script(Throttled(), Ok());
                var (options, _) = MakeOptions(script.Run);

                var text = await CaptureStandardError(async () => await SecretsManagerClient.GetSecrets(options));

                Assert.That(text, Does.Match(@"retrying in \d+\.\ds"));
            }
            finally
            {
                CultureInfo.CurrentCulture = original;
            }
        }

        // The first request of a new client binds it. The reply holds the encrypted app key.
        private static Func<TransmissionKey, KeeperHttpResponse> BindReply()
        {
            var clientKey = CryptoUtils.WebSafe64ToBytes(FakeToken);
            var encryptedAppKey = CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(new byte[32], clientKey));
            return Ok($"{{\"encryptedAppKey\":\"{encryptedAppKey}\"}}");
        }

        [Test]
        public async Task FollowUp_AfterFirstBind_WaitsForOneRetryOnly_GetSecrets()
        {
            var script = new Script(BindReply(), Throttled());
            var (options, sleeps) = MakeOptions(script.Run);

            KeeperSecrets secrets = null;
            var text = await CaptureStandardError(async () => secrets = await SecretsManagerClient.GetSecrets(options));

            // The first wait is 11 to 13.75 s. The second wait is 22 s or more. That wait passes the
            // limit of 30 s. The SDK then stops and returns the reply of the first request.
            Assert.That(secrets.Records, Is.Empty);
            Assert.That(script.Calls, Is.EqualTo(3)); // the bind, the follow-up, and one retry
            Assert.That(sleeps.Count, Is.EqualTo(1));
            Assert.That(sleeps[0], Is.InRange(11000, 13750));
            Assert.That(text, Does.Contain("Fetch after binding failed: KeeperThrottleException"));
        }

        [Test]
        public async Task FollowUp_AfterFirstBind_WaitsForOneRetryOnly_GetFolders()
        {
            var script = new Script(BindReply(), Throttled());
            var (options, sleeps) = MakeOptions(script.Run);

            KeeperFolder[] folders = null;
            var text = await CaptureStandardError(async () => folders = await SecretsManagerClient.GetFolders(options));

            Assert.That(folders, Is.Empty);
            Assert.That(script.Calls, Is.EqualTo(3)); // the bind, the follow-up, and one retry
            Assert.That(sleeps.Count, Is.EqualTo(1));
            Assert.That(sleeps[0], Is.InRange(11000, 13750));
            Assert.That(text, Does.Contain("GetFolders follow-up request after binding failed: KeeperThrottleException"));
        }

        [Test]
        public async Task FollowUp_AfterFirstBind_ThatPassesOnTheRetry_IsComplete()
        {
            // The follow-up finishes the bind on the server. One retry must be possible.
            var script = new Script(BindReply(), Throttled(), Ok());
            var (options, sleeps) = MakeOptions(script.Run);

            var text = await CaptureStandardError(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(script.Calls, Is.EqualTo(3));
            Assert.That(sleeps.Count, Is.EqualTo(1));
            Assert.That(text, Does.Not.Contain("after binding failed"));
        }

        [Test]
        public async Task FollowUp_AfterFirstBind_CountsAllWaitsAgainstTheLimit()
        {
            // A retry_after of 8 s gives waits of 8 to 10 s. Three waits total 24 to 30 s.
            // A fourth wait will pass the limit of 30 s.
            var script = new Script(BindReply(), Throttled(429, 8));
            var (options, sleeps) = MakeOptions(script.Run);

            await CaptureStandardError(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(sleeps.Count, Is.EqualTo(3));
            Assert.That(script.Calls, Is.EqualTo(5)); // the bind, the follow-up, and three retries
        }

        [Test]
        public async Task FollowUp_AfterFirstBind_WithRetryAfterAboveTheLimit_SendsNoRetry()
        {
            var script = new Script(BindReply(), Throttled(429, 100));
            var (options, sleeps) = MakeOptions(script.Run);

            var text = await CaptureStandardError(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(sleeps, Is.Empty);
            Assert.That(script.Calls, Is.EqualTo(2));
            Assert.That(text, Does.Contain("Fetch after binding failed: KeeperThrottleException"));
        }

        [Test]
        public async Task FollowUp_AfterFirstBind_UsesTheProxyOfTheOptions()
        {
            var proxies = new List<string>();
            var script = new Script(BindReply(), Throttled(), Ok());
            var (plain, _) = MakeOptions((url, tk, payload, proxy) =>
            {
                proxies.Add(proxy);
                return script.Run(url, tk, payload, proxy);
            });
            var options = new SecretsManagerOptions(plain.Storage, plain.QueryFunction, false, "http://proxy.invalid:3128", ms => Task.CompletedTask);

            await CaptureStandardError(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(proxies, Is.EqualTo(new[] { "http://proxy.invalid:3128", "http://proxy.invalid:3128", "http://proxy.invalid:3128" }));
        }

        [Test]
        public async Task FirstBindRequest_Throttled_KeepsTheFullWaitSchedule()
        {
            // Only the follow-up request has a limit. The request that binds the client waits as before.
            var script = new Script(Throttled(), Throttled(), Throttled(), BindReply(), Ok());
            var (options, sleeps) = MakeOptions(script.Run);

            await CaptureStandardError(async () => await SecretsManagerClient.GetSecrets(options));

            Assert.That(script.Calls, Is.EqualTo(5));
            Assert.That(sleeps.Count, Is.EqualTo(3)); // 11, 22, and 44 s: more than 30 s in total
        }

        [Test]
        public async Task FirstGetFoldersRequest_Throttled_KeepsTheFullWaitSchedule()
        {
            // Only the follow-up request has a limit. The request that binds the client waits as before.
            var script = new Script(Throttled(), Throttled(), Throttled(), BindReply(), Ok());
            var (options, sleeps) = MakeOptions(script.Run);

            var folders = await SecretsManagerClient.GetFolders(options);

            Assert.That(folders, Is.Empty);
            Assert.That(script.Calls, Is.EqualTo(5));
            Assert.That(sleeps.Count, Is.EqualTo(3)); // 11, 22, and 44 s: more than 30 s in total
        }

        // --- unit: the options of the follow-up request ---

        [Test]
        public void FollowUpOptions_KeepEverySetting()
        {
            var storage = new InMemoryStorage();
            QueryFunction query = (url, tk, payload, proxy) => Task.FromResult(new KeeperHttpResponse(Array.Empty<byte>(), false, 200));
            Func<int, Task> sleep = ms => Task.CompletedTask;
            var original = new SecretsManagerOptions(storage, query, true, "http://proxy.invalid:3128", sleep);

            var copy = SecretsManagerClient.WithFollowUpWaitCap(original);

            Assert.That(copy, Is.Not.SameAs(original));
            Assert.That(copy.Storage, Is.SameAs(storage));
            Assert.That(copy.QueryFunction, Is.SameAs(query));
            Assert.That(copy.AllowUnverifiedCertificate, Is.True);
            Assert.That(copy.ProxyUrl, Is.EqualTo("http://proxy.invalid:3128"));
            Assert.That(copy.ThrottleSleep, Is.Not.Null.And.Not.SameAs(sleep));
            Assert.That(original.ThrottleSleep, Is.SameAs(sleep)); // the options of the caller do not change
        }

        [Test]
        public async Task FollowUpOptions_PassWaitsToTheSleepUpToThirtySeconds_ThenThrow()
        {
            var waits = new List<int>();
            var copy = SecretsManagerClient.WithFollowUpWaitCap(
                new SecretsManagerOptions(new InMemoryStorage(), null, false, null, ms =>
                {
                    waits.Add(ms);
                    return Task.CompletedTask;
                }));

            await copy.ThrottleSleep(10000);
            await copy.ThrottleSleep(20000); // 30 s in total is still inside the limit
            var ex = Assert.ThrowsAsync<KeeperThrottleException>(async () => await copy.ThrottleSleep(1));

            Assert.That(waits, Is.EqualTo(new[] { 10000, 20000 }));
            Assert.That(ex.Message, Does.Contain("30 s"));
        }

        [Test]
        public async Task FollowUpOptions_EachCopyHasItsOwnLimit()
        {
            var options = new SecretsManagerOptions(new InMemoryStorage(), null, false, null, ms => Task.CompletedTask);
            var first = SecretsManagerClient.WithFollowUpWaitCap(options);
            var second = SecretsManagerClient.WithFollowUpWaitCap(options);

            await first.ThrottleSleep(30000);

            Assert.ThrowsAsync<KeeperThrottleException>(async () => await first.ThrottleSleep(1));
            await second.ThrottleSleep(30000);
        }

        [Test]
        public async Task FollowUpOptions_WithoutASleep_UseTheDefaultWait()
        {
            var copy = SecretsManagerClient.WithFollowUpWaitCap(new SecretsManagerOptions(new InMemoryStorage()));
            var timer = System.Diagnostics.Stopwatch.StartNew();

            await copy.ThrottleSleep(100);

            // The default sleep is Task.Delay. The test accepts half of the wait as the lower bound.
            // A coarse timer then does not fail the test.
            Assert.That(timer.ElapsedMilliseconds, Is.GreaterThanOrEqualTo(50));
        }

        // --- real HTTP through PostFunction ---

        // Sends one request through PostFunction to a local HTTP listener. The listener answers with
        // the given status and body. The test is inconclusive when no listener can start.
        private static async Task<KeeperHttpResponse> PostToLocalListener(int status, string body)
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
                var bodyBytes = Encoding.UTF8.GetBytes(body);
                var serve = Task.Run(async () =>
                {
                    var context = await listener.GetContextAsync();
                    await context.Request.InputStream.CopyToAsync(Stream.Null);
                    context.Response.StatusCode = status;
                    context.Response.ContentLength64 = bodyBytes.Length;
                    await context.Response.OutputStream.WriteAsync(bodyBytes, 0, bodyBytes.Length);
                    context.Response.Close();
                });

                var transmissionKey = new TransmissionKey(1, new byte[32], new byte[16]);
                var payload = new EncryptedPayload(new byte[] { 1, 2, 3 }, new byte[] { 4, 5, 6 });
                var call = Task.Run(() => SecretsManagerClient.PostFunction(url, transmissionKey, payload, false));

                var finished = await Task.WhenAny(call, Task.Delay(TimeSpan.FromSeconds(20)));
                Assert.That(finished, Is.SameAs(call), "PostFunction did not return within 20 s");
                await serve;
                return await call;
            }
            finally
            {
                listener.Close();
            }
        }

        [TestCase(200, false)]
        [TestCase(403, true)]
        [TestCase(429, true)]
        [TestCase(502, true)]
        public async Task PostFunction_ReportsTheHttpStatus(int status, bool isError)
        {
            // The mocked query functions above set StatusCode by hand. This test proves that the real
            // PostFunction copies the status of the HTTP response into KeeperHttpResponse.
            const string body = "{\"error\":\"throttled\"}";

            var response = await PostToLocalListener(status, body);

            Assert.That(response.StatusCode, Is.EqualTo(status));
            Assert.That(response.IsError, Is.EqualTo(isError));
            Assert.That(CryptoUtils.BytesToString(response.Data), Is.EqualTo(body));
        }
    }
}
