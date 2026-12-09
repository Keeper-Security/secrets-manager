using NUnit.Framework;
using SecretManagement.Keeper;
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    // The PowerShell module gives the SDK a wait between throttle retries that stops on Ctrl+C.
    // A fake break signal and a fake clock stand in for the console and the timer. The tests
    // change static state (the module hooks, Console.Error, the jitter), so the class does not run in parallel.
    [NonParallelizable]
    public class ModuleThrottleTests
    {
        private const string FakeToken = "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";
        private const string FakeNotation = "keeper://AAAAAAAAAAAAAAAAAAAAAA/field/password";
        private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);

        private Action<ConsoleCancelEventHandler> realSubscribe;
        private Action<ConsoleCancelEventHandler> realUnsubscribe;
        private Func<int, CancellationToken, Task> realDelay;
        private Func<double> realJitter;
        private TextWriter realError;
        private StringWriter errorOutput;

        // The fake break signal. Active lists the current handlers.
        private readonly object gate = new object();
        private List<ConsoleCancelEventHandler> active;
        private int subscribeCount;
        private int unsubscribeCount;
        private TaskCompletionSource<bool> subscribed;

        // The fake transport. It answers every request with a throttle response.
        private int requests;

        [SetUp]
        public void SetUp()
        {
            realSubscribe = ThrottleSleep.Subscribe;
            realUnsubscribe = ThrottleSleep.Unsubscribe;
            realDelay = ThrottleSleep.Delay;
            realJitter = SecretsManagerClient.ThrottleJitter;
            realError = Console.Error;
            errorOutput = new StringWriter();
            Console.SetError(errorOutput);

            active = new List<ConsoleCancelEventHandler>();
            subscribeCount = 0;
            unsubscribeCount = 0;
            subscribed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            requests = 0;

            ThrottleSleep.Subscribe = handler =>
            {
                lock (gate)
                {
                    active.Add(handler);
                    subscribeCount++;
                }

                subscribed.TrySetResult(true);
            };
            ThrottleSleep.Unsubscribe = handler =>
            {
                lock (gate)
                {
                    active.Remove(handler);
                    unsubscribeCount++;
                }
            };
            ThrottleSleep.Transport = Throttled;
        }

        [TearDown]
        public void TearDown()
        {
            ThrottleSleep.Subscribe = realSubscribe;
            ThrottleSleep.Unsubscribe = realUnsubscribe;
            ThrottleSleep.Delay = realDelay;
            ThrottleSleep.Transport = null;
            SecretsManagerClient.ThrottleJitter = realJitter;
            Console.SetError(realError);
        }

        private Task<KeeperHttpResponse> Throttled(string url, TransmissionKey transmissionKey, EncryptedPayload payload, string proxyUrl)
        {
            Interlocked.Increment(ref requests);
            return Task.FromResult(new KeeperHttpResponse(CryptoUtils.StringToBytes("{\"error\":\"throttled\"}"), true, 429));
        }

        private static InMemoryStorage MakeStorage()
        {
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, "US:" + FakeToken);
            storage.SaveBytes("appKey", new byte[32]);
            return storage;
        }

        private static string ConfigJson()
        {
            var strings = MakeStorage().AsHashTable().Cast<DictionaryEntry>().ToDictionary(x => (string)x.Key, x => (string)x.Value);
            return JsonSerializer.Serialize(strings);
        }

        // The break signal as the console raises it. Without arguments, the signal is Ctrl+C.
        private void RaiseBreak(ConsoleCancelEventArgs args = null)
        {
            ConsoleCancelEventHandler[] handlers;
            lock (gate)
            {
                handlers = active.ToArray();
            }

            args = args ?? NewBreakArguments();
            foreach (var handler in handlers)
            {
                handler(null, args);
            }
        }

        // The event arguments have no public constructor. The runtime uses an internal one.
        private static ConsoleCancelEventArgs NewBreakArguments(ConsoleSpecialKey key = ConsoleSpecialKey.ControlC)
        {
            return (ConsoleCancelEventArgs)Activator.CreateInstance(
                typeof(ConsoleCancelEventArgs), BindingFlags.NonPublic | BindingFlags.Instance, null, new object[] { key }, null);
        }

        private static async Task<T> Finishes<T>(Task<T> task, string what)
        {
            var finished = await Task.WhenAny(task, Task.Delay(Limit));
            Assert.That(finished, Is.SameAs(task), what);
            return await task;
        }

        private static async Task Finishes(Task task, string what)
        {
            var finished = await Task.WhenAny(task, Task.Delay(Limit));
            Assert.That(finished, Is.SameAs(task), what);
            await task;
        }

        // --- the wait ---

        [Test]
        public async Task ModuleThrottle_Wait_StopsAtOnceWhenTheBreakSignalArrives()
        {
            var wait = ThrottleSleep.WaitAsync(300000);
            await Finishes(subscribed.Task, "the wait must subscribe to the break signal");
            Assert.That(wait.IsCompleted, Is.False);

            var clock = Stopwatch.StartNew();
            RaiseBreak(NewBreakArguments());

            var ex = Assert.ThrowsAsync<OperationCanceledException>(async () => await Finishes(wait, "the wait must stop"));
            Assert.That(clock.Elapsed, Is.LessThan(TimeSpan.FromSeconds(2)));
            Assert.That(ex.Message, Does.Contain("throttled").And.Contain("Ctrl+C"));
        }

        [Test]
        public async Task ModuleThrottle_Wait_LeavesTheCancelDecisionToTheHost()
        {
            var wait = ThrottleSleep.WaitAsync(300000);
            await Finishes(subscribed.Task, "the wait must subscribe to the break signal");
            var args = NewBreakArguments();

            RaiseBreak(args);

            Assert.ThrowsAsync<OperationCanceledException>(async () => await Finishes(wait, "the wait must stop"));
            // A handler that sets Cancel would keep the process alive in a host that has no handler.
            Assert.That(args.Cancel, Is.False);
        }

        [Test]
        public async Task ModuleThrottle_Wait_CompletesAfterTheDelayWhenNothingStopsIt()
        {
            var clock = Stopwatch.StartNew();

            await ThrottleSleep.WaitAsync(300);

            Assert.That(clock.Elapsed, Is.GreaterThanOrEqualTo(TimeSpan.FromMilliseconds(250)));
            Assert.That(active, Is.Empty);
            Assert.That(subscribeCount, Is.EqualTo(1));
            Assert.That(unsubscribeCount, Is.EqualTo(1));
        }

        [Test]
        public async Task ModuleThrottle_Wait_PassesTheRequestedTimeToTheClock()
        {
            var requested = new List<int>();
            ThrottleSleep.Delay = (milliseconds, token) =>
            {
                requested.Add(milliseconds);
                return Task.CompletedTask;
            };

            await ThrottleSleep.WaitAsync(11000);
            await ThrottleSleep.WaitAsync(176000);

            Assert.That(requested, Is.EqualTo(new[] { 11000, 176000 }));
        }

        [Test]
        public async Task ModuleThrottle_Wait_UnsubscribesAfterAStop()
        {
            var wait = ThrottleSleep.WaitAsync(300000);
            await Finishes(subscribed.Task, "the wait must subscribe to the break signal");
            RaiseBreak();

            Assert.ThrowsAsync<OperationCanceledException>(async () => await Finishes(wait, "the wait must stop"));

            Assert.That(active, Is.Empty);
            Assert.That(unsubscribeCount, Is.EqualTo(1));
        }

        [Test]
        public void ModuleThrottle_Wait_UnsubscribesWhenTheClockFails()
        {
            ThrottleSleep.Delay = (milliseconds, token) => Task.FromException(new InvalidOperationException("clock"));

            Assert.ThrowsAsync<InvalidOperationException>(async () => await ThrottleSleep.WaitAsync(1000));

            Assert.That(active, Is.Empty);
            Assert.That(unsubscribeCount, Is.EqualTo(1));
        }

        // A process with no console can refuse the subscription. The exception type depends on the platform.
        [TestCase(typeof(IOException))]
        [TestCase(typeof(InvalidOperationException))]
        public async Task ModuleThrottle_Wait_RunsWhenTheBreakSignalCannotBeSubscribed(Type failure)
        {
            ThrottleSleep.Subscribe = handler => throw (Exception)Activator.CreateInstance(failure, "no console");
            ThrottleSleep.Delay = (milliseconds, token) => Task.CompletedTask;

            await ThrottleSleep.WaitAsync(1000);

            Assert.That(active, Is.Empty);
        }

        // Ctrl+Break and SIGQUIT open the PowerShell debugger. They do not stop the wait.
        [Test]
        public async Task ModuleThrottle_Wait_IgnoresTheBreakKey()
        {
            var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            ThrottleSleep.Delay = (milliseconds, token) => release.Task;
            var wait = ThrottleSleep.WaitAsync(300000);
            await Finishes(subscribed.Task, "the wait must subscribe to the break signal");

            RaiseBreak(NewBreakArguments(ConsoleSpecialKey.ControlBreak));
            release.SetResult(true);

            await Finishes(wait, "the wait must end when its time is over");
            Assert.That(active, Is.Empty);
        }

        [Test]
        public async Task ModuleThrottle_Wait_RemovesAHandlerThatTheFailedSubscriptionLeft()
        {
            ThrottleSleep.Subscribe = handler =>
            {
                active.Add(handler);
                throw new IOException("no console");
            };
            ThrottleSleep.Delay = (milliseconds, token) => Task.CompletedTask;

            await ThrottleSleep.WaitAsync(1000);

            Assert.That(active, Is.Empty);
        }

        // The other tests replace the subscription. This test uses the real one and counts the handlers
        // that the console holds. A process with no console can refuse the subscription, so the test is then inconclusive.
        [Test]
        public async Task ModuleThrottle_Wait_TheRealSubscriptionAddsOneConsoleHandlerAndRemovesIt()
        {
            var field = typeof(Console)
                .GetFields(BindingFlags.NonPublic | BindingFlags.Static)
                .Where(candidate => candidate.FieldType == typeof(ConsoleCancelEventHandler))
                .ToArray();
            if (field.Length != 1) Assert.Inconclusive("This runtime does not keep the console break handlers in one field.");
            try
            {
                var probe = new ConsoleCancelEventHandler((sender, args) => { });
                realSubscribe(probe);
                realUnsubscribe(probe);
            }
            catch (Exception)
            {
                Assert.Inconclusive("This process cannot subscribe to the console break signal.");
            }

            Func<int> countHandlers = () => ((ConsoleCancelEventHandler)field[0].GetValue(null))?.GetInvocationList().Length ?? 0;
            var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            ThrottleSleep.Subscribe = realSubscribe;
            ThrottleSleep.Unsubscribe = realUnsubscribe;
            ThrottleSleep.Delay = (milliseconds, token) => release.Task;
            var before = countHandlers();

            var wait = ThrottleSleep.WaitAsync(300000);
            var during = countHandlers();
            release.SetResult(true);
            await Finishes(wait, "the wait must end");
            var after = countHandlers();

            Assert.That(during, Is.EqualTo(before + 1), "the wait must subscribe to the console break signal");
            Assert.That(after, Is.EqualTo(before), "the wait must unsubscribe");
        }

        [Test]
        public void ModuleThrottle_Wait_TheRealClockEndsWhenItsTokenIsCancelled()
        {
            using (var cancel = new CancellationTokenSource())
            {
                var clock = realDelay(300000, cancel.Token);
                Assert.That(clock.IsCompleted, Is.False);

                cancel.Cancel();

                Assert.CatchAsync<OperationCanceledException>(async () => await Finishes(clock, "the clock must end"));
            }
        }

        [Test]
        public async Task ModuleThrottle_Wait_ManyWaitsStopOnOneBreakSignal()
        {
            var waits = Enumerable.Range(0, 20).Select(_ => ThrottleSleep.WaitAsync(300000)).ToArray();
            var deadline = DateTime.UtcNow + Limit;
            while (DateTime.UtcNow < deadline)
            {
                lock (gate)
                {
                    if (active.Count == 20) break;
                }

                await Task.Delay(10);
            }

            Assert.That(active, Has.Count.EqualTo(20));

            RaiseBreak();

            foreach (var wait in waits)
            {
                Assert.ThrowsAsync<OperationCanceledException>(async () => await Finishes(wait, "every wait must stop"));
            }

            Assert.That(active, Is.Empty);
            Assert.That(unsubscribeCount, Is.EqualTo(20));
        }

        [Test]
        public async Task ModuleThrottle_Wait_EndsTheClockWhenTheSignalComesFirst()
        {
            var seen = CancellationToken.None;
            ThrottleSleep.Delay = (milliseconds, token) =>
            {
                seen = token;
                return Task.Delay(milliseconds, token);
            };
            var wait = ThrottleSleep.WaitAsync(300000);
            await Finishes(subscribed.Task, "the wait must subscribe to the break signal");

            RaiseBreak();

            Assert.ThrowsAsync<OperationCanceledException>(async () => await Finishes(wait, "the wait must stop"));
            Assert.That(seen.IsCancellationRequested, Is.True, "the timer must not run on after the stop");
        }

        [Test]
        public async Task ModuleThrottle_Wait_DoesNotRunTheCallerCodeInsideTheSignalHandler()
        {
            var wait = ThrottleSleep.WaitAsync(300000);
            await Finishes(subscribed.Task, "the wait must subscribe to the break signal");
            using (var release = new ManualResetEventSlim())
            {
                // This continuation blocks. If it ran inside the handler, RaiseBreak would block too.
                var blocked = wait.ContinueWith(task => release.Wait(Limit), TaskContinuationOptions.ExecuteSynchronously);
                var clock = Stopwatch.StartNew();

                RaiseBreak();

                Assert.That(clock.Elapsed, Is.LessThan(TimeSpan.FromSeconds(2)));
                release.Set();
                await Finishes(blocked, "the continuation must end");
                Assert.That(wait.IsCanceled, Is.True);
            }
        }

        // --- the options ---

        [Test]
        public void ModuleThrottle_Options_MatchTheSdkDefaultsAndAddTheWait()
        {
            ThrottleSleep.Transport = null;
            var storage = MakeStorage();

            var options = ThrottleSleep.CreateOptions(storage);
            var plain = new SecretsManagerOptions(storage);

            Assert.That(options.Storage, Is.SameAs(storage));
            Assert.That(options.QueryFunction, Is.Null);
            Assert.That(options.AllowUnverifiedCertificate, Is.EqualTo(plain.AllowUnverifiedCertificate));
            Assert.That(options.ProxyUrl, Is.EqualTo(plain.ProxyUrl));
            Assert.That(plain.ThrottleSleep, Is.Null);
            Assert.That(options.ThrottleSleep, Is.Not.Null);
        }

        // --- every module call uses the wait ---

        // The default waits of the SDK and its retry count do not change when nothing stops the call.
        [Test]
        public async Task ModuleThrottle_DefaultWaitsAndRetryCount_AreTheSdkValues()
        {
            SecretsManagerClient.ThrottleJitter = () => 0;
            var requested = new List<int>();
            ThrottleSleep.Delay = (milliseconds, token) =>
            {
                requested.Add(milliseconds);
                return Task.CompletedTask;
            };

            // Without the module wait, the call would run the real waits (341 seconds). The call has a time limit for this reason.
            var call = Client.GetSecret("rec.password", MakeStorage().AsHashTable());
            var finished = await Task.WhenAny(call, Task.Delay(Limit));
            Assert.That(finished, Is.SameAs(call), "the call must use the module wait");
            var ex = Assert.ThrowsAsync<KeeperThrottleException>(async () => await call);

            Assert.That(requested, Is.EqualTo(new[] { 11000, 22000, 44000, 88000, 176000 }));
            Assert.That(requests, Is.EqualTo(6));
            Assert.That(ex.Message, Does.Contain("5 retries"));
            Assert.That(active, Is.Empty);
            Assert.That(subscribeCount, Is.EqualTo(5));
        }

        private static Func<Task> ModuleCall(string entry)
        {
            switch (entry)
            {
                case "GetSecret":
                    return () => Client.GetSecret("rec.password", MakeStorage().AsHashTable());
                case "GetSecretsInfo":
                    return () => Client.GetSecretsInfo("*", MakeStorage().AsHashTable());
                case "SetSecret":
                    return () => Client.SetSecret("rec.password", "new", MakeStorage().AsHashTable());
                case "GetNotation":
                    return () => Client.GetNotation(ConfigJson(), FakeNotation);
                default:
                    throw new ArgumentException(entry);
            }
        }

        [TestCase("GetSecret")]
        [TestCase("GetSecretsInfo")]
        [TestCase("SetSecret")]
        [TestCase("GetNotation")]
        public async Task ModuleThrottle_Call_StopsWhenTheBreakSignalArrives(string entry)
        {
            var call = ModuleCall(entry)();
            await Finishes(subscribed.Task, $"{entry} must wait through the module wait");
            Assert.That(requests, Is.EqualTo(1));

            var clock = Stopwatch.StartNew();
            RaiseBreak();

            var ex = Assert.ThrowsAsync<OperationCanceledException>(async () => await Finishes(call, $"{entry} must stop"));
            Assert.That(clock.Elapsed, Is.LessThan(TimeSpan.FromSeconds(2)));
            Assert.That(ex.Message, Does.Contain("Ctrl+C"));
            Assert.That(requests, Is.EqualTo(1), "a stop sends no new request");
            Assert.That(active, Is.Empty);
        }

        [Test]
        public async Task ModuleThrottle_TestVault_StopsWhenTheBreakSignalArrives()
        {
            // TestVault reports every failure as false.
            var call = Client.TestVault(MakeStorage().AsHashTable());
            await Finishes(subscribed.Task, "TestVault must wait through the module wait");

            RaiseBreak();

            Assert.That(await Finishes(call, "TestVault must stop"), Is.False);
            Assert.That(requests, Is.EqualTo(1), "a stop sends no new request");
            Assert.That(active, Is.Empty);
        }

        private static string Enc(byte[] data, byte[] key) => CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(data, key));

        // The server answers the read request of SetSecret, and it throttles the update request. SetSecret reports
        // a failure of the update as an error result, where the read request throws.
        [Test]
        public async Task ModuleThrottle_SetSecret_StopInTheUpdateWaitIsReportedAsAnError()
        {
            var recordKey = CryptoUtils.GetRandomBytes(32);
            var recordJson = "{\"title\":\"rec\",\"type\":\"login\",\"fields\":[{\"type\":\"password\",\"value\":[\"old\"]}],\"custom\":[]}";
            var reply = new SecretsManagerResponse
            {
                records = new[]
                {
                    new SecretsManagerResponseRecord
                    {
                        recordUid = "AAAAAAAAAAAAAAAAAAAAAA",
                        recordKey = Enc(recordKey, new byte[32]),
                        data = Enc(CryptoUtils.StringToBytes(recordJson), recordKey)
                    }
                }
            };
            ThrottleSleep.Transport = (url, transmissionKey, payload, proxyUrl) =>
            {
                var number = Interlocked.Increment(ref requests);
                return Task.FromResult(number == 1
                    ? new KeeperHttpResponse(CryptoUtils.Encrypt(JsonUtils.SerializeJson(reply), transmissionKey.Key), false, 200)
                    : new KeeperHttpResponse(CryptoUtils.StringToBytes("{\"error\":\"throttled\"}"), true, 429));
            };

            var call = Client.SetSecret("rec.password", "new", MakeStorage().AsHashTable());
            await Finishes(subscribed.Task, "the update request must wait through the module wait");
            Assert.That(requests, Is.EqualTo(2));

            RaiseBreak();

            var result = await Finishes(call, "SetSecret must stop");
            Assert.That(result.IsFailure, Is.True);
            Assert.That(result.ErrorMessage, Does.Contain("throttled").And.Contain("Ctrl+C"));
            Assert.That(requests, Is.EqualTo(2), "a stop sends no new request");
            Assert.That(active, Is.Empty);
        }

        [Test]
        public async Task ModuleThrottle_GetVaultConfigFromToken_ReportsTheStop()
        {
            var call = Client.GetVaultConfigFromToken("US:" + FakeToken);
            await Finishes(subscribed.Task, "the token redemption must wait through the module wait");

            RaiseBreak();

            var result = await Finishes(call, "the token redemption must stop");
            Assert.That(result.IsFailure, Is.True);
            Assert.That(result.ErrorMessage, Does.Contain("throttled").And.Contain("Ctrl+C"));
            Assert.That(requests, Is.EqualTo(1), "a stop sends no new request");
            Assert.That(active, Is.Empty);
        }

        // The first request of a new token binds the app. The SDK then sends a second request and only
        // logs its failure. So a stop in that second wait does not fail the call.
        [Test]
        public async Task ModuleThrottle_GetVaultConfigFromToken_StopInTheFollowUpRequestIsOnlyLogged()
        {
            var appKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
            var clientKey = CryptoUtils.WebSafe64ToBytes(FakeToken);
            var bindReply = "{\"encryptedAppKey\":\"" + CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(appKey, clientKey))
                + "\",\"appOwnerPublicKey\":\"owner-public-key\"}";
            ThrottleSleep.Transport = (url, transmissionKey, payload, proxyUrl) =>
            {
                var number = Interlocked.Increment(ref requests);
                return Task.FromResult(number == 1
                    ? new KeeperHttpResponse(CryptoUtils.Encrypt(CryptoUtils.StringToBytes(bindReply), transmissionKey.Key), false, 200)
                    : new KeeperHttpResponse(CryptoUtils.StringToBytes("{\"error\":\"throttled\"}"), true, 429));
            };

            var call = Client.GetVaultConfigFromToken("US:" + FakeToken);
            await Finishes(subscribed.Task, "the follow-up request must wait through the module wait");
            Assert.That(requests, Is.EqualTo(2));

            RaiseBreak();

            var result = await Finishes(call, "the call must end");
            Assert.That(result.IsFailure, Is.False);
            var config = (Hashtable)result.Data;
            Assert.That(config.ContainsKey("appKey"), Is.True, "the bind finished on the client");
            Assert.That(config.ContainsKey("clientKey"), Is.False);
            Assert.That(errorOutput.ToString(), Does.Contain("Fetch after binding failed: OperationCanceledException"));
            Assert.That(requests, Is.EqualTo(2), "a stop sends no new request");
            Assert.That(active, Is.Empty);
        }

        [Test]
        public async Task ModuleThrottle_GetVaultConfigFromConfigString_ReportsTheStop()
        {
            var call = Client.GetVaultConfigFromConfigString(ConfigJson());
            await Finishes(subscribed.Task, "the config check must wait through the module wait");

            RaiseBreak();

            var result = await Finishes(call, "the config check must stop");
            Assert.That(result.IsFailure, Is.True);
            Assert.That(result.ErrorMessage, Does.Contain("throttled").And.Contain("Ctrl+C"));
            Assert.That(requests, Is.EqualTo(1), "a stop sends no new request");
            Assert.That(active, Is.Empty);
        }
    }
}
