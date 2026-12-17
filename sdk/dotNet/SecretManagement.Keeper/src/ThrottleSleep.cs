using SecretsManager;
using System;
using System.Threading;
using System.Threading.Tasks;

namespace SecretManagement.Keeper
{
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    // The module gives WaitAsync to the SDK as the wait between throttle retries. The SDK wait cannot stop.
    // One request can wait 341 to 426 seconds in total. The script cannot do other work during that time.
    // WaitAsync stops when the process gets a break signal (Ctrl+C or SIGINT).
    // It subscribes to the break signal for one wait only. It always unsubscribes.
    internal static class ThrottleSleep
    {
        private const string StopMessage = "The wait to retry a throttled Keeper request stopped because of Ctrl+C.";

        // Tests replace the four members below. The module uses them as they are: no transport of its
        // own, the real break signal, and the real clock.
        internal static QueryFunction Transport;
        internal static Action<ConsoleCancelEventHandler> Subscribe = handler => Console.CancelKeyPress += handler;
        internal static Action<ConsoleCancelEventHandler> Unsubscribe = handler => Console.CancelKeyPress -= handler;
        internal static Func<int, CancellationToken, Task> Delay = (milliseconds, token) => Task.Delay(milliseconds, token);

        // The options match the SDK defaults, plus the wait that can stop.
        internal static SecretsManagerOptions CreateOptions(IKeyValueStorage storage)
        {
            return new SecretsManagerOptions(storage, Transport, false, null, WaitAsync);
        }

        // Waits for the given time. Throws OperationCanceledException when a break signal arrives
        // first. The handler leaves the Cancel property as it is, so the host decides what the signal does.
        internal static async Task WaitAsync(int delayMs)
        {
            // The handler runs on the signal thread. The continuations run on the thread pool, so
            // the code after the wait never runs inside the handler.
            var stopped = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            // Ctrl+Break and SIGQUIT open the PowerShell debugger, so they do not stop the wait.
            ConsoleCancelEventHandler handler = (sender, args) =>
            {
                if (args.SpecialKey == ConsoleSpecialKey.ControlC)
                {
                    stopped.TrySetResult(true);
                }
            };
            var subscribed = TrySubscribe(handler);
            try
            {
                using (var delayCancel = new CancellationTokenSource())
                {
                    var delay = Delay(delayMs, delayCancel.Token);
                    var first = await Task.WhenAny(delay, stopped.Task).ConfigureAwait(false);
                    delayCancel.Cancel(); // ends the timer when the signal came first
                    if (first == stopped.Task)
                    {
                        throw new OperationCanceledException(StopMessage);
                    }

                    await delay.ConfigureAwait(false);
                }
            }
            finally
            {
                if (subscribed)
                {
                    Unsubscribe(handler);
                }
            }
        }

        // A process with no console can refuse the subscription. The wait then runs without the stop.
        private static bool TrySubscribe(ConsoleCancelEventHandler handler)
        {
            try
            {
                Subscribe(handler);
                return true;
            }
            catch (Exception)
            {
                try
                {
                    Unsubscribe(handler);
                }
                catch (Exception)
                {
                    // ignored
                }

                return false;
            }
        }
    }
}
