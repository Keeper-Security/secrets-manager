using NUnit.Framework;
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    [TestFixture]
    public class FolderParentCycleTests
    {
        private const int TimeLimitMs = 5000;
        private const string KeyMarker = "KEYMARKER-9f3a";
        private static readonly byte[] AppKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        private static readonly byte[] RootKey = Enumerable.Range(51, 32).Select(i => (byte)i).ToArray();
        private static readonly byte[] TransmissionKey = Enumerable.Range(101, 32).Select(i => (byte)i).ToArray();

        private static string RootFolderJson(string uid) =>
            "{\"folderUid\":\"" + uid + "\",\"folderKey\":\""
            + CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(RootKey, AppKey))
            + "\",\"data\":\""
            + CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(Encoding.UTF8.GetBytes("{\"name\":\"Good Root\"}"), RootKey, true))
            + "\"}";

        // The key and data of a cyclic folder can never be decrypted, so they only need to look like fields.
        private static string CyclicFolderJson(string uid, string parent) =>
            "{\"folderUid\":\"" + uid + "\",\"parent\":\"" + parent + "\",\"folderKey\":\"" + KeyMarker + "\",\"data\":\"" + KeyMarker + "\"}";

        private static async Task<(KeeperFolder[] Folders, string Log)> GetFoldersWith(params string[] folderJson)
        {
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, "US:YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c");
            storage.SaveBytes("appKey", AppKey);
            storage.Delete("clientKey");
            var body = "{\"folders\":[" + string.Join(",", folderJson) + "]}";

            SecretsManagerClient.TransmissionKeyStub = _ => TransmissionKey;
            Task<KeeperHttpResponse> Reply(string url, TransmissionKey tk, EncryptedPayload p, string proxy = null) =>
                Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(Encoding.UTF8.GetBytes(body), TransmissionKey), false, 200));

            var original = Console.Error;
            var captured = new StringWriter();
            Console.SetError(captured);
            try
            {
                // Run on another thread so a hang fails the test at the time limit instead of blocking it.
                var call = Task.Run(() => SecretsManagerClient.GetFolders(new SecretsManagerOptions(storage, Reply)));
                var finished = await Task.WhenAny(call, Task.Delay(TimeLimitMs));
                Assert.That(finished, Is.SameAs(call), $"GetFolders did not return within {TimeLimitMs} ms");
                return (await call, captured.ToString());
            }
            finally
            {
                Console.SetError(original);
                SecretsManagerClient.TransmissionKeyStub = null;
            }
        }

        [TestCase(1)]
        [TestCase(2)]
        [TestCase(3)]
        public async Task ParentCycle_DoesNotHang_ReturnsTheOtherFolders_AndLogsOnlyUids(int cycleLength)
        {
            var uids = Enumerable.Range(0, cycleLength).Select(i => "CYCLEFOLDERUID0000" + i.ToString("D3")).ToArray();
            var cyclic = uids.Select((uid, i) => CyclicFolderJson(uid, uids[(i + 1) % cycleLength])).ToArray();

            var (folders, log) = await GetFoldersWith(new[] { RootFolderJson("GOODROOTUID000000001") }.Concat(cyclic).ToArray());

            Assert.That(folders.Select(f => f.Name), Is.EqualTo(new[] { "Good Root" }));
            foreach (var uid in uids)
            {
                Assert.That(log, Does.Contain(uid), "the log names the folder where the cycle closes");
            }
            Assert.That(log, Does.Contain("FolderParentCycleException"), "the skip line tells a cycle from a missing parent by the exception type");
            Assert.That(log, Does.Not.Contain(KeyMarker), "the log holds no folder key or data");
        }

        [Test]
        public async Task MissingParent_IsNotReportedAsACycle()
        {
            var (folders, log) = await GetFoldersWith(
                RootFolderJson("GOODROOTUID000000001"),
                CyclicFolderJson("ORPHANFOLDERUID00001", "PARENTTHATDOESNOTEXIST"));

            Assert.That(folders.Select(f => f.Name), Is.EqualTo(new[] { "Good Root" }));
            Assert.That(log, Does.Contain("ORPHANFOLDERUID00001"));
            Assert.That(log, Does.Not.Contain("FolderParentCycleException"));
        }

        [Test]
        public async Task FolderTreeWithoutACycle_ReadsAsBefore()
        {
            var childKey = Enumerable.Range(151, 32).Select(i => (byte)i).ToArray();
            var child = "{\"folderUid\":\"GOODCHILDUID00000001\",\"parent\":\"GOODROOTUID000000001\",\"folderKey\":\""
                + CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(childKey, RootKey, true))
                + "\",\"data\":\""
                + CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(Encoding.UTF8.GetBytes("{\"name\":\"Good Child\"}"), childKey, true))
                + "\"}";

            var (folders, log) = await GetFoldersWith(RootFolderJson("GOODROOTUID000000001"), child);

            Assert.That(folders.Select(f => f.Name), Is.EqualTo(new[] { "Good Root", "Good Child" }));
            Assert.That(log, Is.Empty);
        }
    }
}
