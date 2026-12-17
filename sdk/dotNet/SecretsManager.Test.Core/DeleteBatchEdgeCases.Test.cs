using NUnit.Framework;
using System;
using System.IO;
using System.Linq;

namespace SecretsManager.Test
{
    // CachingPostFunction answers with the last reply that it saved when a request fails. The reply can
    // belong to another request, so these tests check what a delete call makes of it.
    [NonParallelizable]
    public class DeleteBatchCacheReplayTests
    {
        private const string ReplayToken = "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";
        private const string ReplaySharedUid = "sharedFolderUid000000";
        private const string ReplaySubUid = "subfolderUid0000000000";

        private static readonly byte[] CacheKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        private static readonly byte[] RootKey = Enumerable.Range(51, 32).Select(i => (byte)i).ToArray();

        private string originalDirectory;
        private string scratchDirectory;

        // CacheStorage keeps cache.dat in the current directory, so each test works in an empty directory.
        [SetUp]
        public void UseAnEmptyDirectory()
        {
            originalDirectory = Directory.GetCurrentDirectory();
            scratchDirectory = Path.Combine(Path.GetTempPath(), "delete-batch-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(scratchDirectory);
            Directory.SetCurrentDirectory(scratchDirectory);
        }

        [TearDown]
        public void RemoveTheDirectory()
        {
            Directory.SetCurrentDirectory(originalDirectory);
            Directory.Delete(scratchDirectory, true);
        }

        // The host name is not valid, so every request fails before it uses the network.
        private static SecretsManagerOptions OptionsWithNoServer()
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, ReplayToken, "no such host");
            storage.SaveBytes("appKey", new byte[32]);
            return new SecretsManagerOptions(storage, SecretsManagerClient.CachingPostFunction);
        }

        // CachingPostFunction reads a cache file that holds the key and then the encrypted reply.
        // The test writes that file itself. The chmod process of CacheStorage.SaveCachedValue can hang
        // when the culture of the test host is not en-US.
        private static void SaveReply(object reply)
        {
            File.WriteAllBytes("cache.dat", CacheKey.Concat(CryptoUtils.Encrypt(JsonUtils.SerializeJson(reply), CacheKey)).ToArray());
        }

        private static string CaptureErrorOutput(Action call)
        {
            var original = Console.Error;
            var writer = new StringWriter();
            Console.SetError(writer);
            try { call(); }
            finally { Console.SetError(original); }
            return writer.ToString();
        }

        // A reply to a get_secret request: records and folders, and no delete result.
        private static object GetSecretReply() => new
        {
            records = new object[]
            {
                new { recordUid = "recOne", data = "AAAA", recordKey = "AAAA" },
                new { recordUid = "recTwo", data = "AAAA", recordKey = "AAAA" },
            },
            folders = new object[]
            {
                new { folderUid = "fldOne", folderKey = "AAAA" },
                new { folderUid = "fldTwo", folderKey = "AAAA" },
                new { folderUid = "fldThree", folderKey = "AAAA" },
            }
        };

        [Test]
        public void DeleteSecret_ReplayOfAnotherReply_GivesNoResultForUidsThatWereNotRequested()
        {
            SaveReply(GetSecretReply());
            var options = OptionsWithNoServer();
            DeleteSecretResult[] result = null;

            var stderr = CaptureErrorOutput(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recRequested" }).GetAwaiter().GetResult());

            Assert.That(result, Is.Empty);
            Assert.That(stderr, Is.Empty);
        }

        [Test]
        public void DeleteSecret_ReplayThatNamesTheRequestedUid_IsAFailureWithTheCodeUnknown()
        {
            SaveReply(GetSecretReply());
            var options = OptionsWithNoServer();
            DeleteSecretResult[] result = null;

            var stderr = CaptureErrorOutput(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recTwo", "recRequested" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.RecordUid), Is.EqualTo(new[] { "recTwo" }));
            Assert.That(result.Single().ResponseCode, Is.EqualTo("unknown"));
            Assert.That(stderr.Trim(), Is.EqualTo("Failed to delete record recTwo: unknown"));
        }

        [Test]
        public void DeleteFolder_ReplayOfTheFolderList_GivesOnlyAFailureForTheRequestedFolder()
        {
            // The one cached reply serves both requests of the call: the folder list and the delete.
            SaveReply(new
            {
                folders = new object[]
                {
                    new
                    {
                        folderUid = ReplaySharedUid,
                        folderKey = CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(RootKey, new byte[32])),
                        data = CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(CryptoUtils.StringToBytes("{\"name\":\"Root\"}"), RootKey, true)),
                    },
                    new { folderUid = ReplaySubUid, folderKey = "AAAA", data = "AAAA", parent = ReplaySharedUid },
                }
            });
            var options = OptionsWithNoServer();
            DeleteFolderResult[] result = null;

            var stderr = CaptureErrorOutput(() =>
                result = SecretsManagerClient.DeleteFolder(options, new[] { ReplaySubUid }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.FolderUid), Is.EqualTo(new[] { ReplaySubUid }));
            Assert.That(result.Single().ResponseCode, Is.EqualTo("unknown"));
            Assert.That(stderr.Trim(), Is.EqualTo($"Failed to delete folder {ReplaySubUid}: unknown"));
        }
    }
}
