using NUnit.Framework;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    public class GetFoldersIncludeNsfTests
    {
        private const string FakeToken = "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";
        private const string ClassicUid = "classicRootUid0000000";
        private const string NsfUid = "nsfRootUid000000000000";

        private static readonly byte[] AppKey = CryptoUtils.GetRandomBytes(32);
        private static readonly byte[] ClassicKey = CryptoUtils.GetRandomBytes(32);
        private static readonly byte[] NsfKey = CryptoUtils.GetRandomBytes(32);

        private static string B64(byte[] data) => CryptoUtils.BytesToBase64(data);

        private static byte[] NameJson(string name) => JsonUtils.SerializeJson(new KeeperFolderName { name = name });

        private static byte[] PadTo(byte[] data, int length) => data.Concat(new byte[length - data.Length]).ToArray();

        private static object ClassicEntry() => new
        {
            folderUid = ClassicUid,
            folderKey = B64(CryptoUtils.Encrypt(ClassicKey, AppKey)),
            data = B64(CryptoUtils.Encrypt(NameJson("classic"), ClassicKey, true)),
        };

        // In get_secret an NSF folder entry is the only one with "data": the name under AES-GCM, zero-padded.
        private static object NsfEntry(string uid, byte[] data) => new
        {
            folderUid = uid,
            folderKey = B64(CryptoUtils.Encrypt(NsfKey, AppKey)),
            data = B64(data),
            records = new object[0],
        };

        private static byte[] PaddedNsfName(string name) => PadTo(CryptoUtils.Encrypt(NameJson(name), NsfKey), 255);

        private class Run
        {
            public KeeperFolder[] Folders;
            public List<string> Paths = new List<string>();
            public Dictionary<string, Dictionary<string, object>> Bodies = new Dictionary<string, Dictionary<string, object>>();
        }

        private static Run GetFolders(bool? includeNsf, object[] getFoldersEntries, object[] getSecretEntries)
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            storage.SaveBytes("appKey", AppKey);

            var run = new Run();
            QueryFunction query = (url, tk, payload, proxy) =>
            {
                var path = url.Substring(url.LastIndexOf('/') + 1);
                run.Paths.Add(path);
                run.Bodies[path] = JsonUtils.ParseJson<Dictionary<string, object>>(CryptoUtils.Decrypt(payload.Payload, tk.Key));
                object body = path == "get_folders" ? new { folders = getFoldersEntries } : new { folders = getSecretEntries };
                return Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(JsonUtils.SerializeJson(body), tk.Key), false, 200));
            };
            var options = new SecretsManagerOptions(storage, query);
            run.Folders = (includeNsf == null
                ? SecretsManagerClient.GetFolders(options)
                : SecretsManagerClient.GetFolders(options, includeNsf.Value)).GetAwaiter().GetResult();
            return run;
        }

        [Test]
        public void GetFolders_WithoutIncludeNsf_SendsOnlyGetFoldersAndMarksNoFolder()
        {
            var run = GetFolders(null, new[] { ClassicEntry() }, new object[] { NsfEntry(NsfUid, PaddedNsfName("nsf")) });

            Assert.That(run.Paths, Is.EqualTo(new[] { "get_folders" }));
            Assert.That(run.Folders.Select(f => f.IsDrive), Is.All.False);
        }

        [Test]
        public void GetFolders_IncludeNsf_AddsTheNsfFolderFromOneUnfilteredGetSecret()
        {
            var run = GetFolders(true, new[] { ClassicEntry() }, new object[] { NsfEntry(NsfUid, PaddedNsfName("nsf name")) });

            Assert.That(run.Paths, Is.EqualTo(new[] { "get_folders", "get_secret" }));
            Assert.That(run.Bodies["get_secret"].ContainsKey("requestedRecords"), Is.False);
            Assert.That(run.Bodies["get_secret"].ContainsKey("requestedFolders"), Is.False);
            var nsf = run.Folders.Single(f => f.IsDrive);
            Assert.That(nsf.FolderUid, Is.EqualTo(NsfUid));
            Assert.That(nsf.ParentUid, Is.Null);
            Assert.That(nsf.Name, Is.EqualTo("nsf name"));
            Assert.That(nsf.FolderKey, Is.EqualTo(NsfKey));
            Assert.That(nsf.UseGcm, Is.True);
            Assert.That(run.Folders.Single(f => !f.IsDrive).FolderUid, Is.EqualTo(ClassicUid));
        }

        [Test]
        public void GetFolders_IncludeNsf_ReturnsOneNsfCopyWhenGetFoldersListsTheSameFolder()
        {
            // get_folders cannot tell an NSF folder from a classic one, so it may list the same UID unmarked.
            var unmarkedCopy = new
            {
                folderUid = NsfUid,
                folderKey = B64(CryptoUtils.Encrypt(NsfKey, AppKey)),
                data = B64(PaddedNsfName("nsf")),
            };

            var run = GetFolders(true, new object[] { ClassicEntry(), unmarkedCopy }, new object[] { NsfEntry(NsfUid, PaddedNsfName("nsf")) });

            Assert.That(run.Folders.Count(f => f.FolderUid == NsfUid), Is.EqualTo(1));
            Assert.That(run.Folders.Single(f => f.FolderUid == NsfUid).IsDrive, Is.True);
        }

        [Test]
        public void GetFolders_IncludeNsf_ReturnsAnEmptyNameWhenTheNsfNameDoesNotDecrypt()
        {
            var run = GetFolders(true, new[] { ClassicEntry() }, new object[] { NsfEntry(NsfUid, PadTo(CryptoUtils.GetRandomBytes(60), 255)) });

            var nsf = run.Folders.Single(f => f.IsDrive);
            Assert.That(nsf.Name, Is.Empty);
            Assert.That(nsf.FolderKey, Is.EqualTo(NsfKey));
        }
    }
}
