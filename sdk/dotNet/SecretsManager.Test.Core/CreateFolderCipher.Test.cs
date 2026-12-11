using NUnit.Framework;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    // Classic subfolders stay AES-CBC on create until AES-CBC is retired across the SDKs. A GCM-wrapped
    // key (60 bytes) is unreadable by .NET 17.x, Python 17.x, and Commander.
    public class CreateFolderCipherTests
    {
        private const string FakeToken = "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";

        private static Dictionary<string, string> CaptureCreateFolderPayload(byte[] parentKey, string parentUid, string name)
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            storage.SaveBytes("appKey", new byte[32]);

            Dictionary<string, string> captured = null;
            QueryFunction query = (url, tk, payload, proxy) =>
            {
                if (url.EndsWith("/get_folders"))
                {
                    // The check before the write reads the live tree, so the parent must be listed as a classic shared folder.
                    var root = FolderEntry(parentUid, CryptoUtils.Encrypt(parentKey, new byte[32]), CryptoUtils.Encrypt(NameJson("parent"), parentKey, true), null);
                    return Task.FromResult(Ok(tk, new { folders = new[] { root } }));
                }
                var json = CryptoUtils.Decrypt(payload.Payload, tk.Key);
                captured = JsonUtils.ParseJson<Dictionary<string, string>>(json);
                var data = CryptoUtils.Encrypt(CryptoUtils.StringToBytes("{}"), tk.Key);
                return Task.FromResult(new KeeperHttpResponse(data, false, 200));
            };
            var options = new SecretsManagerOptions(storage, query);
            var parent = new KeeperFolder(parentKey, parentUid, null, "parent");

            SecretsManagerClient.CreateFolder(options, new CreateOptions(parentUid), name, new[] { parent }).GetAwaiter().GetResult();
            return captured;
        }

        private const string RootUid = "rootUidRootUid00000000";
        private const string SubUid = "subUidSubUid000000000";

        private static string B64(byte[] data) => CryptoUtils.BytesToBase64(data);

        private static byte[] NameJson(string name) => JsonUtils.SerializeJson(new KeeperFolderName { name = name });

        private static object FolderEntry(string uid, byte[] wrappedKey, byte[] data, string parent) =>
            new { folderUid = uid, folderKey = B64(wrappedKey), data = B64(data), parent };

        private static SecretsManagerOptions OptionsWith(byte[] appKey, Func<string, TransmissionKey, EncryptedPayload, KeeperHttpResponse> handler)
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            storage.SaveBytes("appKey", appKey);
            QueryFunction query = (url, tk, payload, proxy) => Task.FromResult(handler(url, tk, payload));
            return new SecretsManagerOptions(storage, query);
        }

        private static KeeperHttpResponse Ok(TransmissionKey tk, object body) =>
            new KeeperHttpResponse(CryptoUtils.Encrypt(JsonUtils.SerializeJson(body), tk.Key), false, 200);

        // Guards the read path by key size (64 bytes CBC, 60 bytes GCM). It passes without the create fix,
        // and no other test reads both kinds of subfolder.
        [Test]
        public void GetFolders_ReadsCbcAndGcmSubfolders()
        {
            var appKey = CryptoUtils.GetRandomBytes(32);
            var rootKey = CryptoUtils.GetRandomBytes(32);
            var cbcKey = CryptoUtils.GetRandomBytes(32);
            var gcmKey = CryptoUtils.GetRandomBytes(32);
            var folders = new[]
            {
                FolderEntry(RootUid, CryptoUtils.Encrypt(rootKey, appKey), CryptoUtils.Encrypt(NameJson("root"), rootKey, true), null),
                FolderEntry("cbcSubUid000000000000", CryptoUtils.Encrypt(cbcKey, rootKey, true), CryptoUtils.Encrypt(NameJson("cbc-sub"), cbcKey, true), RootUid),
                FolderEntry("gcmSubUid000000000000", CryptoUtils.Encrypt(gcmKey, rootKey), CryptoUtils.Encrypt(NameJson("gcm-sub"), gcmKey), RootUid),
            };
            var options = OptionsWith(appKey, (url, tk, payload) => Ok(tk, new { folders }));

            var result = SecretsManagerClient.GetFolders(options).GetAwaiter().GetResult();

            Assert.That(result.Select(f => f.Name), Is.EqualTo(new[] { "root", "cbc-sub", "gcm-sub" }));
            Assert.That(result.Select(f => f.UseGcm), Is.EqualTo(new[] { false, false, true }));
        }

        [Test]
        public void UpdateFolder_OnNewlyCreatedSubfolder_SendsCbcData()
        {
            var appKey = CryptoUtils.GetRandomBytes(32);
            var rootKey = CryptoUtils.GetRandomBytes(32);
            Dictionary<string, string> created = null;
            Dictionary<string, string> updated = null;
            var options = OptionsWith(appKey, (url, tk, payload) =>
            {
                var body = JsonUtils.ParseJson<Dictionary<string, string>>(CryptoUtils.Decrypt(payload.Payload, tk.Key));
                if (url.EndsWith("/create_folder")) created = body;
                if (url.EndsWith("/update_folder")) updated = body;
                if (!url.EndsWith("/get_folders")) return Ok(tk, new { });
                var rootEntry = FolderEntry(RootUid, CryptoUtils.Encrypt(rootKey, appKey), CryptoUtils.Encrypt(NameJson("root"), rootKey, true), null);
                // The check before the write also reads the tree before the create, when the subfolder does not exist yet.
                var folders = created == null
                    ? new[] { rootEntry }
                    : new[] { rootEntry, FolderEntry(SubUid, CryptoUtils.WebSafe64ToBytes(created["sharedFolderKey"]), CryptoUtils.WebSafe64ToBytes(created["data"]), RootUid) };
                return Ok(tk, new { folders });
            });
            var root = new KeeperFolder(rootKey, RootUid, null, "root");

            SecretsManagerClient.CreateFolder(options, new CreateOptions(RootUid), "child", new[] { root }).GetAwaiter().GetResult();
            var listed = SecretsManagerClient.GetFolders(options).GetAwaiter().GetResult();
            var sub = listed.Single(f => f.Name == "child");
            SecretsManagerClient.UpdateFolder(options, sub.FolderUid, "renamed", listed).GetAwaiter().GetResult();

            var renamed = CryptoUtils.Decrypt(CryptoUtils.WebSafe64ToBytes(updated["data"]), sub.FolderKey, true);
            Assert.That(JsonUtils.ParseJson<KeeperFolderName>(renamed).name, Is.EqualTo("renamed"));
        }

        [Test]
        public void CreateFolder_WrapsFolderKeyWithCbc()
        {
            var parentKey = CryptoUtils.GetRandomBytes(32);
            var payload = CaptureCreateFolderPayload(parentKey, "parentUidParentUid0000", "child");

            var wrapped = CryptoUtils.WebSafe64ToBytes(payload["sharedFolderKey"]);
            Assert.That(wrapped.Length, Is.EqualTo(64));
            Assert.That(CryptoUtils.Decrypt(wrapped, parentKey, true).Length, Is.EqualTo(32));
        }

        [Test]
        public void CreateFolder_EncryptsNameWithCbc()
        {
            var parentKey = CryptoUtils.GetRandomBytes(32);
            var payload = CaptureCreateFolderPayload(parentKey, "parentUidParentUid0000", "child");

            var folderKey = CryptoUtils.Decrypt(CryptoUtils.WebSafe64ToBytes(payload["sharedFolderKey"]), parentKey, true);
            var nameJson = CryptoUtils.Decrypt(CryptoUtils.WebSafe64ToBytes(payload["data"]), folderKey, true);
            Assert.That(JsonUtils.ParseJson<KeeperFolderName>(nameJson).name, Is.EqualTo("child"));
        }
    }
}
