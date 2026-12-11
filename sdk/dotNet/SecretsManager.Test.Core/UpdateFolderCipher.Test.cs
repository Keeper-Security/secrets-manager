using NUnit.Framework;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    public class UpdateFolderCipherTests
    {
        private const string FakeToken = "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";

        [Test]
        public void UpdateFolder_OnGcmSubfolder_SendsGcmData()
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            storage.SaveBytes("appKey", new byte[32]);

            Dictionary<string, string> updated = null;
            var rootKey = CryptoUtils.GetRandomBytes(32);
            QueryFunction query = (url, tk, payload, proxy) =>
            {
                if (url.EndsWith("/get_folders"))
                {
                    // The check before the write reads the live tree: a classic root and the subfolder with its parent.
                    var root = new
                    {
                        folderUid = "rootUidRootUid00000000",
                        folderKey = CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(rootKey, new byte[32])),
                        data = CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(CryptoUtils.StringToBytes("{\"name\":\"root\"}"), rootKey, true)),
                    };
                    var sub = new { folderUid = "gcmSubUid000000000000", parent = "rootUidRootUid00000000", folderKey = "AAAA", data = "AAAA" };
                    return Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(JsonUtils.SerializeJson(new { folders = new object[] { root, sub } }), tk.Key), false, 200));
                }
                updated = JsonUtils.ParseJson<Dictionary<string, string>>(CryptoUtils.Decrypt(payload.Payload, tk.Key));
                return Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(CryptoUtils.StringToBytes("{}"), tk.Key), false, 200));
            };
            var options = new SecretsManagerOptions(storage, query);
            var folderKey = CryptoUtils.GetRandomBytes(32);
            var gcmFolder = new KeeperFolder(folderKey, "gcmSubUid000000000000", "rootUidRootUid00000000", "old", useGcm: true,
                data: CryptoUtils.StringToBytes("{\"name\":\"old\"}"));

            SecretsManagerClient.UpdateFolder(options, gcmFolder.FolderUid, "renamed", new[] { gcmFolder }).GetAwaiter().GetResult();

            var data = CryptoUtils.WebSafe64ToBytes(updated["data"]);
            var name = JsonUtils.ParseJson<KeeperFolderName>(CryptoUtils.Decrypt(data, folderKey));
            Assert.That(name.name, Is.EqualTo("renamed"));
        }
    }
}
