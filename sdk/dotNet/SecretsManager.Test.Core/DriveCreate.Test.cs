using NUnit.Framework;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    public class DriveCreateTests
    {
        private const string FakeToken = "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";
        private const string RootUid = "rootUidRootUid00000000";
        private const string SubUid = "subUidSubUid000000000";

        private class Captured
        {
            public string Json;
            public Dictionary<string, string> Fields;
            public int Requests;
        }

        private static Captured CreateRecord(KeeperFolder[] folders, CreateOptions createOptions)
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            storage.SaveBytes("appKey", new byte[32]);
            // No owner public key in storage: a Drive create must not need it.

            var captured = new Captured();
            QueryFunction query = (url, tk, payload, proxy) =>
            {
                captured.Requests++;
                var json = CryptoUtils.Decrypt(payload.Payload, tk.Key);
                captured.Json = CryptoUtils.BytesToString(json);
                captured.Fields = JsonUtils.ParseJson<Dictionary<string, string>>(json);
                return Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(CryptoUtils.StringToBytes("{}"), tk.Key), false, 200));
            };
            var data = new KeeperRecordData { title = "t", type = "login", fields = new KeeperRecordField[0] };
            SecretsManagerClient.CreateSecret2(new SecretsManagerOptions(storage, query), createOptions, data, folders).GetAwaiter().GetResult();
            return captured;
        }

        [Test]
        public void CreateSecret2_InNsfFolder_WrapsRecordKeyWithFolderKeyAndSendsNoRawKey()
        {
            var folderKey = CryptoUtils.GetRandomBytes(32);
            var nsf = new KeeperFolder(folderKey, RootUid, null, "nsf", useGcm: true, isDrive: true);

            var sent = CreateRecord(new[] { nsf }, new CreateOptions(RootUid));

            var wrapped = CryptoUtils.Base64ToBytes(sent.Fields["recordKey"]);
            Assert.That(wrapped.Length, Is.EqualTo(60));
            var recordKey = CryptoUtils.Decrypt(wrapped, folderKey);
            Assert.That(recordKey.Length, Is.EqualTo(32));
            Assert.That(sent.Fields.ContainsKey("folderKey"), Is.False);
            Assert.That(sent.Json, Does.Not.Contain(CryptoUtils.BytesToBase64(recordKey)));
            Assert.That(sent.Json, Does.Not.Contain(CryptoUtils.WebSafe64FromBytes(recordKey)));
        }

        [Test]
        public void CreateSecret2_InNsfFolder_PadsRecordDataToTheServerMinimum()
        {
            var folderKey = CryptoUtils.GetRandomBytes(32);
            var nsf = new KeeperFolder(folderKey, RootUid, null, "nsf", useGcm: true, isDrive: true);

            var sent = CreateRecord(new[] { nsf }, new CreateOptions(RootUid));

            var recordKey = CryptoUtils.Decrypt(CryptoUtils.Base64ToBytes(sent.Fields["recordKey"]), folderKey);
            var encrypted = CryptoUtils.WebSafe64ToBytes(sent.Fields["data"]);
            // 384 bytes of padded JSON plus the 12-byte nonce and the 16-byte tag
            Assert.That(encrypted.Length, Is.EqualTo(412));
            var parsed = JsonUtils.ParseJson<KeeperRecordData>(CryptoUtils.Decrypt(encrypted, recordKey));
            Assert.That(parsed.title, Is.EqualTo("t"));
        }

        [Test]
        public void CreateSecret2_NsfRootWithUnlistedSubfolder_Throws()
        {
            // The server wraps the record key with the key of the target folder, so the root key is the wrong key here.
            var nsf = new KeeperFolder(CryptoUtils.GetRandomBytes(32), RootUid, null, "nsf", useGcm: true, isDrive: true);

            var ex = Assert.Throws<Exception>(() => CreateRecord(new[] { nsf }, new CreateOptions(RootUid, SubUid)));

            Assert.That(ex.Message, Is.EqualTo($"Unable to create record - folder key for {SubUid} not found"));
        }
    }
}
