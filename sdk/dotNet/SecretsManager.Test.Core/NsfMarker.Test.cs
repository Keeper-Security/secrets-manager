using NUnit.Framework;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    public class NsfMarkerTests
    {
        private const string FakeToken = "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";

        private static string B64(byte[] data) => CryptoUtils.BytesToBase64(data);

        private static object RecordEntry(string uid, byte[] recordKey, byte[] wrapKey)
        {
            var data = JsonUtils.SerializeJson(new KeeperRecordData { title = uid, type = "login", fields = new KeeperRecordField[0] });
            return new
            {
                recordUid = uid,
                recordKey = B64(CryptoUtils.Encrypt(recordKey, wrapKey)),
                data = B64(CryptoUtils.Encrypt(data, recordKey)),
            };
        }

        // folderData is set only on an NSF folder entry: in a get_secret response a classic folder has no "data".
        private static object FolderEntry(string uid, byte[] appKey, string folderData, params Func<byte[], object>[] records)
        {
            var folderKey = CryptoUtils.GetRandomBytes(32);
            return new
            {
                folderUid = uid,
                folderKey = B64(CryptoUtils.Encrypt(folderKey, appKey)),
                data = folderData,
                records = records.Select(r => r(folderKey)).ToArray(),
            };
        }

        private static KeeperSecrets GetSecretsFor(byte[] appKey, object body)
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            storage.SaveBytes("appKey", appKey);
            QueryFunction query = (url, tk, payload, proxy) =>
                Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(JsonUtils.SerializeJson(body), tk.Key), false, 200));
            return SecretsManagerClient.GetSecrets(new SecretsManagerOptions(storage, query)).GetAwaiter().GetResult();
        }

        [Test]
        public void GetSecrets_MarksOnlyRecordsInAnNsfFolderAsDrive()
        {
            var appKey = CryptoUtils.GetRandomBytes(32);
            var topKey = CryptoUtils.GetRandomBytes(32);
            var body = new
            {
                records = new[] { RecordEntry("topRecord00000000000", topKey, appKey) },
                folders = new[]
                {
                    FolderEntry("nsfFolder0000000000000", appKey, "bmFtZQ==",
                        fk => RecordEntry("nsfRecord0000000000", CryptoUtils.GetRandomBytes(32), fk)),
                    FolderEntry("classicFolder00000000", appKey, null,
                        fk => RecordEntry("classicRecord000000", CryptoUtils.GetRandomBytes(32), fk)),
                },
            };

            var secrets = GetSecretsFor(appKey, body);

            var drive = secrets.Records.ToDictionary(r => r.RecordUid, r => r.IsDrive);
            Assert.That(drive, Is.EqualTo(new Dictionary<string, bool>
            {
                ["topRecord00000000000"] = false,
                ["nsfRecord0000000000"] = true,
                ["classicRecord000000"] = false,
            }));
        }

        [Test]
        public void GetSecrets_RecordInBothTopLevelAndNsfFolder_IsDriveInBothCopies()
        {
            var appKey = CryptoUtils.GetRandomBytes(32);
            var recordKey = CryptoUtils.GetRandomBytes(32);
            var body = new
            {
                records = new[] { RecordEntry("sharedRecord00000000", recordKey, appKey) },
                folders = new[]
                {
                    FolderEntry("nsfFolder0000000000000", appKey, "bmFtZQ==",
                        fk => RecordEntry("sharedRecord00000000", recordKey, fk)),
                },
            };

            var secrets = GetSecretsFor(appKey, body);

            Assert.That(secrets.Records.Select(r => r.IsDrive), Is.All.True);
        }
    }
}
