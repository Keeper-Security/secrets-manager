using NUnit.Framework;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    [TestFixture]
    public class UpdateFolderKeepsMetadataTests
    {
        private const string RootUid = "ROOTFOLDERUID00000001";
        private const string CbcUid = "CBCSUBFOLDERUID000001";
        private const string GcmUid = "GCMSUBFOLDERUID000001";
        private const string FolderJson =
            "{\"name\":\"Old\",\"color\":\"red\",\"flag\":false,\"count\":0,\"nothing\":null,\"text\":\"caf\\u00e9 \\u65e5\\u672c\",\"nested\":{\"list\":[1,null,false,\"x\"],\"deep\":{\"k\":\"v\"}}}";

        private static readonly byte[] AppKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        private static readonly byte[] RootKey = Enumerable.Range(51, 32).Select(i => (byte)i).ToArray();
        private static readonly byte[] CbcKey = Enumerable.Range(101, 32).Select(i => (byte)i).ToArray();
        private static readonly byte[] GcmKey = Enumerable.Range(151, 32).Select(i => (byte)i).ToArray();
        private static readonly byte[] TransmissionKey = Enumerable.Range(201, 32).Select(i => (byte)i).ToArray();

        private static string B64(byte[] b) => CryptoUtils.BytesToBase64(b);
        private static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);

        private static string FoldersReply() =>
            "{\"folders\":["
            + "{\"folderUid\":\"" + RootUid + "\",\"folderKey\":\"" + B64(CryptoUtils.Encrypt(RootKey, AppKey)) + "\",\"data\":\""
            + B64(CryptoUtils.Encrypt(Utf8("{\"name\":\"Root\"}"), RootKey, true)) + "\"},"
            + "{\"folderUid\":\"" + CbcUid + "\",\"parent\":\"" + RootUid + "\",\"folderKey\":\"" + B64(CryptoUtils.Encrypt(CbcKey, RootKey, true)) + "\",\"data\":\""
            + B64(CryptoUtils.Encrypt(Utf8(FolderJson), CbcKey, true)) + "\"},"
            + "{\"folderUid\":\"" + GcmUid + "\",\"parent\":\"" + RootUid + "\",\"folderKey\":\"" + B64(CryptoUtils.Encrypt(GcmKey, RootKey)) + "\",\"data\":\""
            + B64(CryptoUtils.Encrypt(Utf8(FolderJson), GcmKey)) + "\"}"
            + "]}";

        private class Session
        {
            public SecretsManagerOptions Options;
            public List<string> Calls = new();
            public JsonElement? UpdatePayload;
            public string FoldersBody = FoldersReply();
        }

        private static Session NewSession()
        {
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, "US:YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c");
            storage.SaveBytes("appKey", AppKey);
            storage.Delete("clientKey");
            var s = new Session();
            SecretsManagerClient.TransmissionKeyStub = _ => TransmissionKey;
            Task<KeeperHttpResponse> Reply(string url, TransmissionKey tk, EncryptedPayload p, string proxy = null)
            {
                var call = url.Substring(url.LastIndexOf('/') + 1);
                s.Calls.Add(call);
                if (call == "update_folder")
                {
                    s.UpdatePayload = JsonDocument.Parse(CryptoUtils.Decrypt(p.Payload, TransmissionKey)).RootElement.Clone();
                    return Task.FromResult(new KeeperHttpResponse(new byte[0], false, 200));
                }
                return Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(Utf8(s.FoldersBody), TransmissionKey), false, 200));
            }
            s.Options = new SecretsManagerOptions(storage, Reply);
            return s;
        }

        private static byte[] SentFolderData(Session s, byte[] key, bool gcm)
        {
            var data = s.UpdatePayload.Value.GetProperty("data").GetString();
            return CryptoUtils.Decrypt(CryptoUtils.WebSafe64ToBytes(data), key, !gcm);
        }

        private static void AssertOnlyNameChanged(byte[] sentJson, string newName)
        {
            var sent = JsonDocument.Parse(sentJson).RootElement;
            var before = JsonDocument.Parse(FolderJson).RootElement;
            Assert.That(sent.GetProperty("name").GetString(), Is.EqualTo(newName));
            var sentOthers = sent.EnumerateObject().Where(p => p.Name != "name").OrderBy(p => p.Name, StringComparer.Ordinal)
                .Select(p => p.Name + "=" + p.Value.GetRawText()).ToArray();
            var beforeOthers = before.EnumerateObject().Where(p => p.Name != "name").OrderBy(p => p.Name, StringComparer.Ordinal)
                .Select(p => p.Name + "=" + p.Value.GetRawText()).ToArray();
            Assert.That(sentOthers.Select(x => JsonNormalize(x)), Is.EqualTo(beforeOthers.Select(x => JsonNormalize(x))));
        }

        // The same value can be written with escaped or literal Unicode, so compare parsed text.
        private static string JsonNormalize(string pair)
        {
            var i = pair.IndexOf('=');
            return pair.Substring(0, i) + "=" + JsonDocument.Parse(pair.Substring(i + 1)).RootElement.GetRawText().Replace("\\u00e9", "é").Replace("\\u65e5\\u672c", "日本");
        }

        [TearDown]
        public void ResetStub() => SecretsManagerClient.TransmissionKeyStub = null;

        [Test]
        public async Task Rename_KeepsEveryOtherField_ForACbcFolder_WithNullFoldersArgument()
        {
            var s = NewSession();
            await SecretsManagerClient.UpdateFolder(s.Options, CbcUid, "New");
            AssertOnlyNameChanged(SentFolderData(s, CbcKey, gcm: false), "New");
        }

        [Test]
        public async Task Rename_KeepsEveryOtherField_AndTheCipher_ForAGcmFolder()
        {
            var s = NewSession();
            await SecretsManagerClient.UpdateFolder(s.Options, GcmUid, "New");
            AssertOnlyNameChanged(SentFolderData(s, GcmKey, gcm: true), "New");
        }

        [Test]
        public async Task Rename_WithTheArrayFromGetFolders_SendsOneRequest_AndDoesNotChangeTheArray()
        {
            var s = NewSession();
            var folders = await SecretsManagerClient.GetFolders(s.Options);
            var before = folders.Select(f => (f, f.FolderUid, f.ParentUid, f.Name, f.UseGcm, Key: B64(f.FolderKey), Data: f.Data == null ? null : B64(f.Data))).ToArray();
            s.Calls.Clear();

            await SecretsManagerClient.UpdateFolder(s.Options, CbcUid, "New", folders);

            // One read for the check before the write, then the write.
            Assert.That(s.Calls, Is.EqualTo(new[] { "get_folders", "update_folder" }));
            AssertOnlyNameChanged(SentFolderData(s, CbcKey, gcm: false), "New");
            var after = folders.Select(f => (f, f.FolderUid, f.ParentUid, f.Name, f.UseGcm, Key: B64(f.FolderKey), Data: f.Data == null ? null : B64(f.Data))).ToArray();
            Assert.That(after, Is.EqualTo(before));
        }

        [Test]
        public async Task Rename_OfAFolderObjectWithoutCompleteData_ReadsAgainAndUsesTheRefreshedData()
        {
            var s = NewSession();
            // Built with the existing constructor, so it holds no folder data.
            var incomplete = new[] { new KeeperFolder(CbcKey, CbcUid, RootUid, "Old") };

            await SecretsManagerClient.UpdateFolder(s.Options, CbcUid, "New", incomplete);

            // One read for the refreshed data, one for the check before the write, then the write.
            Assert.That(s.Calls, Is.EqualTo(new[] { "get_folders", "get_folders", "update_folder" }));
            AssertOnlyNameChanged(SentFolderData(s, CbcKey, gcm: false), "New");
        }

        [Test]
        public void Rename_WhenTheRefetchDoesNotListTheFolder_Throws_AndSendsNoUpdate()
        {
            var s = NewSession();
            s.FoldersBody = "{\"folders\":[]}";
            var incomplete = new[] { new KeeperFolder(CbcKey, CbcUid, RootUid, "Old") };

            var ex = Assert.ThrowsAsync<Exception>(() => SecretsManagerClient.UpdateFolder(s.Options, CbcUid, "New", incomplete));

            Assert.That(ex.Message, Is.EqualTo($"Unable to update folder - folder key for {CbcUid} not found"));
            Assert.That(s.Calls, Does.Not.Contain("update_folder"));
        }

        private const string NotAnObject = "Unable to update folder - data for {0} is not a JSON object";

        // The supplied folder holds data, so no re-read happens and the bad bytes reach the rename code.
        private static async Task<(Exception Error, Session S)> RenameWithData(string data)
        {
            var s = NewSession();
            var supplied = new[] { new KeeperFolder(CbcKey, CbcUid, RootUid, "Old", false, Utf8(data)) };
            try
            {
                await SecretsManagerClient.UpdateFolder(s.Options, CbcUid, "New", supplied);
                return (null, s);
            }
            catch (Exception ex)
            {
                return (ex, s);
            }
        }

        [Test]
        public async Task Rename_WithMalformedSuppliedData_ThrowsAFixedMessageWithoutTheData()
        {
            var (error, s) = await RenameWithData("pwd-secret");

            Assert.That(error?.Message, Is.EqualTo(string.Format(NotAnObject, CbcUid)));
            Assert.That(error.InnerException, Is.Null);
            Assert.That(s.Calls, Does.Not.Contain("update_folder"));
        }

        [Test]
        public async Task Rename_WithDuplicateKeysInSuppliedData_ThrowsAFixedMessageWithoutTheKey()
        {
            var (error, s) = await RenameWithData("{\"name\":\"x\",\"Payroll production\":1,\"Payroll production\":2}");

            Assert.That(error?.Message, Is.EqualTo(string.Format(NotAnObject, CbcUid)));
            Assert.That(error.InnerException, Is.Null);
            Assert.That(s.Calls, Does.Not.Contain("update_folder"));
        }

        [Test]
        public async Task Rename_WithSuppliedDataThatIsNotAnObject_ThrowsTheFixedMessage()
        {
            var (error, s) = await RenameWithData("[1]");

            Assert.That(error?.Message, Is.EqualTo(string.Format(NotAnObject, CbcUid)));
            Assert.That(s.Calls, Does.Not.Contain("update_folder"));
        }
    }
}
