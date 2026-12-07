using NUnit.Framework;
using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    public class DeleteResultsTests
    {
        private const string FakeToken = "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";

        // DeleteFolder reads get_folders first, so a folder test passes the listing that request returns.
        private static SecretsManagerOptions OptionsReturning(object body, object getFoldersListing = null)
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            storage.SaveBytes("appKey", new byte[32]);
            QueryFunction query = (url, tk, payload, proxy) =>
            {
                var reply = getFoldersListing != null && url.EndsWith("/get_folders") ? getFoldersListing : body;
                return Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(JsonUtils.SerializeJson(reply), tk.Key), false, 200));
            };
            return new SecretsManagerOptions(storage, query);
        }

        // Runs the call with stderr captured and returns what it wrote.
        private static readonly byte[] SharedKey = Enumerable.Range(51, 32).Select(i => (byte)i).ToArray();

        // The shared folder is a classic root: key wrapped by the app key, data AES-CBC.
        private static readonly object TwoSubfolders = new
        {
            folders = new object[]
            {
                new
                {
                    folderUid = "sharedFolderUid000000",
                    folderKey = CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(SharedKey, new byte[32])),
                    data = CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(CryptoUtils.StringToBytes("{\"name\":\"Root\"}"), SharedKey, true)),
                },
                new { folderUid = "fldA", parent = "sharedFolderUid000000" },
                new { folderUid = "fldB", parent = "sharedFolderUid000000" },
            }
        };

        private static string CaptureStderr(Action call)
        {
            var original = Console.Error;
            var writer = new StringWriter();
            Console.SetError(writer);
            try { call(); }
            finally { Console.SetError(original); }
            return writer.ToString();
        }

        [Test]
        public void DeleteSecret_OneFailedItem_ReturnsItemsInRequestOrderAndWritesOneLine()
        {
            // The server answers in the opposite order to the request.
            var options = OptionsReturning(new
            {
                records = new[]
                {
                    new { recordUid = "recB", responseCode = "access_denied", errorMessage = "not allowed" },
                    new { recordUid = "recA", responseCode = "ok", errorMessage = (string)null },
                }
            });
            DeleteSecretResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA", "recB" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.RecordUid), Is.EqualTo(new[] { "recA", "recB" }));
            Assert.That(result.Select(r => r.ResponseCode), Is.EqualTo(new[] { "ok", "access_denied" }));
            Assert.That(result[1].ErrorMessage, Is.EqualTo("not allowed"));
            Assert.That(stderr.Trim(), Is.EqualTo("Failed to delete record recB: access_denied not allowed"));
        }

        [Test]
        public void DeleteSecret_RecordInTwoFolders_ReturnsOneItemForEachFolder()
        {
            var options = OptionsReturning(new
            {
                records = new[]
                {
                    new { recordUid = "recA", responseCode = "ok", errorMessage = (string)null, folderUid = "fldOne" },
                    new { recordUid = "recA", responseCode = "access_denied", errorMessage = "not allowed", folderUid = "fldTwo" },
                }
            });
            DeleteSecretResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.FolderUid), Is.EqualTo(new[] { "fldOne", "fldTwo" }));
            Assert.That(result.Select(r => r.ResponseCode), Is.EqualTo(new[] { "ok", "access_denied" }));
            Assert.That(stderr.Trim(), Is.EqualTo("Failed to delete record recA in folder fldTwo: access_denied not allowed"));
        }

        [Test]
        public void DeleteSecret_AllItemsOk_WritesNothing()
        {
            var options = OptionsReturning(new
            {
                records = new[] { new { recordUid = "recA", responseCode = "ok", errorMessage = (string)null } }
            });
            DeleteSecretResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA" }).GetAwaiter().GetResult());

            Assert.That(stderr, Is.Empty);
            Assert.That(result.Single().ResponseCode, Is.EqualTo("ok"));
        }

        [Test]
        public void DeleteFolder_OneFailedItem_ReturnsItemsInRequestOrderAndWritesOneLine()
        {
            var options = OptionsReturning(new
            {
                folders = new[]
                {
                    new { folderUid = "fldB", responseCode = "access_denied", errorMessage = "not allowed" },
                    new { folderUid = "fldA", responseCode = "ok", errorMessage = (string)null },
                }
            }, TwoSubfolders);
            DeleteFolderResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteFolder(options, new[] { "fldA", "fldB" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.FolderUid), Is.EqualTo(new[] { "fldA", "fldB" }));
            Assert.That(result.Select(r => r.ResponseCode), Is.EqualTo(new[] { "ok", "access_denied" }));
            Assert.That(result[1].ErrorMessage, Is.EqualTo("not allowed"));
            Assert.That(stderr.Trim(), Is.EqualTo("Failed to delete folder fldB: access_denied not allowed"));
        }

        [Test]
        public void DeleteFolder_AllItemsOk_WritesNothing()
        {
            var options = OptionsReturning(new
            {
                folders = new[] { new { folderUid = "fldA", responseCode = "ok", errorMessage = (string)null } }
            }, TwoSubfolders);
            DeleteFolderResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteFolder(options, new[] { "fldA" }).GetAwaiter().GetResult());

            Assert.That(stderr, Is.Empty);
            Assert.That(result.Single().ResponseCode, Is.EqualTo("ok"));
        }
    }
}
