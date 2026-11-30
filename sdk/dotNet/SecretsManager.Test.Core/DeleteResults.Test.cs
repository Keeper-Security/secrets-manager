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

        private static SecretsManagerOptions OptionsReturning(object body)
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            storage.SaveBytes("appKey", new byte[32]);
            QueryFunction query = (url, tk, payload, proxy) =>
                Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(JsonUtils.SerializeJson(body), tk.Key), false, 200));
            return new SecretsManagerOptions(storage, query);
        }

        // Runs the call with stderr captured and returns what it wrote.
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
            });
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
            });
            DeleteFolderResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteFolder(options, new[] { "fldA" }).GetAwaiter().GetResult());

            Assert.That(stderr, Is.Empty);
            Assert.That(result.Single().ResponseCode, Is.EqualTo("ok"));
        }

        [Test]
        public void DeleteSecret_ServerOmitsRequestedAndAddsUnrequested_KeepsReportedItemsOnly()
        {
            // recB was requested and is missing from the response. recX was never requested.
            var options = OptionsReturning(new
            {
                records = new[]
                {
                    new { recordUid = "recX", responseCode = "ok", errorMessage = (string)null },
                    new { recordUid = "recC", responseCode = "ok", errorMessage = (string)null },
                    new { recordUid = "recA", responseCode = "ok", errorMessage = (string)null },
                }
            });
            DeleteSecretResult[] result = null;

            CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA", "recB", "recC" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.RecordUid), Is.EqualTo(new[] { "recA", "recC", "recX" }));
        }

        [Test]
        public void DeleteFolder_ServerOmitsRequestedAndAddsUnrequested_KeepsReportedItemsOnly()
        {
            var options = OptionsReturning(new
            {
                folders = new[]
                {
                    new { folderUid = "fldX", responseCode = "ok", errorMessage = (string)null },
                    new { folderUid = "fldC", responseCode = "ok", errorMessage = (string)null },
                    new { folderUid = "fldA", responseCode = "ok", errorMessage = (string)null },
                }
            });
            DeleteFolderResult[] result = null;

            CaptureStderr(() =>
                result = SecretsManagerClient.DeleteFolder(options, new[] { "fldA", "fldB", "fldC" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.FolderUid), Is.EqualTo(new[] { "fldA", "fldC", "fldX" }));
        }

        [Test]
        public void DeleteSecret_RecordInTwoFolders_ReturnsOneResultPerFolder_AndNamesTheFolderInTheLine()
        {
            // The server answers once for each folder that holds the record.
            var options = OptionsReturning(new
            {
                records = new[]
                {
                    new { recordUid = "recA", folderUid = "fld1", responseCode = "ok", errorMessage = (string)null },
                    new { recordUid = "recA", folderUid = "fld2", responseCode = "access_denied", errorMessage = "not allowed" },
                }
            });
            DeleteSecretResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.FolderUid), Is.EqualTo(new[] { "fld1", "fld2" }));
            Assert.That(result.Select(r => r.ResponseCode), Is.EqualTo(new[] { "ok", "access_denied" }));
            Assert.That(stderr.Trim(), Is.EqualTo("Failed to delete record recA in folder fld2: access_denied not allowed"));
        }
    }
}
