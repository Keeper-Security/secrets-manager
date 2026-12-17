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

        // Like OptionsReturning, but the transport sends the bytes that the function returns for a delete request.
        // The function receives the transmission key, so it can encrypt a body of its own.
        private static SecretsManagerOptions OptionsAnswering(Func<byte[], byte[]> answer, object getFoldersListing = null)
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            storage.SaveBytes("appKey", new byte[32]);
            QueryFunction query = (url, tk, payload, proxy) =>
            {
                var reply = getFoldersListing != null && url.EndsWith("/get_folders")
                    ? CryptoUtils.Encrypt(JsonUtils.SerializeJson(getFoldersListing), tk.Key)
                    : answer(tk.Key);
                return Task.FromResult(new KeeperHttpResponse(reply, false, 200));
            };
            return new SecretsManagerOptions(storage, query);
        }

        private static byte[] EncryptedText(string text, byte[] key) => CryptoUtils.Encrypt(CryptoUtils.StringToBytes(text), key);

        [Test]
        public void DeleteSecret_EmptyReplyBody_ReturnsNoResultsAndDoesNotThrow()
        {
            var options = OptionsAnswering(key => new byte[0]);
            DeleteSecretResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA" }).GetAwaiter().GetResult());

            Assert.That(result, Is.Empty);
            Assert.That(stderr, Is.Empty);
        }

        [Test]
        public void DeleteSecret_ReplyBodyOfWhiteSpaceOnly_ReturnsNoResultsAndDoesNotThrow()
        {
            var options = OptionsAnswering(key => EncryptedText(" \r\n\t ", key));
            DeleteSecretResult[] result = null;

            CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA" }).GetAwaiter().GetResult());

            Assert.That(result, Is.Empty);
        }

        [Test]
        public void DeleteSecret_ReplyBodyThatIsNotJson_StillThrows()
        {
            var options = OptionsAnswering(key => EncryptedText("not json", key));

            Assert.ThrowsAsync<System.Text.Json.JsonException>(async () =>
                await SecretsManagerClient.DeleteSecret(options, new[] { "recA" }));
        }

        [Test]
        public void DeleteSecret_RowForAUidThatWasNotRequested_IsDroppedWithoutAStderrLine()
        {
            var options = OptionsReturning(new
            {
                records = new[]
                {
                    new { recordUid = "recOther", responseCode = "access_denied", errorMessage = "not allowed" },
                    new { recordUid = "recA", responseCode = "ok", errorMessage = (string)null },
                    new { recordUid = "recMore", responseCode = "ok", errorMessage = (string)null },
                }
            });
            DeleteSecretResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.RecordUid), Is.EqualTo(new[] { "recA" }));
            Assert.That(stderr, Is.Empty);
        }

        [Test]
        public void DeleteSecret_RowsWithoutAUidAndNullRows_AreDropped()
        {
            var options = OptionsReturning(new
            {
                records = new object[]
                {
                    null,
                    new { responseCode = "ok", errorMessage = (string)null },
                    new { recordUid = "recA", responseCode = "ok", errorMessage = (string)null },
                }
            });
            DeleteSecretResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.RecordUid), Is.EqualTo(new[] { "recA" }));
            Assert.That(stderr, Is.Empty);
        }

        [Test]
        public void DeleteSecret_RowWithoutAResponseCode_IsAFailureWithTheCodeUnknown()
        {
            var options = OptionsReturning(new
            {
                records = new object[]
                {
                    new { recordUid = "recA", errorMessage = "no code" },
                    new { recordUid = "recB", responseCode = "", errorMessage = (string)null },
                }
            });
            DeleteSecretResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA", "recB" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.ResponseCode), Is.EqualTo(new[] { "unknown", "unknown" }));
            Assert.That(result[0].ErrorMessage, Is.EqualTo("no code"));
            var lines = stderr.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
            Assert.That(lines[0], Is.EqualTo("Failed to delete record recA: unknown no code"));
            Assert.That(lines.Length, Is.EqualTo(2));
        }

        [Test]
        public void DeleteSecret_ItemTheServerLeavesOut_HasNoResult()
        {
            var options = OptionsReturning(new
            {
                records = new[] { new { recordUid = "recB", responseCode = "ok", errorMessage = (string)null } }
            });
            DeleteSecretResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA", "recB" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.RecordUid), Is.EqualTo(new[] { "recB" }));
            Assert.That(stderr, Is.Empty);
        }

        [Test]
        public void DeleteSecret_UidRequestedTwice_KeepsEveryRowAtTheFirstPlaceOfTheUid()
        {
            var options = OptionsReturning(new
            {
                records = new[]
                {
                    new { recordUid = "recB", responseCode = "ok", errorMessage = (string)null },
                    new { recordUid = "recA", responseCode = "ok", errorMessage = (string)null },
                    new { recordUid = "recA", responseCode = "access_denied", errorMessage = "second" },
                }
            });
            DeleteSecretResult[] result = null;

            CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA", "recB", "recA" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.RecordUid), Is.EqualTo(new[] { "recA", "recA", "recB" }));
            Assert.That(result.Select(r => r.ResponseCode), Is.EqualTo(new[] { "ok", "access_denied", "ok" }));
        }

        [Test]
        public void DeleteSecret_NullEntryInTheRequest_DoesNotBreakTheOrderOfTheResults()
        {
            var options = OptionsReturning(new
            {
                records = new[]
                {
                    new { recordUid = "recB", responseCode = "ok", errorMessage = (string)null },
                    new { recordUid = "recA", responseCode = "ok", errorMessage = (string)null },
                }
            });
            DeleteSecretResult[] result = null;

            CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA", null, "recB" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.RecordUid), Is.EqualTo(new[] { "recA", "recB" }));
        }

        [Test]
        public void DeleteSecret_ManyRowsInReverseOrder_ReturnInTheOrderOfTheRequest()
        {
            var uids = Enumerable.Range(0, 3000).Select(i => "rec" + i).ToArray();
            var options = OptionsReturning(new
            {
                records = uids.Reverse().Select(u => new { recordUid = u, responseCode = "ok", errorMessage = (string)null }).ToArray()
            });
            DeleteSecretResult[] result = null;

            CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, uids).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.RecordUid), Is.EqualTo(uids));
        }

        [Test]
        public void DeleteFolder_EmptyReplyBody_ReturnsNoResultsAndDoesNotThrow()
        {
            var options = OptionsAnswering(key => new byte[0], TwoSubfolders);
            DeleteFolderResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteFolder(options, new[] { "fldA" }).GetAwaiter().GetResult());

            Assert.That(result, Is.Empty);
            Assert.That(stderr, Is.Empty);
        }

        [Test]
        public void DeleteFolder_ReplyBodyOfWhiteSpaceOnly_KeepsTheResultsThatTheSdkMadeItself()
        {
            // The SDK refuses the shared folder before it sends the request, so only the subfolder depends on the reply.
            var options = OptionsAnswering(key => EncryptedText("\n  ", key), TwoSubfolders);
            DeleteFolderResult[] result = null;

            CaptureStderr(() =>
                result = SecretsManagerClient.DeleteFolder(options, new[] { "sharedFolderUid000000", "fldA" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.FolderUid), Is.EqualTo(new[] { "sharedFolderUid000000" }));
            Assert.That(result.Single().ResponseCode, Is.EqualTo("access_denied"));
        }

        [Test]
        public void DeleteFolder_ReplyBodyThatIsNotJson_StillThrows()
        {
            var options = OptionsAnswering(key => EncryptedText("not json", key), TwoSubfolders);

            Assert.ThrowsAsync<System.Text.Json.JsonException>(async () =>
                await SecretsManagerClient.DeleteFolder(options, new[] { "fldA" }));
        }

        [Test]
        public void DeleteFolder_RowForAUidThatWasNotRequested_IsDroppedWhenEveryUidIsSent()
        {
            var options = OptionsReturning(new
            {
                folders = new[]
                {
                    new { folderUid = "fldOther", responseCode = "access_denied", errorMessage = "not allowed" },
                    new { folderUid = "fldA", responseCode = "ok", errorMessage = (string)null },
                }
            }, TwoSubfolders);
            DeleteFolderResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteFolder(options, new[] { "fldA" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.FolderUid), Is.EqualTo(new[] { "fldA" }));
            Assert.That(stderr, Is.Empty);
        }

        [Test]
        public void DeleteFolder_RowForAUidThatWasNotRequested_IsDroppedWhenTheSdkRefusesAnotherUid()
        {
            var options = OptionsReturning(new
            {
                folders = new object[]
                {
                    new { folderUid = "fldOther", responseCode = "access_denied", errorMessage = "not allowed" },
                    new { folderUid = "fldA", responseCode = "ok", errorMessage = (string)null },
                }
            }, TwoSubfolders);
            DeleteFolderResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteFolder(options, new[] { "sharedFolderUid000000", "fldA" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.FolderUid), Is.EqualTo(new[] { "sharedFolderUid000000", "fldA" }));
            Assert.That(stderr.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length, Is.EqualTo(1));
        }

        [Test]
        public void DeleteFolder_RowWithoutAResponseCode_IsAFailureWithTheCodeUnknown()
        {
            var options = OptionsReturning(new
            {
                folders = new[] { new { folderUid = "fldA", errorMessage = "no code" } }
            }, TwoSubfolders);
            DeleteFolderResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteFolder(options, new[] { "fldA" }).GetAwaiter().GetResult());

            Assert.That(result.Single().ResponseCode, Is.EqualTo("unknown"));
            Assert.That(stderr.Trim(), Is.EqualTo("Failed to delete folder fldA: unknown no code"));
        }

        [Test]
        public void DeleteFolder_RowWithAnEmptyResponseCode_IsAFailureWithTheCodeUnknown()
        {
            var options = OptionsReturning(new
            {
                folders = new[] { new { folderUid = "fldA", responseCode = "", errorMessage = "empty code" } }
            }, TwoSubfolders);
            DeleteFolderResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteFolder(options, new[] { "fldA" }).GetAwaiter().GetResult());

            Assert.That(result.Single().ResponseCode, Is.EqualTo("unknown"));
            Assert.That(stderr.Trim(), Is.EqualTo("Failed to delete folder fldA: unknown empty code"));
        }

        [Test]
        public void DeleteSecret_TwoFailedItems_WritesTheLinesInTheOrderOfTheRequest()
        {
            // The server answers in the opposite order to the request.
            var options = OptionsReturning(new
            {
                records = new[]
                {
                    new { recordUid = "recB", responseCode = "access_denied", errorMessage = "not allowed B" },
                    new { recordUid = "recA", responseCode = "access_denied", errorMessage = "not allowed A" },
                }
            });

            var stderr = CaptureStderr(() =>
                SecretsManagerClient.DeleteSecret(options, new[] { "recA", "recB" }).GetAwaiter().GetResult());

            Assert.That(stderr.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries), Is.EqualTo(new[]
            {
                "Failed to delete record recA: access_denied not allowed A",
                "Failed to delete record recB: access_denied not allowed B",
            }));
        }

        [Test]
        public void DeleteFolder_TwoFailedItems_WritesTheLinesInTheOrderOfTheRequest()
        {
            // The server answers in the opposite order to the request.
            var options = OptionsReturning(new
            {
                folders = new[]
                {
                    new { folderUid = "fldB", responseCode = "access_denied", errorMessage = "not allowed B" },
                    new { folderUid = "fldA", responseCode = "access_denied", errorMessage = "not allowed A" },
                }
            }, TwoSubfolders);

            var stderr = CaptureStderr(() =>
                SecretsManagerClient.DeleteFolder(options, new[] { "fldA", "fldB" }).GetAwaiter().GetResult());

            Assert.That(stderr.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries), Is.EqualTo(new[]
            {
                "Failed to delete folder fldA: access_denied not allowed A",
                "Failed to delete folder fldB: access_denied not allowed B",
            }));
        }

        [Test]
        public void DeleteSecret_RequestWithNoUids_DropsEveryRowOfTheReply()
        {
            var options = OptionsReturning(new
            {
                records = new[] { new { recordUid = "recA", responseCode = "access_denied", errorMessage = "not allowed" } }
            });
            DeleteSecretResult[] withNull = null;
            DeleteSecretResult[] withEmptyArray = null;

            var stderr = CaptureStderr(() =>
            {
                withNull = SecretsManagerClient.DeleteSecret(options, null).GetAwaiter().GetResult();
                withEmptyArray = SecretsManagerClient.DeleteSecret(options, new string[0]).GetAwaiter().GetResult();
            });

            Assert.That(withNull, Is.Empty);
            Assert.That(withEmptyArray, Is.Empty);
            Assert.That(stderr, Is.Empty);
        }

        [Test]
        public void DeleteFolder_RequestWithNoUids_DropsEveryRowOfTheReply()
        {
            var options = OptionsReturning(new
            {
                folders = new[] { new { folderUid = "fldA", responseCode = "access_denied", errorMessage = "not allowed" } }
            }, TwoSubfolders);
            DeleteFolderResult[] withNull = null;
            DeleteFolderResult[] withEmptyArray = null;

            var stderr = CaptureStderr(() =>
            {
                withNull = SecretsManagerClient.DeleteFolder(options, null).GetAwaiter().GetResult();
                withEmptyArray = SecretsManagerClient.DeleteFolder(options, new string[0]).GetAwaiter().GetResult();
            });

            Assert.That(withNull, Is.Empty);
            Assert.That(withEmptyArray, Is.Empty);
            Assert.That(stderr, Is.Empty);
        }

        [Test]
        public void DeleteSecret_RowForAUidThatDiffersOnlyInCase_IsDropped()
        {
            // A UID is case sensitive: recA and RECA are two records.
            var options = OptionsReturning(new
            {
                records = new[]
                {
                    new { recordUid = "RECA", responseCode = "access_denied", errorMessage = "not allowed" },
                    new { recordUid = "recA", responseCode = "ok", errorMessage = (string)null },
                }
            });
            DeleteSecretResult[] result = null;

            var stderr = CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA" }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.RecordUid), Is.EqualTo(new[] { "recA" }));
            Assert.That(stderr, Is.Empty);
        }

        [Test]
        public void DeleteSecret_EmptyEntryInTheRequest_KeepsTheRowOfTheEntryAndDropsARowWithoutAUid()
        {
            // The SDK still sends an empty entry to the server. A row with no UID names none of the entries.
            var options = OptionsReturning(new
            {
                records = new object[]
                {
                    new { responseCode = "ok", errorMessage = (string)null },
                    new { recordUid = "recA", responseCode = "ok", errorMessage = (string)null },
                    new { recordUid = "", responseCode = "access_denied", errorMessage = "empty" },
                }
            });
            DeleteSecretResult[] result = null;

            CaptureStderr(() =>
                result = SecretsManagerClient.DeleteSecret(options, new[] { "recA", string.Empty }).GetAwaiter().GetResult());

            Assert.That(result.Select(r => r.RecordUid), Is.EqualTo(new[] { "recA", string.Empty }));
            Assert.That(result.Select(r => r.ResponseCode), Is.EqualTo(new[] { "ok", "access_denied" }));
        }
    }
}
