using NUnit.Framework;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    public class DeleteFolderPreReadTests
    {
        private const string FakeToken = "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";
        private const string SharedUid = "sharedFolderUid000000";
        private const string SubUid = "subfolderUid0000000000";
        private const string NsfUid = "nsfFolderUid0000000000";

        private class DeleteBody
        {
            public string[] folderUids { get; set; }
        }

        private class Run
        {
            public DeleteFolderResult[] Result;
            public string Stderr;
            public List<string> Paths = new List<string>();
            public string[] SentUids;
        }

        // get_folders lists a shared folder and one subfolder (with a key that does not decrypt, on purpose:
        // the SDK reads only the parent of each entry). The NSF folder is not listed, as in a real response.
        private static Run Delete(string[] uids)
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            storage.SaveBytes("appKey", new byte[32]);

            var run = new Run();
            QueryFunction query = (url, tk, payload, proxy) =>
            {
                var path = url.Substring(url.LastIndexOf('/') + 1);
                run.Paths.Add(path);
                object body;
                if (path == "get_folders")
                {
                    body = new
                    {
                        folders = new object[]
                        {
                            new { folderUid = SharedUid, folderKey = "AAAA", data = "AAAA" },
                            new { folderUid = SubUid, folderKey = "AAAA", data = "AAAA", parent = SharedUid },
                        }
                    };
                }
                else
                {
                    run.SentUids = JsonUtils.ParseJson<DeleteBody>(CryptoUtils.Decrypt(payload.Payload, tk.Key)).folderUids;
                    body = new { folders = run.SentUids.Select(u => new { folderUid = u, responseCode = "ok", errorMessage = (string)null }).ToArray() };
                }
                return Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(JsonUtils.SerializeJson(body), tk.Key), false, 200));
            };
            var options = new SecretsManagerOptions(storage, query);

            var original = Console.Error;
            var writer = new StringWriter();
            Console.SetError(writer);
            try { run.Result = SecretsManagerClient.DeleteFolder(options, uids).GetAwaiter().GetResult(); }
            finally { Console.SetError(original); }
            run.Stderr = writer.ToString();
            return run;
        }

        [Test]
        public void DeleteFolder_OnAFolderGetFoldersDoesNotList_ReturnsDoesntExistAndSendsNoDeleteRequest()
        {
            // An NSF folder is not in get_folders. The server would move it and its subtree to the trash.
            var run = Delete(new[] { NsfUid });

            Assert.That(run.Paths, Is.EqualTo(new[] { "get_folders" }));
            var item = run.Result.Single();
            Assert.That(item.FolderUid, Is.EqualTo(NsfUid));
            Assert.That(item.ResponseCode, Is.EqualTo("doesnt_exist"));
            Assert.That(item.ErrorMessage, Is.EqualTo($"Folder [{NsfUid}] is either not associated with this device, has already been deleted, or doesn't exist"));
        }

        [Test]
        public void DeleteFolder_OnASharedFolder_ReturnsAccessDeniedAndSendsNoDeleteRequest()
        {
            var run = Delete(new[] { SharedUid });

            Assert.That(run.Paths, Is.EqualTo(new[] { "get_folders" }));
            var item = run.Result.Single();
            Assert.That(item.ResponseCode, Is.EqualTo("access_denied"));
            Assert.That(item.ErrorMessage, Is.EqualTo($"Folder [{SharedUid}] is a shared folder and cannot be deleted"));
        }

        [Test]
        public void DeleteFolder_MixedUids_SendsOnlyTheSubfolderAndKeepsRequestOrder()
        {
            // The listed subfolder has a key that does not decrypt. The SDK still sends it, because it reads
            // only the parent of each entry and does not use the decrypted folder list.
            var run = Delete(new[] { NsfUid, SubUid, SharedUid });

            Assert.That(run.SentUids, Is.EqualTo(new[] { SubUid }));
            Assert.That(run.Result.Select(r => r.FolderUid), Is.EqualTo(new[] { NsfUid, SubUid, SharedUid }));
            Assert.That(run.Result.Select(r => r.ResponseCode), Is.EqualTo(new[] { "doesnt_exist", "ok", "access_denied" }));
            Assert.That(run.Stderr.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length, Is.EqualTo(2));
            Assert.That(run.Stderr, Does.Not.Contain(SubUid));
        }
    }
}
