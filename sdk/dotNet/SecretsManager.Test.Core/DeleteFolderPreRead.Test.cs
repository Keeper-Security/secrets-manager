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

        private static readonly byte[] RootKey = Enumerable.Range(51, 32).Select(i => (byte)i).ToArray();

        // A classic shared folder: key wrapped by the app key, data AES-CBC.
        private static object ClassicRoot(string uid) => new
        {
            folderUid = uid,
            folderKey = CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(RootKey, new byte[32])),
            data = CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(CryptoUtils.StringToBytes("{\"name\":\"Root\"}"), RootKey, true)),
        };

        // An NSF-shaped root: AES-GCM data, zero-padded to 255 bytes.
        private static object GcmRoot(string uid)
        {
            var gcm = CryptoUtils.Encrypt(CryptoUtils.StringToBytes("{\"name\":\"Root\"}"), RootKey);
            var padded = new byte[255];
            Array.Copy(gcm, padded, gcm.Length);
            return new
            {
                folderUid = uid,
                folderKey = CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(RootKey, new byte[32])),
                data = CryptoUtils.BytesToBase64(padded),
            };
        }

        // The subfolder has a key that does not decrypt, on purpose: the SDK reads only its parent.
        private static object Sub(string uid, string parent) => new { folderUid = uid, folderKey = "AAAA", data = "AAAA", parent };

        // By default get_folders lists a classic shared folder and one subfolder. The NSF folder is not listed.
        private static Run Delete(string[] uids, object[] listing = null, object getSecretBody = null)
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
                        folders = listing ?? new object[] { ClassicRoot(SharedUid), Sub(SubUid, SharedUid) }
                    };
                }
                else if (path == "get_secret")
                {
                    body = getSecretBody ?? new { folders = new object[0] };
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
            // An unlisted folder is refused. The server would move an NSF folder and its subtree to the trash.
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

        private const string RootUid = "gcmRootFolderUid00000";
        private const string NsfChildUid = "nsfChildFolderUid000";

        [Test]
        public void DeleteFolder_OnAChildWhoseListedRootIsNsf_SendsNoDeleteRequest()
        {
            // get_folders lists an NSF-shaped root and a child with a parent. get_secret returns the root with data.
            var listing = new object[] { GcmRoot(RootUid), Sub(NsfChildUid, RootUid) };
            var scoped = new { folders = new object[] { new { folderUid = RootUid, data = "AAAA", folderKey = "AAAA" } } };

            var run = Delete(new[] { NsfChildUid }, listing, scoped);

            Assert.That(run.Paths, Is.EqualTo(new[] { "get_folders", "get_secret" }));
            Assert.That(run.SentUids, Is.Null);
            Assert.That(run.Result.Single().ResponseCode, Is.EqualTo("doesnt_exist"));
        }

        [Test]
        public void DeleteFolder_OnAChildWhoseRootCannotBeConfirmed_SendsNoDeleteRequest()
        {
            var listing = new object[] { GcmRoot(RootUid), Sub(NsfChildUid, RootUid) };

            var run = Delete(new[] { NsfChildUid }, listing);

            Assert.That(run.SentUids, Is.Null);
            Assert.That(run.Result.Single().ResponseCode, Is.EqualTo("doesnt_exist"));
        }

        [Test]
        public void DeleteFolder_OnAChildWhoseGcmRootIsClassicPerGetSecret_SendsTheDelete()
        {
            var listing = new object[] { GcmRoot(RootUid), Sub(SubUid, RootUid) };
            var scoped = new { folders = new object[] { new { folderUid = RootUid, folderKey = "AAAA" } } };

            var run = Delete(new[] { SubUid }, listing, scoped);

            Assert.That(run.SentUids, Is.EqualTo(new[] { SubUid }));
        }

        [Test]
        public void DeleteFolder_WithConflictingParentEntries_SendsNoDeleteRequest()
        {
            var listing = new object[] { ClassicRoot(SharedUid), Sub(SubUid, SharedUid), Sub(SubUid, NsfUid) };

            var run = Delete(new[] { SubUid }, listing);

            Assert.That(run.SentUids, Is.Null);
            Assert.That(run.Result.Single().ResponseCode, Is.EqualTo("doesnt_exist"));
        }

        [Test]
        public void DeleteFolder_WithAParentCycle_SendsNoDeleteRequest()
        {
            var listing = new object[] { Sub(SubUid, NsfUid), Sub(NsfUid, SubUid) };

            var run = Delete(new[] { SubUid }, listing);

            Assert.That(run.SentUids, Is.Null);
        }
    }
}
