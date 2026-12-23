using NUnit.Framework;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    // Tests for the live-tree check that CreateFolder and UpdateFolder run before they write.
    public class FolderWriteGateTests
    {
        private const string FakeToken = "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";
        private const string SharedUid = "sharedFolderUid000000";
        private const string SubUid = "subfolderUid0000000000";
        private const string RootUid = "gcmRootFolderUid00000";
        private const string NsfChildUid = "nsfChildFolderUid000";
        private const string OtherUid = "otherFolderUid000000";
        private const string MidUid = "middleFolderUid00000";
        private const string DeepUid = "deepFolderUid0000000";

        private static readonly byte[] AppKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        private static readonly byte[] RootKey = Enumerable.Range(51, 32).Select(i => (byte)i).ToArray();
        private static readonly byte[] SubKey = Enumerable.Range(101, 32).Select(i => (byte)i).ToArray();

        private static string B64(byte[] b) => CryptoUtils.BytesToBase64(b);
        private static byte[] NameJson(string n) => JsonUtils.SerializeJson(new KeeperFolderName { name = n });

        private static string UpdateMsg(string uid) =>
            $"Unable to update folder - the SDK cannot confirm that folder {uid} is a subfolder of a classic shared folder. The SDK updates only a subfolder of a classic shared folder.";

        private static string CreateMsg(string uid) =>
            $"Unable to create folder - the SDK cannot confirm that folder {uid} is in a classic shared folder. The SDK creates a folder only in a classic shared folder.";

        // Live entries. A classic shared folder: key wrapped by the app key, data AES-CBC.
        private static object ClassicRoot(string uid) => new
        {
            folderUid = uid,
            folderKey = B64(CryptoUtils.Encrypt(RootKey, AppKey)),
            data = B64(CryptoUtils.Encrypt(NameJson("Root"), RootKey, true)),
        };

        // The same classic shared folder, listed with an empty parent instead of no parent.
        private static object ClassicRootWithEmptyParent(string uid) => new
        {
            folderUid = uid,
            parent = "",
            folderKey = B64(CryptoUtils.Encrypt(RootKey, AppKey)),
            data = B64(CryptoUtils.Encrypt(NameJson("Root"), RootKey, true)),
        };

        // An NSF-shaped root: AES-GCM data, zero-padded to 255 bytes.
        private static object GcmRoot(string uid)
        {
            var gcm = CryptoUtils.Encrypt(NameJson("Root"), RootKey);
            var padded = new byte[255];
            Array.Copy(gcm, padded, gcm.Length);
            return new { folderUid = uid, folderKey = B64(CryptoUtils.Encrypt(RootKey, AppKey)), data = B64(padded) };
        }

        // A subfolder that GetFolders can decrypt (needed when the call reads the default list).
        private static object RealSub(string uid, string parent, bool gcm = false) => new
        {
            folderUid = uid,
            parent,
            folderKey = B64(gcm ? CryptoUtils.Encrypt(SubKey, RootKey) : CryptoUtils.Encrypt(SubKey, RootKey, true)),
            data = B64(gcm ? CryptoUtils.Encrypt(NameJson("Sub"), SubKey) : CryptoUtils.Encrypt(NameJson("Sub"), SubKey, true)),
        };

        // A subfolder whose key does not decrypt. The gate reads only its parent.
        private static object Sub(string uid, string parent) => new { folderUid = uid, folderKey = "AAAA", data = "AAAA", parent };

        private static readonly object[] ClassicTree = { ClassicRoot(SharedUid), RealSub(SubUid, SharedUid) };
        private static readonly object[] NsfTree = { GcmRoot(RootUid), RealSub(NsfChildUid, RootUid, gcm: true) };

        private static object NsfPerGetSecret(string uid) =>
            new { folders = new object[] { new { folderUid = uid, data = "AAAA", folderKey = "AAAA" } } };

        private static object ClassicPerGetSecret(string uid) =>
            new { folders = new object[] { new { folderUid = uid, folderKey = "AAAA" } } };

        // Supplied-list builders.
        private static KeeperFolder ListedRoot(string uid, bool gcm = false) => new KeeperFolder(RootKey, uid, null, "Root", gcm, NameJson("Root"));
        private static KeeperFolder ListedSub(string uid, string parent, bool gcm = false) => new KeeperFolder(SubKey, uid, parent, "Sub", gcm, NameJson("Sub"));

        private class Scenario
        {
            // get_folders reply by 0-based call index.
            public Func<int, object[]> Listing = _ => ClassicTree;
            public object GetSecretBody = new { folders = new object[0] };
            public string GetFoldersError;
            public string GetSecretError;
            public bool EmptyObjectListing;
        }

        private class Run
        {
            public Exception Error;
            public readonly List<string> Paths = new List<string>();
            public readonly List<string[]> Scoped = new List<string[]>();
            public Dictionary<string, string> Written;
            public int FolderCalls;
        }

        private class GetBody
        {
            public string[] requestedFolders { get; set; }
        }

        private static Run Execute(Scenario s, Func<SecretsManagerOptions, Run, Task> call)
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            storage.SaveBytes("appKey", AppKey);
            var run = new Run();
            QueryFunction query = (url, tk, payload, proxy) =>
            {
                var path = url.Substring(url.LastIndexOf('/') + 1);
                run.Paths.Add(path);
                var plain = CryptoUtils.Decrypt(payload.Payload, tk.Key);
                object body;
                if (path == "get_folders")
                {
                    if (s.GetFoldersError != null)
                    {
                        return Task.FromResult(new KeeperHttpResponse(Encoding.UTF8.GetBytes(s.GetFoldersError), true, 500));
                    }
                    var index = run.FolderCalls++;
                    body = s.EmptyObjectListing ? (object)new { } : new { folders = s.Listing(index) };
                }
                else if (path == "get_secret")
                {
                    run.Scoped.Add(JsonUtils.ParseJson<GetBody>(plain).requestedFolders);
                    if (s.GetSecretError != null)
                    {
                        return Task.FromResult(new KeeperHttpResponse(Encoding.UTF8.GetBytes(s.GetSecretError), true, 500));
                    }
                    body = s.GetSecretBody;
                }
                else
                {
                    run.Written = JsonUtils.ParseJson<Dictionary<string, string>>(plain);
                    body = new { };
                }
                return Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(JsonUtils.SerializeJson(body), tk.Key), false, 200));
            };
            var options = new SecretsManagerOptions(storage, query);
            try { call(options, run).GetAwaiter().GetResult(); }
            catch (Exception ex) { run.Error = ex; }
            return run;
        }

        private static Run Update(Scenario s, string uid, KeeperFolder[] folders) =>
            Execute(s, (o, r) => SecretsManagerClient.UpdateFolder(o, uid, "renamed", folders));

        private static Run Create(Scenario s, CreateOptions co, KeeperFolder[] folders) =>
            Execute(s, (o, r) => SecretsManagerClient.CreateFolder(o, co, "child", folders));

        private static void AssertSent(Run run, string[] paths)
        {
            Assert.That(run.Error, Is.Null, run.Error?.Message);
            Assert.That(run.Paths, Is.EqualTo(paths));
        }

        private static void AssertRefused(Run run, string message, string[] paths)
        {
            Assert.That(run.Error?.Message, Is.EqualTo(message));
            Assert.That(run.Paths, Is.EqualTo(paths));
            Assert.That(run.Paths, Does.Not.Contain("update_folder"));
            Assert.That(run.Paths, Does.Not.Contain("create_folder"));
            Assert.That(run.Written, Is.Null);
        }

        // ---------------- UpdateFolder ----------------

        [Test]
        public void Update_ClassicSubfolder_DefaultList_Sends()
        {
            var run = Update(new Scenario(), SubUid, null);
            AssertSent(run, new[] { "get_folders", "get_folders", "update_folder" });
            Assert.That(run.Written["folderUid"], Is.EqualTo(SubUid));
        }

        [Test]
        public void Update_ClassicSubfolder_SuppliedListFromGetFolders_Sends()
        {
            var s = new Scenario();
            var run = Execute(s, async (o, r) =>
            {
                var list = await SecretsManagerClient.GetFolders(o);
                r.Paths.Clear();
                await SecretsManagerClient.UpdateFolder(o, SubUid, "renamed", list);
            });
            AssertSent(run, new[] { "get_folders", "update_folder" });
            Assert.That(run.Written["folderUid"], Is.EqualTo(SubUid));
        }

        [Test]
        public void Update_SuppliedFolderWithoutData_RefetchesThenGatesThenSends()
        {
            var incomplete = new[] { new KeeperFolder(SubKey, SubUid, SharedUid, "Sub") };
            var run = Update(new Scenario(), SubUid, incomplete);
            AssertSent(run, new[] { "get_folders", "get_folders", "update_folder" });
        }

        [Test]
        public void Update_ClassicTopLevelFolder_RefusedWithoutGetSecret()
        {
            var s = new Scenario { Listing = _ => new[] { ClassicRoot(SharedUid) } };
            var run = Update(s, SharedUid, new[] { ListedRoot(SharedUid) });
            AssertRefused(run, UpdateMsg(SharedUid), new[] { "get_folders" });
        }

        [Test]
        public void Update_ClassicTopLevelFolder_DefaultList_RefusedAfterTwoReads()
        {
            var run = Update(new Scenario(), SharedUid, null);
            AssertRefused(run, UpdateMsg(SharedUid), new[] { "get_folders", "get_folders" });
        }

        [Test]
        public void Update_NsfShapedGcmRoot_SuppliedList_RefusedWithoutGetSecret()
        {
            var s = new Scenario { Listing = _ => new[] { GcmRoot(RootUid) }, GetSecretBody = NsfPerGetSecret(RootUid) };
            var run = Update(s, RootUid, new[] { ListedRoot(RootUid, gcm: true) });
            AssertRefused(run, UpdateMsg(RootUid), new[] { "get_folders" });
            Assert.That(run.Scoped, Is.Empty);
        }

        [Test]
        public void Update_ChildOfNsfRoot_DefaultList_RefusedAfterGetSecret()
        {
            var s = new Scenario { Listing = _ => NsfTree, GetSecretBody = NsfPerGetSecret(RootUid) };
            var run = Update(s, NsfChildUid, null);
            AssertRefused(run, UpdateMsg(NsfChildUid), new[] { "get_folders", "get_folders", "get_secret" });
            Assert.That(run.Scoped.Single(), Is.EqualTo(new[] { RootUid }));
        }

        [Test]
        public void Update_ChildOfGcmRootThatGetSecretCallsClassic_Sends()
        {
            var s = new Scenario { Listing = _ => NsfTree, GetSecretBody = ClassicPerGetSecret(RootUid) };
            var run = Update(s, NsfChildUid, null);
            AssertSent(run, new[] { "get_folders", "get_folders", "get_secret", "update_folder" });
            Assert.That(run.Scoped.Single(), Is.EqualTo(new[] { RootUid }));
            Assert.That(run.Written["folderUid"], Is.EqualTo(NsfChildUid));
        }

        [Test]
        public void Update_GcmRootWithNoGetSecretEntry_RefusedAsUnconfirmed()
        {
            var s = new Scenario { Listing = _ => NsfTree };
            var run = Update(s, NsfChildUid, null);
            AssertRefused(run, UpdateMsg(NsfChildUid), new[] { "get_folders", "get_folders", "get_secret" });
        }

        [Test]
        public void Update_EmptyNsfFolder_RefusedWithoutGetSecret()
        {
            var s = new Scenario { Listing = _ => new[] { GcmRoot(RootUid) } };
            var run = Update(s, RootUid, new[] { ListedRoot(RootUid, gcm: true) });
            AssertRefused(run, UpdateMsg(RootUid), new[] { "get_folders" });
        }

        [Test]
        public void Update_ConflictingParentEntries_RefusedWithoutGetSecret()
        {
            // Both parents are listed classic roots, and the last entry names a classic root, so only the conflict marker refuses.
            var s = new Scenario { Listing = _ => new object[] { ClassicRoot(SharedUid), ClassicRoot(OtherUid), Sub(SubUid, OtherUid), Sub(SubUid, SharedUid) } };
            var run = Update(s, SubUid, new[] { ListedSub(SubUid, SharedUid) });
            AssertRefused(run, UpdateMsg(SubUid), new[] { "get_folders" });
        }

        [Test]
        public void Update_ParentCycle_RefusedWithoutGetSecret()
        {
            var s = new Scenario { Listing = _ => new[] { Sub(SubUid, OtherUid), Sub(OtherUid, SubUid) } };
            var run = Update(s, SubUid, new[] { ListedSub(SubUid, OtherUid) });
            AssertRefused(run, UpdateMsg(SubUid), new[] { "get_folders" });
        }

        [Test]
        public void Update_SuppliedFolderThatTheLiveListDoesNotHold_Refused()
        {
            var s = new Scenario { Listing = _ => new[] { ClassicRoot(SharedUid) } };
            var run = Update(s, SubUid, new[] { ListedSub(SubUid, SharedUid) });
            AssertRefused(run, UpdateMsg(SubUid), new[] { "get_folders" });
        }

        [Test]
        public void Update_SuppliedListSaysClassic_LiveTreeSaysNsf_Refused()
        {
            var s = new Scenario { Listing = _ => NsfTree, GetSecretBody = NsfPerGetSecret(RootUid) };
            var supplied = new[] { ListedRoot(RootUid), ListedSub(NsfChildUid, RootUid, gcm: true) };
            var run = Update(s, NsfChildUid, supplied);
            AssertRefused(run, UpdateMsg(NsfChildUid), new[] { "get_folders", "get_secret" });
        }

        [Test]
        public void Update_SuppliedListMarksIsDrive_RefusedBeforeAnyRequest()
        {
            var nsf = new KeeperFolder(RootKey, RootUid, null, "Root", true, NameJson("Root"), isDrive: true);
            var run = Update(new Scenario(), RootUid, new[] { nsf });
            AssertRefused(run, "Unable to update folder - the SDK cannot update an NSF (Keeper Drive) folder.", new string[0]);
        }

        [Test]
        public void Update_LiveGetFoldersFails_ErrorReachesCaller_NoWrite()
        {
            var s = new Scenario { GetFoldersError = "get_folders failed" };
            var run = Update(s, SubUid, new[] { ListedSub(SubUid, SharedUid) });
            AssertRefused(run, "get_folders failed", new[] { "get_folders" });
        }

        [Test]
        public void Update_LiveGetSecretFails_ErrorReachesCaller_NoWrite()
        {
            var s = new Scenario { Listing = _ => NsfTree, GetSecretError = "get_secret failed" };
            var run = Update(s, NsfChildUid, new[] { ListedSub(NsfChildUid, RootUid, gcm: true) });
            AssertRefused(run, "get_secret failed", new[] { "get_folders", "get_secret" });
        }

        [Test]
        public void Update_FolderKeyNotFound_KeepsTheExistingMessage_GateNotReached()
        {
            var s = new Scenario { Listing = _ => new object[0] };
            var run = Update(s, SubUid, new[] { new KeeperFolder(SubKey, SubUid, SharedUid, "Sub") });
            AssertRefused(run, $"Unable to update folder - folder key for {SubUid} not found", new[] { "get_folders" });
        }

        [Test]
        public void Update_LiveListingIsAnEmptyObject_RefusedAsUnlisted()
        {
            var s = new Scenario { EmptyObjectListing = true };
            var run = Update(s, SubUid, new[] { ListedSub(SubUid, SharedUid) });
            AssertRefused(run, UpdateMsg(SubUid), new[] { "get_folders" });
        }

        [Test]
        public void Update_GetSecretListsTheRootTwice_OneWithData_Refused()
        {
            var body = new { folders = new object[] { new { folderUid = RootUid, folderKey = "AAAA" }, new { folderUid = RootUid, data = "AAAA", folderKey = "AAAA" } } };
            var s = new Scenario { Listing = _ => NsfTree, GetSecretBody = body };
            var run = Update(s, NsfChildUid, new[] { ListedSub(NsfChildUid, RootUid, gcm: true) });
            AssertRefused(run, UpdateMsg(NsfChildUid), new[] { "get_folders", "get_secret" });
        }

        [Test]
        public void Update_DuplicateRootEntriesWithNullThenEmptyParent_AreNotAConflict_Sends()
        {
            var s = new Scenario { Listing = _ => new object[] { ClassicRoot(SharedUid), ClassicRootWithEmptyParent(SharedUid), Sub(SubUid, SharedUid) } };
            var run = Update(s, SubUid, new[] { ListedSub(SubUid, SharedUid) });
            AssertSent(run, new[] { "get_folders", "update_folder" });
        }

        [Test]
        public void Update_DuplicateRootEntriesWithEmptyThenNullParent_AreNotAConflict_Sends()
        {
            var s = new Scenario { Listing = _ => new object[] { ClassicRootWithEmptyParent(SharedUid), ClassicRoot(SharedUid), Sub(SubUid, SharedUid) } };
            var run = Update(s, SubUid, new[] { ListedSub(SubUid, SharedUid) });
            AssertSent(run, new[] { "get_folders", "update_folder" });
        }

        [Test]
        public void Update_ConflictedMiddleFolder_RefusedWithoutGetSecret()
        {
            // The conflict is on a folder between the target and its root, so the walk must check every step.
            var s = new Scenario { Listing = _ => new object[] { ClassicRoot(SharedUid), ClassicRoot(OtherUid), Sub(MidUid, OtherUid), Sub(MidUid, SharedUid), Sub(SubUid, MidUid) } };
            var run = Update(s, SubUid, new[] { ListedSub(SubUid, MidUid) });
            AssertRefused(run, UpdateMsg(SubUid), new[] { "get_folders" });
        }

        [Test]
        public void Update_FolderTwoLevelsBelowAClassicRoot_Sends()
        {
            var s = new Scenario { Listing = _ => new object[] { ClassicRoot(SharedUid), Sub(SubUid, SharedUid), Sub(DeepUid, SubUid) } };
            var run = Update(s, DeepUid, new[] { ListedSub(DeepUid, SubUid) });
            AssertSent(run, new[] { "get_folders", "update_folder" });
            Assert.That(run.Written["folderUid"], Is.EqualTo(DeepUid));
        }

        [Test]
        public void Update_UnrelatedIsDriveFolderInTheSuppliedList_StillSends()
        {
            var nsf = new KeeperFolder(RootKey, RootUid, null, "Root", true, NameJson("Root"), isDrive: true);
            var run = Update(new Scenario(), SubUid, new[] { ListedRoot(SharedUid), ListedSub(SubUid, SharedUid), nsf });
            AssertSent(run, new[] { "get_folders", "update_folder" });
        }

        [Test]
        public void Create_DuplicateRootEntries_TheLastEntryDecides_NsfShapedLast_Refused()
        {
            var s = new Scenario { Listing = _ => new object[] { ClassicRoot(RootUid), GcmRoot(RootUid) }, GetSecretBody = NsfPerGetSecret(RootUid) };
            var run = Create(s, new CreateOptions(RootUid), new[] { ListedRoot(RootUid, gcm: true) });
            AssertRefused(run, CreateMsg(RootUid), new[] { "get_folders", "get_secret" });
        }

        [Test]
        public void Update_SuppliedFolderWithDataThatIsNotAJsonObject_FailsBeforeAnyRequest()
        {
            // The local payload check comes first, so the live tree is not read.
            var malformed = new KeeperFolder(SubKey, SubUid, SharedUid, "Sub", false, Encoding.UTF8.GetBytes("pwd-secret"));
            var run = Update(new Scenario(), SubUid, new[] { malformed });
            AssertRefused(run, $"Unable to update folder - data for {SubUid} is not a JSON object", new string[0]);
        }

        [Test]
        public void Delete_ConflictingParentEntries_LastEntryNamesAClassicRoot_NothingIsSent()
        {
            var s = new Scenario { Listing = _ => new object[] { ClassicRoot(SharedUid), ClassicRoot(OtherUid), Sub(SubUid, OtherUid), Sub(SubUid, SharedUid) } };
            var run = Execute(s, (o, r) => SecretsManagerClient.DeleteFolder(o, new[] { SubUid }));
            Assert.That(run.Error, Is.Null);
            Assert.That(run.Paths, Is.EqualTo(new[] { "get_folders" }));
        }

        [Test]
        public void Delete_ConflictedMiddleFolder_NothingIsSent()
        {
            var s = new Scenario { Listing = _ => new object[] { ClassicRoot(SharedUid), ClassicRoot(OtherUid), Sub(MidUid, OtherUid), Sub(MidUid, SharedUid), Sub(SubUid, MidUid) } };
            var run = Execute(s, (o, r) => SecretsManagerClient.DeleteFolder(o, new[] { SubUid }));
            Assert.That(run.Error, Is.Null);
            Assert.That(run.Paths, Is.EqualTo(new[] { "get_folders" }));
        }

        // ---------------- CreateFolder ----------------

        [Test]
        public void Create_UnderClassicSharedFolder_SuppliedList_Sends()
        {
            var run = Create(new Scenario(), new CreateOptions(SharedUid), new[] { ListedRoot(SharedUid) });
            AssertSent(run, new[] { "get_folders", "create_folder" });
            Assert.That(run.Written["sharedFolderUid"], Is.EqualTo(SharedUid));
        }

        [Test]
        public void Create_UnderClassicSubfolder_SuppliedList_Sends()
        {
            var run = Create(new Scenario(), new CreateOptions(SharedUid, SubUid), new[] { ListedRoot(SharedUid), ListedSub(SubUid, SharedUid) });
            AssertSent(run, new[] { "get_folders", "create_folder" });
            Assert.That(run.Written["parentUid"], Is.EqualTo(SubUid));
        }

        [Test]
        public void Create_UnderClassicSubfolder_DefaultList_Sends()
        {
            var run = Create(new Scenario(), new CreateOptions(SharedUid, SubUid), null);
            AssertSent(run, new[] { "get_folders", "get_folders", "create_folder" });
        }

        [Test]
        public void Create_UnderNsfShapedGcmRoot_SuppliedList_RefusedAfterGetSecret()
        {
            var s = new Scenario { Listing = _ => new[] { GcmRoot(RootUid) }, GetSecretBody = NsfPerGetSecret(RootUid) };
            var run = Create(s, new CreateOptions(RootUid), new[] { ListedRoot(RootUid, gcm: true) });
            AssertRefused(run, CreateMsg(RootUid), new[] { "get_folders", "get_secret" });
            Assert.That(run.Scoped.Single(), Is.EqualTo(new[] { RootUid }));
        }

        [Test]
        public void Create_UnderChildOfNsfRoot_BothUidsShareOneRoot_OneScopedRoot_Refused()
        {
            var s = new Scenario { Listing = _ => NsfTree, GetSecretBody = NsfPerGetSecret(RootUid) };
            var run = Create(s, new CreateOptions(RootUid, NsfChildUid), new[] { ListedRoot(RootUid, gcm: true) });
            AssertRefused(run, CreateMsg(RootUid), new[] { "get_folders", "get_secret" });
            Assert.That(run.Scoped.Single(), Is.EqualTo(new[] { RootUid }));
        }

        [Test]
        public void Create_FolderUidClassic_SubFolderUidUnderNsfRoot_Refused()
        {
            var s = new Scenario
            {
                Listing = _ => new object[] { ClassicRoot(SharedUid), GcmRoot(RootUid), Sub(NsfChildUid, RootUid) },
                GetSecretBody = NsfPerGetSecret(RootUid),
            };
            var run = Create(s, new CreateOptions(SharedUid, NsfChildUid), new[] { ListedRoot(SharedUid) });
            AssertRefused(run, CreateMsg(NsfChildUid), new[] { "get_folders", "get_secret" });
            Assert.That(run.Scoped.Single(), Is.EqualTo(new[] { RootUid }));
        }

        [Test]
        public void Create_FolderUidIsNsfRoot_SubFolderUidUnderClassicRoot_Refused()
        {
            var s = new Scenario
            {
                Listing = _ => new object[] { GcmRoot(RootUid), ClassicRoot(SharedUid), Sub(SubUid, SharedUid) },
                GetSecretBody = NsfPerGetSecret(RootUid),
            };
            var run = Create(s, new CreateOptions(RootUid, SubUid), new[] { ListedRoot(RootUid, gcm: true) });
            AssertRefused(run, CreateMsg(RootUid), new[] { "get_folders", "get_secret" });
            Assert.That(run.Scoped.Single(), Is.EqualTo(new[] { RootUid }));
        }

        [Test]
        public void Create_UnderGcmRootThatGetSecretCallsClassic_Sends()
        {
            var s = new Scenario { Listing = _ => new[] { GcmRoot(RootUid) }, GetSecretBody = ClassicPerGetSecret(RootUid) };
            var run = Create(s, new CreateOptions(RootUid), new[] { ListedRoot(RootUid, gcm: true) });
            AssertSent(run, new[] { "get_folders", "get_secret", "create_folder" });
            Assert.That(run.Scoped.Single(), Is.EqualTo(new[] { RootUid }));
        }

        [Test]
        public void Create_UnderGcmRootWithNoGetSecretEntry_RefusedAsUnconfirmed()
        {
            var s = new Scenario { Listing = _ => new[] { GcmRoot(RootUid) } };
            var run = Create(s, new CreateOptions(RootUid), new[] { ListedRoot(RootUid, gcm: true) });
            AssertRefused(run, CreateMsg(RootUid), new[] { "get_folders", "get_secret" });
        }

        [Test]
        public void Create_ConflictingParentEntriesForTheTarget_RefusedWithoutGetSecret()
        {
            var s = new Scenario { Listing = _ => new object[] { ClassicRoot(SharedUid), ClassicRoot(OtherUid), Sub(SubUid, OtherUid), Sub(SubUid, SharedUid) } };
            var run = Create(s, new CreateOptions(SharedUid, SubUid), new[] { ListedRoot(SharedUid) });
            AssertRefused(run, CreateMsg(SubUid), new[] { "get_folders" });
        }

        [Test]
        public void Create_ParentCycleAtTheTarget_RefusedWithoutGetSecret()
        {
            var s = new Scenario { Listing = _ => new[] { ClassicRoot(SharedUid), Sub(SubUid, OtherUid), Sub(OtherUid, SubUid) } };
            var run = Create(s, new CreateOptions(SharedUid, SubUid), new[] { ListedRoot(SharedUid) });
            AssertRefused(run, CreateMsg(SubUid), new[] { "get_folders" });
        }

        [Test]
        public void Create_TargetThatTheLiveListDoesNotHold_Refused()
        {
            var s = new Scenario { Listing = _ => new[] { ClassicRoot(SharedUid) } };
            var run = Create(s, new CreateOptions(SharedUid, SubUid), new[] { ListedRoot(SharedUid) });
            AssertRefused(run, CreateMsg(SubUid), new[] { "get_folders" });
        }

        [Test]
        public void Create_SuppliedListSaysClassic_LiveTreeSaysNsf_Refused()
        {
            var s = new Scenario { Listing = _ => new[] { GcmRoot(SharedUid) }, GetSecretBody = NsfPerGetSecret(SharedUid) };
            var run = Create(s, new CreateOptions(SharedUid), new[] { ListedRoot(SharedUid) });
            AssertRefused(run, CreateMsg(SharedUid), new[] { "get_folders", "get_secret" });
        }

        [Test]
        public void Create_SuppliedListMarksIsDrive_RefusedBeforeAnyRequest()
        {
            var nsf = new KeeperFolder(RootKey, RootUid, null, "Root", true, NameJson("Root"), isDrive: true);
            var run = Create(new Scenario(), new CreateOptions(RootUid), new[] { nsf });
            AssertRefused(run, "Unable to create folder - the SDK cannot create a folder in an NSF (Keeper Drive) folder.", new string[0]);
        }

        [Test]
        public void Create_LiveGetFoldersFails_ErrorReachesCaller_NoWrite()
        {
            var s = new Scenario { GetFoldersError = "get_folders failed" };
            var run = Create(s, new CreateOptions(SharedUid), new[] { ListedRoot(SharedUid) });
            AssertRefused(run, "get_folders failed", new[] { "get_folders" });
        }

        [Test]
        public void Create_EmptySuppliedList_KeepsTheKeyNotFoundMessage_NoRequest()
        {
            var run = Create(new Scenario(), new CreateOptions(SharedUid), new KeeperFolder[0]);
            AssertRefused(run, $"Unable to create folder - folder key for {SharedUid} not found", new string[0]);
        }

        [Test]
        public void Create_LiveGetSecretFails_ErrorReachesCaller_NoWrite()
        {
            var s = new Scenario { Listing = _ => new[] { GcmRoot(RootUid) }, GetSecretError = "get_secret failed" };
            var run = Create(s, new CreateOptions(RootUid), new[] { ListedRoot(RootUid, gcm: true) });
            AssertRefused(run, "get_secret failed", new[] { "get_folders", "get_secret" });
        }

        [Test]
        public void Create_LiveListingIsAnEmptyObject_RefusedAsUnlisted()
        {
            var s = new Scenario { EmptyObjectListing = true };
            var run = Create(s, new CreateOptions(SharedUid), new[] { ListedRoot(SharedUid) });
            AssertRefused(run, CreateMsg(SharedUid), new[] { "get_folders" });
        }

        [Test]
        public void Create_TwoUidsUnderTwoClassicRoots_Sends_NoGetSecret()
        {
            var s = new Scenario { Listing = _ => new object[] { ClassicRoot(SharedUid), ClassicRoot(OtherUid), Sub(SubUid, OtherUid) } };
            var run = Create(s, new CreateOptions(SharedUid, SubUid), new[] { ListedRoot(SharedUid) });
            AssertSent(run, new[] { "get_folders", "create_folder" });
        }

        [Test]
        public void Create_StaleSuppliedList_LiveListChangesBetweenTheCalls_UsesTheLiveListForTheGate()
        {
            // The first get_folders call (the caller's list) says classic. The gate call says the root is NSF.
            var s = new Scenario
            {
                Listing = i => i == 0 ? ClassicTree : new object[] { GcmRoot(SharedUid), RealSub(SubUid, SharedUid, gcm: true) },
                GetSecretBody = NsfPerGetSecret(SharedUid),
            };
            var run = Execute(s, async (o, r) =>
            {
                var list = await SecretsManagerClient.GetFolders(o);
                r.Paths.Clear();
                await SecretsManagerClient.CreateFolder(o, new CreateOptions(SharedUid, SubUid), "child", list);
            });
            AssertRefused(run, CreateMsg(SharedUid), new[] { "get_folders", "get_secret" });
        }

        [Test]
        public void Create_ConflictedMiddleFolder_RefusedWithoutGetSecret()
        {
            var s = new Scenario { Listing = _ => new object[] { ClassicRoot(SharedUid), ClassicRoot(OtherUid), Sub(MidUid, OtherUid), Sub(MidUid, SharedUid), Sub(SubUid, MidUid) } };
            var run = Create(s, new CreateOptions(SharedUid, SubUid), new[] { ListedRoot(SharedUid) });
            AssertRefused(run, CreateMsg(SubUid), new[] { "get_folders" });
        }

        [Test]
        public void Create_UnderAFolderTwoLevelsBelowAClassicRoot_Sends()
        {
            var s = new Scenario { Listing = _ => new object[] { ClassicRoot(SharedUid), Sub(SubUid, SharedUid), Sub(DeepUid, SubUid) } };
            var run = Create(s, new CreateOptions(SharedUid, DeepUid), new[] { ListedRoot(SharedUid) });
            AssertSent(run, new[] { "get_folders", "create_folder" });
            Assert.That(run.Written["parentUid"], Is.EqualTo(DeepUid));
        }

        [Test]
        public void Create_UnrelatedIsDriveFolderInTheSuppliedList_StillSends()
        {
            var nsf = new KeeperFolder(RootKey, RootUid, null, "Root", true, NameJson("Root"), isDrive: true);
            var run = Create(new Scenario(), new CreateOptions(SharedUid, SubUid), new[] { ListedRoot(SharedUid), ListedSub(SubUid, SharedUid), nsf });
            AssertSent(run, new[] { "get_folders", "create_folder" });
        }
    }
}
