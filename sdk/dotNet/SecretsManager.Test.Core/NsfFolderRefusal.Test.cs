using NUnit.Framework;
using System;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    public class NsfFolderRefusalTests
    {
        private const string FakeToken = "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";
        private const string NsfUid = "nsfUidNsfUid0000000000";
        private const string SubUid = "subUidSubUid000000000";

        private const string CreateRefused = "Unable to create folder - the SDK cannot create a folder in an NSF (Keeper Drive) folder.";
        private const string UpdateRefused = "Unable to update folder - the SDK cannot update an NSF (Keeper Drive) folder.";

        private static KeeperFolder Nsf() => new KeeperFolder(CryptoUtils.GetRandomBytes(32), NsfUid, null, "nsf", useGcm: true, isDrive: true);

        // Runs the call and returns the exception it threw and the number of requests it sent.
        private static (Exception Error, int Requests) Run(Func<SecretsManagerOptions, Task> call)
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, FakeToken, "fake.keepersecurity.com");
            storage.SaveBytes("appKey", new byte[32]);
            var requests = 0;
            QueryFunction query = (url, tk, payload, proxy) =>
            {
                requests++;
                return Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(CryptoUtils.StringToBytes("{}"), tk.Key), false, 200));
            };
            try
            {
                call(new SecretsManagerOptions(storage, query)).GetAwaiter().GetResult();
                return (null, requests);
            }
            catch (Exception ex)
            {
                return (ex, requests);
            }
        }

        [Test]
        public void CreateFolder_InNsfFolder_ThrowsTheRefusalAndSendsNothing()
        {
            var result = Run(o => SecretsManagerClient.CreateFolder(o, new CreateOptions(NsfUid), "child", new[] { Nsf() }));

            Assert.That(result.Error?.Message, Is.EqualTo(CreateRefused));
            Assert.That(result.Requests, Is.EqualTo(0));
        }

        [Test]
        public void CreateFolder_UnderAnUnlistedSubfolderOfAnNsfFolder_ThrowsTheRefusalAndSendsNothing()
        {
            // The list does not hold the parent, so only the check on the shared folder can refuse it.
            var result = Run(o => SecretsManagerClient.CreateFolder(o, new CreateOptions(NsfUid, SubUid), "child", new[] { Nsf() }));

            Assert.That(result.Error?.Message, Is.EqualTo(CreateRefused));
            Assert.That(result.Requests, Is.EqualTo(0));
        }

        [Test]
        public void CreateFolder_WhenOnlyTheSubfolderTargetIsMarkedNsf_ThrowsTheRefusalAndSendsNothing()
        {
            // The shared folder is classic and has a key, so only the check on the target subfolder can refuse it.
            var classic = new KeeperFolder(CryptoUtils.GetRandomBytes(32), "classicUid0000000000", null, "classic");
            var nsfSub = new KeeperFolder(CryptoUtils.GetRandomBytes(32), SubUid, null, "nsfSub", useGcm: true, isDrive: true);

            var result = Run(o => SecretsManagerClient.CreateFolder(o, new CreateOptions("classicUid0000000000", SubUid), "child", new[] { classic, nsfSub }));

            Assert.That(result.Error?.Message, Is.EqualTo(CreateRefused));
            Assert.That(result.Requests, Is.EqualTo(0));
        }

        [Test]
        public void UpdateFolder_OnNsfFolder_ThrowsTheRefusalAndSendsNothing()
        {
            var result = Run(o => SecretsManagerClient.UpdateFolder(o, NsfUid, "renamed", new[] { Nsf() }));

            Assert.That(result.Error?.Message, Is.EqualTo(UpdateRefused));
            Assert.That(result.Requests, Is.EqualTo(0));
        }
    }
}
