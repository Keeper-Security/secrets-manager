using NUnit.Framework;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Linq.Expressions;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace SecretsManager.Test
{
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    // SDK version 17 has GetFolders(options).
    // A program that you build against version 17 calls this exact signature.
    // Some tests here only need to compile. A method group and an expression tree cannot use optional parameters.
    [TestFixture]
    public class OldOverloadTests
    {
        private const string Token = "US:YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c";
        private static readonly byte[] AppKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        private static readonly byte[] FolderKey = Enumerable.Range(51, 32).Select(i => (byte)i).ToArray();

        private static string OldOverloadFoldersJson() =>
            "\"folders\":[{\"folderUid\":\"OLDOVERLOADFOLDER0001\",\"folderKey\":\""
            + CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(FolderKey, AppKey))
            + "\",\"data\":\""
            + CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(Encoding.UTF8.GetBytes("{\"name\":\"Old Folder\"}"), FolderKey, true))
            + "\"}]";

        private class OldOverloadRun
        {
            public List<KeeperFolder[]> Results = new List<KeeperFolder[]>();
            public List<string> Requests = new List<string>();
        }

        // Runs each call on one storage. The reply to get_folders lists one folder. Any other request gets an empty folder list.
        // With firstBind the first get_folders reply also binds the application, as the server does on the first call.
        private static async Task<OldOverloadRun> OldOverloadRunCalls(bool firstBind, params Func<SecretsManagerOptions, Task<KeeperFolder[]>>[] calls)
        {
            SecretsManagerClient.TransmissionKeyStub = null;
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, Token);
            var bindReply = "{" + OldOverloadFoldersJson() + "}";
            if (firstBind)
            {
                bindReply = "{\"encryptedAppKey\":\"" + CryptoUtils.BytesToBase64(CryptoUtils.Encrypt(AppKey, storage.GetBytes("clientKey")))
                    + "\",\"appOwnerPublicKey\":\"owner-public-key\"," + OldOverloadFoldersJson() + "}";
            }
            else
            {
                storage.SaveBytes("appKey", AppKey);
            }

            var run = new OldOverloadRun();
            var first = true;
            QueryFunction query = (url, tk, payload, proxy) =>
            {
                var path = url.Substring(url.LastIndexOf('/') + 1);
                var names = JsonDocument.Parse(CryptoUtils.Decrypt(payload.Payload, tk.Key)).RootElement
                    .EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal);
                run.Requests.Add(path + ":" + string.Join(",", names));
                var reply = "{\"folders\":[]}";
                if (path == "get_folders")
                {
                    reply = first ? bindReply : "{" + OldOverloadFoldersJson() + "}";
                    first = false;
                }
                return Task.FromResult(new KeeperHttpResponse(CryptoUtils.Encrypt(Encoding.UTF8.GetBytes(reply), tk.Key), false, 200));
            };

            var options = new SecretsManagerOptions(storage, query);
            foreach (var call in calls)
            {
                run.Results.Add(await call(options));
            }

            return run;
        }

        private static string[] OldOverloadDescribe(KeeperFolder[] folders) => folders
            .Select(f => string.Join("|", f.FolderUid, f.ParentUid, f.Name, f.UseGcm, f.IsDrive,
                CryptoUtils.BytesToBase64(f.FolderKey), f.Data == null ? "no data" : CryptoUtils.BytesToBase64(f.Data)))
            .ToArray();

        // --- the GetFolders overloads exist ---

        [Test]
        public void OldOverload_GetFolders_OneArgument_HasTheSignatureOfVersion17()
        {
            var method = typeof(SecretsManagerClient).GetMethod("GetFolders",
                BindingFlags.Public | BindingFlags.Static, null, new[] { typeof(SecretsManagerOptions) }, null);

            Assert.That(method, Is.Not.Null);
            Assert.That(method.ReturnType, Is.EqualTo(typeof(Task<KeeperFolder[]>)));
        }

        [Test]
        public void OldOverload_GetFolders_TwoArguments_KeepsTheOptionalParameter()
        {
            var method = typeof(SecretsManagerClient).GetMethod("GetFolders",
                BindingFlags.Public | BindingFlags.Static, null, new[] { typeof(SecretsManagerOptions), typeof(bool) }, null);

            Assert.That(method, Is.Not.Null);
            Assert.That(method.GetParameters()[1].Name, Is.EqualTo("includeNsf"));
            Assert.That(method.GetParameters()[1].IsOptional, Is.True);
            Assert.That(method.GetParameters()[1].DefaultValue, Is.EqualTo(false));
        }

        // --- source forms that the optional parameters alone do not allow ---

        [Test]
        public void OldOverload_MethodGroup_ConvertsToTheDelegateOfEachOverload()
        {
            Func<SecretsManagerOptions, Task<KeeperFolder[]>> oneArgument = SecretsManagerClient.GetFolders;
            Func<SecretsManagerOptions, bool, Task<KeeperFolder[]>> twoArguments = SecretsManagerClient.GetFolders;

            Assert.That(oneArgument.Method.GetParameters().Length, Is.EqualTo(1));
            Assert.That(twoArguments.Method.GetParameters().Length, Is.EqualTo(2));
        }

        [Test]
        public void OldOverload_ExpressionTree_GetFoldersWithOneArgument_BindsToTheOneArgumentMethod()
        {
            Expression<Func<SecretsManagerOptions, Task<KeeperFolder[]>>> tree = o => SecretsManagerClient.GetFolders(o);

            var call = (MethodCallExpression)tree.Body;
            Assert.That(call.Method.GetParameters().Length, Is.EqualTo(1));
            Assert.That(call.Arguments, Has.Count.EqualTo(1));
        }

        [Test]
        public void OldOverload_ExpressionTree_GetFoldersWithTwoArguments_BindsToTheTwoArgumentMethod()
        {
            Expression<Func<SecretsManagerOptions, Task<KeeperFolder[]>>> tree = o => SecretsManagerClient.GetFolders(o, true);

            var call = (MethodCallExpression)tree.Body;
            Assert.That(call.Method.GetParameters().Length, Is.EqualTo(2));
            Assert.That(call.Arguments, Has.Count.EqualTo(2));
        }

        // Each call form must bind to one overload. A form that binds to two overloads does not compile (error CS0121).
        [Test]
        public async Task OldOverload_EveryGetFoldersCallForm_BindsToOneOverload()
        {
            var run = await OldOverloadRunCalls(false,
                o => SecretsManagerClient.GetFolders(o),
                o => SecretsManagerClient.GetFolders(options: o),
                o => SecretsManagerClient.GetFolders(o, false),
                o => SecretsManagerClient.GetFolders(o, includeNsf: false),
                o => SecretsManagerClient.GetFolders(includeNsf: false, options: o),
                o => SecretsManagerClient.GetFolders(o, true),
                o => SecretsManagerClient.GetFolders(o, includeNsf: true),
                o => SecretsManagerClient.GetFolders(includeNsf: true, options: o));

            Assert.That(run.Results, Has.Count.EqualTo(8));
            Assert.That(run.Results.All(r => r.Length == 1 && r[0].Name == "Old Folder"), Is.True);
        }

        // --- behavior ---

        [TestCase(false)]
        [TestCase(true)]
        public async Task OldOverload_GetFolders_OneArgument_SendsTheSameRequestsAndReturnsTheSameFoldersAsIncludeNsfFalse(bool firstBind)
        {
            var oneArgument = await OldOverloadRunCalls(firstBind, o => SecretsManagerClient.GetFolders(o));
            var twoArguments = await OldOverloadRunCalls(firstBind, o => SecretsManagerClient.GetFolders(o, false));

            Assert.That(OldOverloadDescribe(oneArgument.Results[0]), Is.EqualTo(OldOverloadDescribe(twoArguments.Results[0])));
            Assert.That(oneArgument.Requests, Is.EqualTo(twoArguments.Requests));
            Assert.That(oneArgument.Results[0].Select(f => f.Name), Is.EqualTo(new[] { "Old Folder" }));
            Assert.That(oneArgument.Results[0].Any(f => f.IsDrive), Is.False);
            Assert.That(oneArgument.Requests.All(r => r.StartsWith("get_folders:")), Is.True, "no get_secret request");
            if (firstBind)
            {
                Assert.That(oneArgument.Requests, Has.Count.EqualTo(2), "the bind call plus one follow-up");
                Assert.That(oneArgument.Requests[0], Does.Contain("publicKey"));
                Assert.That(oneArgument.Requests[1], Does.Not.Contain("publicKey"));
            }
            else
            {
                Assert.That(oneArgument.Requests, Has.Count.EqualTo(1));
            }
        }

        [Test]
        public void OldOverload_GetFolders_OneArgument_ReturnsAFaultedTaskForNullOptions()
        {
            Task<KeeperFolder[]> task = null;

            Assert.DoesNotThrow(() => task = SecretsManagerClient.GetFolders(null));
            Assert.That(task, Is.Not.Null);
            Assert.CatchAsync(async () => await task);
        }
    }
}
