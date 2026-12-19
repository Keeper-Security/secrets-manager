using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace SecretsManager
{
    using GetRandomBytesFunction = Func<int, byte[]>;
    using QueryFunction = Func<string, TransmissionKey, EncryptedPayload, string, Task<KeeperHttpResponse>>;

    public interface IKeyValueStorage
    {
        string GetString(string key);
        byte[] GetBytes(string key);
        void SaveString(string key, string value);
        void SaveBytes(string key, byte[] value);
        void Delete(string key);
    }

    public class SecretsManagerOptions
    {
        public bool AllowUnverifiedCertificate { get; }
        public IKeyValueStorage Storage { get; }
        public QueryFunction QueryFunction { get; }
        public string ProxyUrl { get; }

        // Replaces the wait between throttle retries. The function receives the wait in
        // milliseconds. The default is Task.Delay. Tests use it to skip the wait. An application can
        // use it to end a wait early. An exception that the function throws reaches the caller.
        // One case differs. A call that binds the client for the first time sends a second request.
        // The SDK only logs an error from that request.
        public Func<int, Task> ThrottleSleep { get; }

        /// <summary>
        /// The OIDC token for a federated configuration (authType "oauth"). Use it for a token that
        /// outlives the options. For a short-lived or rotated token use <see cref="OidcTokenFunction"/>
        /// or the KSM_OIDC_TOKEN_FILE environment variable. A signed configuration ignores it.
        /// </summary>
        public string OidcToken { get; set; }

        /// <summary>
        /// Returns the OIDC token for a federated configuration (authType "oauth"). The SDK calls it once
        /// for every request attempt, including throttle and key-rotation retries, so it can return a
        /// fresh token each time. A signed configuration ignores it. Set <see cref="OidcToken"/> or this
        /// function, not both. When neither is set, the SDK reads the file named by KSM_OIDC_TOKEN_FILE
        /// before every request, then falls back to KSM_OIDC_TOKEN.
        /// </summary>
        public Func<Task<string>> OidcTokenFunction { get; set; }

        public SecretsManagerOptions(IKeyValueStorage storage, QueryFunction queryFunction = null, bool allowUnverifiedCertificate = false, string proxyUrl = null)
            : this(storage, queryFunction, allowUnverifiedCertificate, proxyUrl, null)
        {
        }

        // Keep the constructor above as it was in earlier SDK versions. Code compiled against
        // those versions needs that exact signature. This overload adds the throttle sleep.
        public SecretsManagerOptions(IKeyValueStorage storage, QueryFunction queryFunction, bool allowUnverifiedCertificate, string proxyUrl, Func<int, Task> throttleSleep)
        {
            Storage = storage;
            QueryFunction = queryFunction;
            AllowUnverifiedCertificate = allowUnverifiedCertificate;
            ProxyUrl = proxyUrl;
            ThrottleSleep = throttleSleep;
        }
    }

    public class QueryOptions
    {
        public string[] RecordsFilter { get; }
        public string[] FoldersFilter { get; }
        public bool? RequestLinks { get; }

        public QueryOptions(string[] recordsFilter = null, string[] foldersFilter = null, bool? requestLinks = null)
        {
            RecordsFilter = recordsFilter;
            FoldersFilter = foldersFilter;
            RequestLinks = requestLinks;
        }
    }

    public class CreateOptions
    {
        public string FolderUid { get; }
        public string SubFolderUid { get; }

        public CreateOptions(string folderUid, string subFolderUid = null)
        {
            FolderUid = folderUid;
            SubFolderUid = subFolderUid;
        }
    }

    public class TransmissionKey
    {
        public int PublicKeyId { get; }
        public byte[] Key { get; set; }
        public byte[] EncryptedKey { get; }

        public TransmissionKey(int publicKeyId, byte[] key, byte[] encryptedKey)
        {
            PublicKeyId = publicKeyId;
            Key = key;
            EncryptedKey = encryptedKey;
        }
    }

    public class KeeperHttpResponse
    {
        public byte[] Data { get; }
        public bool IsError { get; }
        public int StatusCode { get; }

        // Keep this constructor as it was in earlier SDK versions. Code compiled against those
        // versions needs that exact signature. The status code is 0 when the caller reports none.
        public KeeperHttpResponse(byte[] data, bool isError) : this(data, isError, 0)
        {
        }

        public KeeperHttpResponse(byte[] data, bool isError, int statusCode)
        {
            Data = data;
            IsError = isError;
            StatusCode = statusCode;
        }
    }

    /// <summary>
    /// The SDK throws this exception when the backend still throttles a request after the last
    /// retry. A throttled request is an HTTP 429 or HTTP 403 response with the body
    /// {"error":"throttled"}. The SDK has no public base exception, so this class extends
    /// <see cref="Exception"/>. The message states the retry count. It never includes the server
    /// response.
    /// </summary>
    public class KeeperThrottleException : Exception
    {
        public KeeperThrottleException(string message) : base(message) { }
    }

    internal class FolderParentCycleException : Exception
    {
        public FolderParentCycleException(string folderUid)
            : base($"Folder parent chain has a cycle that closes at {folderUid}")
        {
        }
    }

    public class EncryptedPayload
    {
        public byte[] Payload { get; }
        public byte[] Signature { get; }

        /// <summary>
        /// The value of the Authorization header when it is not a signature. A federated (OIDC) request
        /// sets it to "EncryptedBearer &lt;base64&gt;" and has no <see cref="Signature"/>. It is null for a
        /// signed request. A custom query function must send this header when it is set.
        /// </summary>
        public string Authorization { get; }

        public EncryptedPayload(byte[] payload, byte[] signature) : this(payload, signature, null)
        {
        }

        public EncryptedPayload(byte[] payload, byte[] signature, string authorization)
        {
            Payload = payload;
            Signature = signature;
            Authorization = authorization;
        }
    }

    internal class KeeperError
    {
        public int key_id { get; set; }
        public string error { get; set; }
    }

    internal class GetPayload
    {
        public string clientVersion { get; }
        public string clientId { get; }
        public string publicKey { get; }
        public string[] requestedRecords { get; }
        public string[] requestedFolders { get; }
        public bool? requestLinks { get; }

        public GetPayload(string clientVersion, string clientId, string publicKey, string[] requestedRecords, string[] requestedFolders, bool? requestLinks = null)
        {
            this.clientVersion = clientVersion;
            this.clientId = clientId;
            this.publicKey = publicKey;
            this.requestedRecords = requestedRecords;
            this.requestedFolders = requestedFolders;
            this.requestLinks = requestLinks;
        }
    }

    public class UpdateOptions
    {
        public UpdateTransactionType? TransactionType { get; }
        public List<string> LinksToRemove { get; }
        public UpdateOptions(UpdateTransactionType? transactionType = null, List<string> linksToRemove = null)
        {
            this.TransactionType = transactionType;
            this.LinksToRemove = linksToRemove;
        }
    }
    public enum UpdateTransactionType {
        General,
        Rotation
    }

    internal class UpdatePayload
    {
        public string clientVersion { get; }
        public string clientId { get; }
        public string recordUid { get; }
        public string data { get; }
        public long revision { get; }
        public string transactionType { get; }
        public string[] links2Remove { get; }

        public UpdatePayload(string clientVersion, string clientId, string recordUid, string data, long revision, UpdateTransactionType? transactionType = null, string[] links2Remove = null)
        {
            this.clientVersion = clientVersion;
            this.clientId = clientId;
            this.recordUid = recordUid;
            this.data = data;
            this.revision = revision;
            if (transactionType.HasValue)
                this.transactionType = transactionType.Value.ToString().ToLower();
            if ((links2Remove?.Length ?? 0) > 0)
                this.links2Remove = links2Remove;
        }
    }

    internal class CompleteTransactionPayload
    {
        public string clientVersion { get; }
        public string clientId { get; }
        public string recordUid { get; }

        public CompleteTransactionPayload(string clientVersion, string clientId, string recordUid)
        {
            this.clientVersion = clientVersion;
            this.clientId = clientId;
            this.recordUid = recordUid;
        }
    }

    internal class DeletePayload
    {
        public string clientVersion { get; }
        public string clientId { get; }
        public string[] recordUids { get; }

        public DeletePayload(string clientVersion, string clientId, string[] recordUids)
        {
            this.clientVersion = clientVersion;
            this.clientId = clientId;
            this.recordUids = recordUids;
        }
    }

    internal class DeleteFolderPayload
    {
        public string clientVersion { get; }
        public string clientId { get; }
        public string[] folderUids { get; }
        public bool forceDeletion { get; }

        public DeleteFolderPayload(string clientVersion, string clientId, string[] folderUids, bool forceDeletion)
        {
            this.clientVersion = clientVersion;
            this.clientId = clientId;
            this.folderUids = folderUids;
            this.forceDeletion = forceDeletion;
        }
    }

    internal class DeleteSecretResponseRecord
    {
        public string recordUid { get; set; }
        public string responseCode { get; set; }
        public string errorMessage { get; set; }
        public string folderUid { get; set; }
    }

    internal class DeleteSecretResponse
    {
        public DeleteSecretResponseRecord[] records { get; set; }
    }

    internal class DeleteFolderResponseRecord
    {
        public string folderUid { get; set; }
        public string responseCode { get; set; }
        public string errorMessage { get; set; }
    }

    internal class DeleteFolderResponseBody
    {
        public DeleteFolderResponseRecord[] folders { get; set; }
    }

    public class DeleteSecretResult
    {
        public string RecordUid { get; }
        public string ResponseCode { get; }
        public string ErrorMessage { get; }
        // The folder that holds this copy of the record. A record that more than one folder holds gets one
        // item for each folder, and this is how the items differ. Null when the server names no folder.
        public string FolderUid { get; }

        public DeleteSecretResult(string recordUid, string responseCode, string errorMessage, string folderUid = null)
        {
            RecordUid = recordUid;
            ResponseCode = responseCode;
            ErrorMessage = errorMessage;
            FolderUid = folderUid;
        }
    }

    public class DeleteFolderResult
    {
        public string FolderUid { get; }
        public string ResponseCode { get; }
        public string ErrorMessage { get; }

        public DeleteFolderResult(string folderUid, string responseCode, string errorMessage)
        {
            FolderUid = folderUid;
            ResponseCode = responseCode;
            ErrorMessage = errorMessage;
        }
    }

    internal class CreatePayload
    {
        public string clientVersion { get; }
        public string clientId { get; }
        public string recordUid { get; }
        public string recordKey { get; }
        public string folderUid { get; }
        public string folderKey { get; }
        public string data { get; }
        public string subFolderUid { get; }

        public CreatePayload(string clientVersion, string clientId, string recordUid, string recordKey, string folderUid, string folderKey, string data, string subFolderUid)
        {
            this.clientVersion = clientVersion;
            this.clientId = clientId;
            this.recordUid = recordUid;
            this.recordKey = recordKey;
            this.folderUid = folderUid;
            this.folderKey = folderKey;
            this.data = data;
            this.subFolderUid = subFolderUid;
        }
    }

    internal class CreateFolderPayload
    {
        public string clientVersion { get; }
        public string clientId { get; }
        public string folderUid { get; }
        public string sharedFolderUid { get; }
        public string sharedFolderKey { get; }
        public string data { get; }
        public string parentUid { get; }

        public CreateFolderPayload(string clientVersion, string clientId, string folderUid, string sharedFolderUid, string sharedFolderKey, string data, string parentUid)
        {
            this.clientVersion = clientVersion;
            this.clientId = clientId;
            this.folderUid = folderUid;
            this.sharedFolderUid = sharedFolderUid;
            this.sharedFolderKey = sharedFolderKey;
            this.data = data;
            this.parentUid = parentUid;
        }
    }

    internal class UpdateFolderPayload
    {
        public string clientVersion { get; }
        public string clientId { get; }
        public string folderUid { get; }
        public string data { get; }

        public UpdateFolderPayload(string clientVersion, string clientId, string folderUid, string data)
        {
            this.clientVersion = clientVersion;
            this.clientId = clientId;
            this.folderUid = folderUid;
            this.data = data;
        }
    }

    internal class FileUploadPayload
    {
        public string clientVersion { get; }
        public string clientId { get; }
        public string fileRecordUid { get; }
        public string fileRecordKey { get; }
        public string fileRecordData { get; }
        public string ownerRecordUid { get; }
        public string ownerRecordData { get; }
        public long ownerRecordRevision { get; }
        public string linkKey { get; }
        public int fileSize { get; }

        public FileUploadPayload(string clientVersion, string clientId,
            string fileRecordUid, string fileRecordKey, string fileRecordData,
            string ownerRecordUid, string ownerRecordData, long ownerRecordRevision,
            string linkKey, int fileSize)
        {
            this.clientVersion = clientVersion;
            this.clientId = clientId;
            this.fileRecordUid = fileRecordUid;
            this.fileRecordKey = fileRecordKey;
            this.fileRecordData = fileRecordData;
            this.ownerRecordUid = ownerRecordUid;
            this.ownerRecordData = ownerRecordData;
            this.ownerRecordRevision = ownerRecordRevision;
            this.linkKey = linkKey;
            this.fileSize = fileSize;
        }
    }

    public class SecretsManagerResponse
    {
        public string appData { get; set; }
        public string encryptedAppKey { get; set; }
        public string appOwnerPublicKey { get; set; }
        public SecretsManagerResponseFolder[] folders { get; set; }
        public SecretsManagerResponseRecord[] records { get; set; }
        public long expiresOn { get; set; }
        public string[] warnings { get; set; }
    }

    public class SecretsManagerAddFileResponse
    {
        public string url { get; set; }
        public string parameters { get; set; }
        public int successStatusCode { get; set; }
    }

    public class SecretsManagerResponseFolder
    {
        public string folderUid { get; set; }
        public string folderKey { get; set; }
        public string data { get; set; }
        public string parent { get; set; }
        public SecretsManagerResponseRecord[] records { get; set; }
    }

    public class KeeperRecordLink
    {
        public string recordUid { get; }
        public string data { get; }
        public string path { get; }

        public KeeperRecordLink(string recordUid, string data = null, string path = null)
        {
            this.recordUid = recordUid;
            this.data = data;
            this.path = path;
        }
    }

    public class SecretsManagerResponseRecord
    {
        public string recordUid { get; set; }
        public string recordKey { get; set; }
        public string data { get; set; }
        public long revision { get; set; }
        public bool isEditable { get; set; }
        public SecretsManagerResponseFile[] files { get; set; }
        public string innerFolderUid { get; set; }
        public KeeperRecordLink[] links { get; set; }
    }

    public class SecretsManagerResponseFile
    {
        public string fileUid { get; set; }
        public string fileKey { get; set; }
        public string data { get; set; }
        public string url { get; set; }
        public string thumbnailUrl { get; set; }
    }

    public class KeeperSecrets
    {
        public AppData AppData { get; }
        public DateTimeOffset? ExpiresOn { get; }
        public KeeperRecord[] Records { get; }
        public string[] Warnings { get; set; }
        // The NSF (Keeper Drive) folders that the response lists. GetFolders(options, true) reads them.
        internal KeeperFolder[] DriveFolders { get; set; } = Array.Empty<KeeperFolder>();

        public KeeperSecrets(AppData appData, DateTimeOffset? expiresOn, KeeperRecord[] records)
        {
            AppData = appData;
            ExpiresOn = expiresOn;
            Records = records;
        }
    }

    public class AppData
    {
        public string title { get; set; }
        public string type { get; set; }
    }

    public class KeeperRecord
    {
        public KeeperRecord(byte[] recordKey, string recordUid, string folderUid, byte[] folderKey, string innerFolderUid, KeeperRecordData data, long revision, KeeperFile[] files, KeeperRecordLink[] links)
        {
            RecordKey = recordKey;
            RecordUid = recordUid;
            FolderUid = folderUid;
            FolderKey = folderKey;
            InnerFolderUid = innerFolderUid;
            Data = data;
            Revision = revision;
            Files = files;
            Links = links ?? new KeeperRecordLink[0];
        }

        public byte[] RecordKey { get; }
        public string RecordUid { get; }
        public string FolderUid { get; }
        public byte[] FolderKey { get; }
        public string InnerFolderUid { get; }
        public KeeperRecordData Data { get; }
        public long Revision { get; }
        public KeeperFile[] Files { get; }
        public KeeperRecordLink[] Links { get; }
        // True when an NSF (Keeper Drive) folder holds the record. It is not a cipher signal.
        public bool IsDrive { get; internal set; }

        public object FieldValue(string fieldType)
        {
            var field = Data.fields.Concat(Data.custom).FirstOrDefault(x => x.type == fieldType);
            if (field?.value == null || field.value.Length == 0)
                return null;
            return field.value[0];
        }

        public void UpdateFieldValue(string fieldType, object value)
        {
            var field = Data.fields.Concat(Data.custom).FirstOrDefault(x => x.type == fieldType);
            if (field == null)
                return;
            if (field.value == null || field.value.Length == 0)
                field.value = new object[] { value };
            else
                field.value[0] = value;
        }

        public bool AddCustomField(object field)
        {
            if (field == null) return false;
            if (!KeeperField.IsFieldClass(field))
            {
                Console.Error.WriteLine($"AddCustomField: Field '{field.GetType().Name}' is of unknown field class - skipped.");
                return false;
            }

            var json = JsonUtils.SerializeJson(field);
            var krf = JsonUtils.ParseJson<KeeperRecordField>(json);
            Data.custom = Data.custom.Concat(new KeeperRecordField[] { krf }).ToArray();

            return true;
        }

        public KeeperFile GetFileByName(string fileName)
        {
            return Files.FirstOrDefault(x => x.Data.name == fileName);
        }

        /**
         * Return file by title
         */
        public KeeperFile GetFileByTitle(string fileTitle)
        {
            return Files.FirstOrDefault(f => f.Data.title == fileTitle);
        }

        public KeeperFile GetFileByUid(string fileUid)
        {
            return Files.FirstOrDefault(x => x.FileUid == fileUid);
        }
    }

    internal class KeeperRecordComparer : IEqualityComparer<KeeperRecord>
    {
        public bool Equals(KeeperRecord x, KeeperRecord y)
        {
            return x.RecordUid == y.RecordUid;
        }

        public int GetHashCode(KeeperRecord obj)
        {
            return obj.RecordUid?.GetHashCode() ?? 0;
        }
    }

    public class KeeperFolder
    {
        public KeeperFolder(byte[] folderKey, string folderUid, string parentUid, string name, bool useGcm = false, byte[] data = null, bool isDrive = false)
        {
            FolderKey = folderKey;
            FolderUid = folderUid;
            ParentUid = parentUid;
            Name = name;
            UseGcm = useGcm;
            Data = data;
            IsDrive = isDrive;
        }

        public byte[] FolderKey { get; }
        public string FolderUid { get; }
        public string ParentUid { get; }
        public string Name { get; }
        public bool UseGcm { get; }
        // The complete decrypted folder JSON. UpdateFolder edits only its name, so the other fields (for
        // example the color) survive a rename. Null when the object was built without it.
        public byte[] Data { get; }
        // True for an NSF (Keeper Drive) folder. UseGcm is a cipher flag and says nothing about NSF.
        public bool IsDrive { get; }
    }

    public class KeeperFolderName
    {
        public string name { get; set; }
    }

    public class KeeperFile
    {
        public KeeperFile(byte[] fileKey, string fileUid, KeeperFileData data, string url, string thumbnailUrl)
        {
            FileKey = fileKey;
            FileUid = fileUid;
            Data = data;
            Url = url;
            ThumbnailUrl = thumbnailUrl;
        }

        public byte[] FileKey { get; }
        public string FileUid { get; }
        public KeeperFileData Data { get; }
        public string Url { get; set; }
        public string ThumbnailUrl { get; }
    }

    public class KeeperFileUpload
    {
        public string Name { get; }
        public string Title { get; }
        public string Type { get; }
        public byte[] Data { get; }

        public KeeperFileUpload(string name, string title, string type, byte[] data)
        {
            Name = name;
            Title = title;
            Type = type;
            Data = data;
        }
    }

    public static class SecretsManagerClient
    {
        private const string KeyHostname = "hostname"; // base url for the Secrets Manager service
        private const string KeyServerPubicKeyId = "serverPublicKeyId";
        private const string KeyClientId = "clientId";
        private const string KeyClientKey = "clientKey"; // The key that is used to identify the client before public key
        private const string KeyAppKey = "appKey"; // The application key with which all secrets are encrypted
        private const string KeyOwnerPublicKey = "appOwnerPublicKey"; // The application owner public key, to create records
        private const string KeyPrivateKey = "privateKey"; // The client's private key

        // The SDK retries a throttled request: HTTP 429 (or HTTP 403) with the body {"error":"throttled"}.
        // The backend counts requests in a 10 s window. The counter clears after 10 s without a request.
        //
        // Total wait for one call, without the request time:
        // - Default waits: 341 s to just under 426.25 s.
        // - Server retry_after at the cap: 880 s to just under 1100 s.
        // No deadline bounds the total time of a call.
        private const int MaxThrottleRetries = 5;
        private const int BaseThrottleDelaySec = 11; // 1 s safety margin over the backend's 10 s window
        private const int MaxThrottleDelaySec = 176; // cap on a server retry_after (BaseThrottleDelaySec * 2^4)
        private const double MaxThrottleJitter = 0.25; // jitter is 0 to +25% of the wait
        private const int MaxFollowUpWaitSec = 30; // the follow-up request after a first bind waits this long in total

        // One request follows the server's "use a different public key" reply at most this many times. A
        // rotation needs one retry. The cap stops a configuration that cannot keep the new id from looping.
        private const int MaxKeyRotationRetries = 3;
        private const int DefaultServerKeyId = 10;
        private static readonly object ThrottleRngLock = new object();
        internal static Random ThrottleRng = new Random(); // unit tests can replace it

        // Jitter multiplier in [0, MaxThrottleJitter). It is one-sided, so a wait is never shorter
        // than its base. A retry inside the 10 s window gets a throttle response again. Unit tests
        // can replace this function.
        internal static Func<double> ThrottleJitter = () =>
        {
            // Random is not thread safe. Each draw holds the lock.
            lock (ThrottleRngLock)
            {
                return ThrottleRng.NextDouble() * MaxThrottleJitter;
            }
        };

        private const string ClientIdHashTag = "KEEPER_SECRETS_MANAGER_CLIENT_ID"; // Tag for hashing the client key to client id

        public static void InitializeStorage(IKeyValueStorage storage, string oneTimeToken, string hostName = null)
        {
            // A federated configuration has no one-time token. Refuse it before anything is written.
            Oidc.RefuseOneTimeToken(storage);
            var tokenParts = oneTimeToken.Split(':');
            string host;
            string clientKey;
            if (tokenParts.Length == 1)
            {
                host = hostName ?? throw new Exception($"The hostname must be present in the token or as a parameter");
                clientKey = oneTimeToken;
            }
            else
            {
                host = tokenParts[0].ToUpper() switch
                {
                    "US" => "keepersecurity.com",
                    "EU" => "keepersecurity.eu",
                    "AU" => "keepersecurity.com.au",
                    "GOV" => "govcloud.keepersecurity.us",
                    "JP" => "keepersecurity.jp",
                    "CA" => "keepersecurity.ca",
                    _ => tokenParts[0]
                };
                clientKey = tokenParts[1];
            }

            var clientKeyBytes = CryptoUtils.WebSafe64ToBytes(clientKey);
            var clientKeyHash = CryptoUtils.Hash(clientKeyBytes, ClientIdHashTag);
            var clientId = CryptoUtils.BytesToBase64(clientKeyHash);
            var existingClientId = storage.GetString(KeyClientId);
            if (existingClientId != null)
            {
                if (existingClientId == clientId)
                {
                    return; // the storage is already initialized
                }

                throw new Exception($"The storage is already initialized with a different client Id ({existingClientId})");
            }

            storage.SaveString(KeyHostname, host);
            storage.SaveString(KeyClientId, clientId);
            storage.SaveBytes(KeyClientKey, clientKeyBytes);
            storage.SaveBytes(KeyPrivateKey, CryptoUtils.GenerateKeyPair());
        }

        public static async Task<KeeperSecrets> GetSecrets(SecretsManagerOptions options, string[] recordsFilter = null)
        {
            return await GetSecrets2(options, new QueryOptions(recordsFilter));
       }

        public static async Task<KeeperSecrets> GetSecrets2(SecretsManagerOptions options, QueryOptions queryOptions = null)
        {
            var (keeperSecrets, justBound) = await FetchAndDecryptSecrets(options, queryOptions);
            if (justBound)
            {
                try
                {
                    // The total wait of a throttled follow-up has a limit.
                    await FetchAndDecryptSecrets(WithFollowUpWaitCap(options), queryOptions);
                }
                catch (Exception e)
                {
                    Console.Error.WriteLine($"Fetch after binding failed: {e.GetType().Name}");
                }
            }

            return keeperSecrets;
        }

        // get_folders cannot tell an NSF (Keeper Drive) folder from a classic one, so the default result marks
        // no folder as NSF. With includeNsf the SDK also sends one unfiltered get_secret request and adds the
        // NSF folders it lists: each is shared directly to the application, holds at least one record, and
        // has no parent. That request downloads every record the application can access.
        public static async Task<KeeperFolder[]> GetFolders(SecretsManagerOptions options, bool includeNsf = false)
        {
            var (folders, justBound) = await FetchAndDecryptFolders(options);
            if (justBound)
            {
                // The second request, now without the public key, finishes the binding on the server, as in
                // GetSecrets2. Without it a write right after a first GetFolders call can fail. The first
                // reply already holds the folders, so a failed follow-up must not fail the call. Only the
                // exception type is logged: a server error body can echo request data.
                try
                {
                    // The total wait of a throttled follow-up has a limit.
                    await FetchAndDecryptFolders(WithFollowUpWaitCap(options));
                }
                catch (Exception e)
                {
                    Console.Error.WriteLine($"GetFolders follow-up request after binding failed: {e.GetType().Name}");
                }
            }

            if (!includeNsf)
            {
                return folders;
            }

            var driveFolders = (await GetSecrets(options)).DriveFolders;
            var driveUids = new HashSet<string>(driveFolders.Select(x => x.FolderUid));
            // Only the get_secret copy has IsDrive, so it replaces a copy that get_folders listed.
            return folders.Where(x => !driveUids.Contains(x.FolderUid)).Concat(driveFolders).ToArray();
        }

        // Keep this method as it was in SDK version 17. A program that you build against
        // version 17 calls this exact signature. It does the same as GetFolders(options, false).
        public static Task<KeeperFolder[]> GetFolders(SecretsManagerOptions options)
        {
            return GetFolders(options, false);
        }

        /// <summary>
        /// TryGetNotationResults returns a string list with all values specified by the notation or empty list on error.
        /// It simply logs any errors and continue returning an empty string list on error.
        /// </summary>
        /// <param name="options"></param>
        /// <param name="notation"></param>
        /// <returns></returns>
        public static async Task<List<string>> TryGetNotationResults(SecretsManagerOptions options, string notation)
        {
            try
            {
                return await GetNotationResults(options, notation);
            }
            catch (Exception e)
            {
                Console.Error.WriteLine(e.Message);
            }
            return new List<string> { };
        }

        // Notation:
        // keeper://<uid|title>/<field|custom_field>/<type|label>[INDEX][PROPERTY]
        // keeper://<uid|title>/file/<filename|fileUID>
        // Record title, field label, filename sections need to escape the delimiters /[]\ -> \/ \[ \] \\
        //
        // GetNotationResults returns selection of the value(s) from a single field as a string list.
        // Multiple records or multiple fields found results in error.
        // Use record UID or unique record titles and field labels so that notation finds a single record/field.
        //
        // If field has multiple values use indexes - numeric INDEX specifies the position in the value list
        // and PROPERTY specifies a single JSON object property to extract (see examples below for usage)
        // If no indexes are provided - whole value list is returned (same as [])
        // If PROPERTY is provided then INDEX must be provided too - even if it's empty [] which means all
        //
        // Extracting two or more but not all field values simultaneously is not supported - use multiple notation requests.
        //
        // Files are returned as URL safe base64 encoded string of the binary content
        //
        // Note: Integrations and plugins usually return single string value - result[0] or ""
        //
        // Examples:
        //  RECORD_UID/file/filename.ext             => ["URL Safe Base64 encoded binary content"]
        //  RECORD_UID/field/url                     => ["127.0.0.1", "127.0.0.2"] or [] if empty
        //  RECORD_UID/field/url[]                   => ["127.0.0.1", "127.0.0.2"] or [] if empty
        //  RECORD_UID/field/url[0]                  => ["127.0.0.1"] or error if empty
        //  RECORD_UID/custom_field/name[first]      => Error, numeric index is required to access field property
        //  RECORD_UID/custom_field/name[][last]     => ["Smith", "Johnson"]
        //  RECORD_UID/custom_field/name[0][last]    => ["Smith"]
        //  RECORD_UID/custom_field/phone[0][number] => "555-5555555"
        //  RECORD_UID/custom_field/phone[1][number] => "777-7777777"
        //  RECORD_UID/custom_field/phone[]          => ["{\"number\": \"555-555...\"}", "{\"number\": \"777...\"}"]
        //  RECORD_UID/custom_field/phone[0]         => ["{\"number\": \"555-555...\"}"]

        /// <summary>
        /// GetNotationResults returns a string list with all values specified by the notation or throws an error.
        /// Use <see cref="TryGetNotationResults" /> to just log errors and continue returning an empty string list on error.
        /// </summary>
        /// <param name="options"></param>
        /// <param name="notation"></param>
        /// <returns></returns>
        public static async Task<List<string>> GetNotationResults(SecretsManagerOptions options, string notation)
        {
            var result = new List<string> { };

            var parsedNotation = Notation.ParseNotation(notation); // prefix, record, selector, footer
            if ((parsedNotation?.Count ?? 0) < 3)
                throw new Exception($"Invalid notation {notation}");

            string selector = parsedNotation[2]?.Text?.Item1; // type|title|notes or file|field|custom_field
            if (selector == null)
                throw new Exception($"Invalid notation {notation}");
            string recordToken = parsedNotation[1]?.Text?.Item1; // UID or Title
            if (recordToken == null)
                throw new Exception($"Invalid notation {notation}");

            // to minimize traffic - if it looks like a Record UID try to pull a single record
            var records = new KeeperRecord[] { };
            if (Regex.IsMatch(recordToken, @"^[A-Za-z0-9_-]{22}$"))
            {
                var secrets = await GetSecrets(options, new string[] { recordToken });
                records = secrets?.Records;

                // OK: multiple records matching same UID - shortcuts/linked records
                //if ((records?.Count() ?? 0) > 1)
                //    throw new Exception($"Notation error - found multiple records with same UID '{recordToken}'");
            }

            // If RecordUID is not found - pull all records and search by title
            if ((records?.Count() ?? 0) < 1)
            {
                var secrets = await GetSecrets(options);
                records = (secrets?.Records != null ? secrets.Records.Where(x => recordToken.Equals(x?.Data?.title)).ToArray() : null);
            }

            // remove duplicate UIDs - these can only be shortcuts/linked records both shared to same KSM App
            if ((records?.Count() ?? 0) > 1)
                records = records.Distinct(new KeeperRecordComparer()).ToArray();

            if ((records?.Count() ?? 0) > 1)
                throw new Exception($"Notation error - multiple records match record '{recordToken}'");
            if ((records?.Count() ?? 0) < 1)
                throw new Exception($"Notation error - no records match record '{recordToken}'");

            var record = records[0];
            string parameter = parsedNotation[2]?.Parameter?.Item1;
            string index1 = parsedNotation[2]?.Index1?.Item1;
            string index2 = parsedNotation[2]?.Index2?.Item1;

            switch (selector.ToLower())
            {
                case "type": if (record?.Data?.type != null) result.Add(record.Data.type); break;
                case "title": if (record?.Data?.title != null) result.Add(record.Data.title); break;
                case "notes": if (record?.Data?.notes != null) result.Add(record.Data.notes); break;
                case "file":
                    if (parameter == null)
                        throw new Exception($"Notation error - Missing required parameter: filename or file UID for files in record '{recordToken}'");
                    if ((record?.Files?.Count() ?? 0) < 1)
                        throw new Exception($"Notation error - Record {recordToken} has no file attachments.");
                    var files = record.Files;
                    files = files.Where(x => parameter.Equals(x?.Data?.name) || parameter.Equals(x?.Data?.title) || parameter.Equals(x?.FileUid)).ToArray();
                    // file searches do not use indexes and rely on unique file names or fileUid
                    if ((files?.Length ?? 0) > 1)
                        throw new Exception($"Notation error - Record {recordToken} has multiple files matching the search criteria '{parameter}'");
                    if ((files?.Length ?? 0) < 1)
                        throw new Exception($"Notation error - Record {recordToken} has no files matching the search criteria '{parameter}'");
                    var contents = DownloadFile(files[0]);
                    var text = CryptoUtils.WebSafe64FromBytes(contents);
                    result.Add(text);
                    break;
                case "field":
                case "custom_field":
                    if (parameter == null)
                        throw new Exception($"Notation error - Missing required parameter for the field (type or label): ex. /field/type or /custom_field/MyLabel");

                    var fields = selector.ToLower() switch
                    {
                        "field" => record.Data.fields,
                        "custom_field" => record.Data.custom,
                        _ => throw new Exception($"Notation error - Expected /field or /custom_field but found /{selector}")
                    };

                    var flds = fields.Where(x => parameter.Equals(x?.type) || parameter.Equals(x?.label)).ToList();
                    if ((flds?.Count ?? 0) > 1)
                        throw new Exception($"Notation error - Record {recordToken} has multiple fields matching the search criteria '{parameter}'");
                    if ((flds?.Count ?? 0) < 1)
                        throw new Exception($"Notation error - Record {recordToken} has no fields matching the search criteria '{parameter}'");
                    var field = flds[0];
                    var fieldType = field?.type ?? "";

                    var isValid = int.TryParse(index1, out int idx);
                    if (!isValid) idx = -1; // full value
                    // valid only if [] or missing - ex. /field/phone or /field/phone[]
                    if (idx == -1 && !(string.IsNullOrEmpty(parsedNotation[2]?.Index1?.Item2) || parsedNotation[2]?.Index1?.Item2 == "[]"))
                        throw new Exception($"Notation error - Invalid field index {idx}.");

                    var values = (field?.value != null ? new List<object>(field.value) : new List<object>());
                    if (idx >= values.Count)
                        throw new Exception($"Notation error - Field index out of bounds {idx} >= {values.Count} for field {parameter}.");
                    if (idx >= 0) // single index
                        values = new List<object> { values[idx] };

                    bool fullObjValue = (string.IsNullOrEmpty(parsedNotation[2]?.Index2?.Item2) || parsedNotation[2]?.Index2?.Item2 == "[]") ? true : false;
                    string objPropertyName = parsedNotation[2]?.Index2?.Item1 ?? "";

                    var res = new List<string> { };
                    foreach (var fldValue in values)
                    {
                        // Do not throw here to allow for ex. field/name[][middle] to pull [middle] only where present
                        // NB! Not all properties of a value are always required even when the field is marked as required
                        // ex. On a required `name` field only "first" and "last" properties are required but not "middle"
                        // so missing property in a field value is not always an error
                        if (fldValue == null)
                            Console.Error.WriteLine($"Notation error - Empty field value for field {parameter}."); // throw?

                        if (fullObjValue)
                        {
                            res.Add((fldValue is JsonElement je && je.ValueKind == JsonValueKind.String) ?
                                je.ToString() :
                                CryptoUtils.BytesToString(JsonUtils.SerializeJson(fldValue)));
                        }
                        else if (fldValue != null)
                        {
                            if (fldValue is JsonElement je)
                            {
                                if (je.TryGetProperty(objPropertyName, out JsonElement jvalue))
                                    res.Add(jvalue.ValueKind == JsonValueKind.String ?
                                        jvalue.ToString() :
                                        CryptoUtils.BytesToString(JsonUtils.SerializeJson(jvalue)));
                                else
                                    Console.Error.WriteLine($"Notation error - value object has no property '{objPropertyName}'."); // skip
                            }
                        }
                        else
                            Console.Error.WriteLine($"Notation error - Cannot extract property '{objPropertyName}' from null value.");
                    }
                    if (res.Count != values.Count)
                        Console.Error.WriteLine($"Notation warning - extracted {res.Count} out of {values.Count} values for '{objPropertyName}' property.");
                    if (res.Count > 0)
                        result.AddRange(res);
                    break;
                default: throw new Exception($"Invalid notation {notation}");
            }

            return result;
        }

        public static IEnumerable<KeeperRecord> FindSecretsByTitle(IEnumerable<KeeperRecord> records, string recordTitle)
        {
            return records.Where(r => r.Data.title == recordTitle);
        }
        public static KeeperRecord FindSecretByTitle(IEnumerable<KeeperRecord> records, string recordTitle)
        {
            return records.FirstOrDefault(r => r.Data.title == recordTitle);
        }

        public static async Task<IEnumerable<KeeperRecord>> GetSecretsByTitle(SecretsManagerOptions options, string recordTitle)
        {
            var keeperSecrets = await GetSecrets(options);
            return FindSecretsByTitle(keeperSecrets.Records, recordTitle);
        }

        public static async Task<KeeperRecord> GetSecretByTitle(SecretsManagerOptions options, string recordTitle)
        {
            var keeperSecrets = await GetSecrets(options);
            return FindSecretByTitle(keeperSecrets.Records, recordTitle);
        }

        public static async Task UpdateSecret(SecretsManagerOptions options, KeeperRecord record, UpdateTransactionType? transactionType = null)
        {
            await UpdateSecretWithOptions(options, record, new UpdateOptions(transactionType, null));
        }

        public static async Task UpdateSecretWithOptions(SecretsManagerOptions options, KeeperRecord record, UpdateOptions updateOptions = null)
        {
            var payload = PrepareUpdatePayload(options.Storage, record, updateOptions);
            await PostQuery(options, "update_secret", payload);
        }

        public static async Task CompleteTransaction(SecretsManagerOptions options, string recordUid, bool rollback = false)
        {
            var payload = PrepareCompleteTransactionPayload(options.Storage, recordUid);
            var route = (rollback ? "rollback_secret_update" : "finalize_secret_update");
            await PostQuery(options, route, payload);
        }

        // The server may answer in any order. Results follow the order of the requested UIDs. The SDK returns
        // only the items that the server reported. It does not invent an item that the server left out. It drops
        // a row for a UID that the caller did not request. A row with no response code counts as a failure with
        // the code "unknown". A reply with no content gives no results.
        public static async Task<DeleteSecretResult[]> DeleteSecret(SecretsManagerOptions options, string[] recordsUids)
        {
            var payload = PrepareDeletePayload(options.Storage, recordsUids);
            var responseData = await PostQuery(options, "delete_secret", payload);
            var response = ParseDeleteReply<DeleteSecretResponse>(responseData);
            var records = DeleteRowsInRequestOrder(recordsUids, response?.records, r => r.recordUid);
            foreach (var r in records)
            {
                if (string.IsNullOrEmpty(r.responseCode))
                    r.responseCode = "unknown";
                if (r.responseCode != "ok")
                    Console.Error.WriteLine(string.IsNullOrEmpty(r.folderUid)
                        ? $"Failed to delete record {r.recordUid}: {r.responseCode} {r.errorMessage}"
                        : $"Failed to delete record {r.recordUid} in folder {r.folderUid}: {r.responseCode} {r.errorMessage}");
            }
            return records
                .Select(r => new DeleteSecretResult(r.recordUid, r.responseCode, r.errorMessage, r.folderUid))
                .ToArray();
        }

        // The SDK deletes only a subfolder of a classic shared folder. A delete on an NSF (Keeper Drive) folder
        // would move it and its subtree to the trash for every member, and KSM has no restore. get_folders
        // cannot tell the two apart by itself. It can list an NSF folder, and the server omits its parent.
        // So the SDK follows each requested UID up to its root. It sends the UID only when that root is a confirmed
        // classic shared folder. A root is classic when its key opens with the app key and its data is AES-CBC. Any
        // other root gets one get_secret scoped to those roots: an entry with data is NSF, an entry without
        // data is classic, and no entry leaves the root unconfirmed. Conflicting parents for one UID, a parent
        // cycle or an unconfirmed root fail closed. Every UID that is not sent gets the result that the server
        // gives for a shared folder or for an unknown folder. The parent comes from the raw response, so a
        // subfolder that the SDK cannot decrypt can still be deleted. An entry that is null or empty names
        // no folder. The SDK does not look it up or send it. It gets its own doesnt_exist result.
        public static async Task<DeleteFolderResult[]> DeleteFolder(SecretsManagerOptions options, string[] folderUids, bool forceDeletion = false)
        {
            if (folderUids == null || folderUids.Length == 0)
            {
                return await PostDeleteFolder(options, folderUids, forceDeletion, log: true);
            }

            var named = folderUids.Where(uid => !string.IsNullOrEmpty(uid)).ToArray();
            var (listing, appKey, _) = await FetchFoldersResponse(options);
            var (entries, conflicted) = IndexFolders(listing);

            var rootOf = new Dictionary<string, string>();
            foreach (var uid in named.Distinct())
            {
                rootOf[uid] = FindRoot(uid, entries, conflicted);
            }

            var roots = rootOf.Values.Where(r => r != null).Distinct().ToArray();
            var confirmed = await ConfirmClassicRoots(options, entries, appKey, roots);

            var allowed = named.Where(uid => rootOf[uid] != null && rootOf[uid] != uid && confirmed.Contains(rootOf[uid])).ToArray();
            if (allowed.Length == folderUids.Length)
            {
                return await PostDeleteFolder(options, folderUids, forceDeletion, log: true);
            }

            var local = new Dictionary<string, DeleteFolderResult>();
            foreach (var uid in named.Except(allowed))
            {
                local[uid] = rootOf[uid] == uid && confirmed.Contains(uid)
                    ? new DeleteFolderResult(uid, "access_denied", $"Folder [{uid}] is a shared folder and cannot be deleted")
                    : DeleteFolderNotFound(uid);
            }

            var server = allowed.Length > 0
                ? await PostDeleteFolder(options, allowed, forceDeletion, log: false)
                : Array.Empty<DeleteFolderResult>();
            var serverByUid = server.GroupBy(x => x.FolderUid).ToDictionary(g => g.Key, g => g.First());
            var places = DeleteRequestPlaces(folderUids);
            var results = folderUids
                .Where((uid, index) => string.IsNullOrEmpty(uid) || places[uid] == index)
                .Select(uid => string.IsNullOrEmpty(uid) ? DeleteFolderNotFound(uid) : local.TryGetValue(uid, out var item) ? item : serverByUid.TryGetValue(uid, out var fromServer) ? fromServer : null)
                .Where(item => item != null)
                .ToList();
            var listed = new HashSet<DeleteFolderResult>(results);
            results.AddRange(server.Where(x => !listed.Contains(x)));
            foreach (var r in results.Where(r => r.ResponseCode != "ok"))
            {
                Console.Error.WriteLine($"Failed to delete folder {r.FolderUid}: {r.ResponseCode} {r.ErrorMessage}");
            }
            return results.ToArray();
        }

        // Indexes a raw get_folders reply by UID. The last entry of a UID wins, and an empty parent counts as
        // no parent. A UID that the reply lists with two different parents is marked as conflicted.
        private static (Dictionary<string, SecretsManagerResponseFolder> Entries, HashSet<string> Conflicted) IndexFolders(SecretsManagerResponse listing)
        {
            var entries = new Dictionary<string, SecretsManagerResponseFolder>();
            var conflicted = new HashSet<string>();
            foreach (var f in listing.folders ?? Array.Empty<SecretsManagerResponseFolder>())
            {
                var parent = string.IsNullOrEmpty(f.parent) ? null : f.parent;
                if (entries.TryGetValue(f.folderUid, out var seen) && (string.IsNullOrEmpty(seen.parent) ? null : seen.parent) != parent)
                {
                    conflicted.Add(f.folderUid);
                }
                entries[f.folderUid] = f;
            }
            return (entries, conflicted);
        }

        // Returns the root UID of a listed folder, or null when the UID is not listed, has conflicting parent
        // entries, or sits in a parent cycle or a chain with a missing parent.
        private static string FindRoot(string uid, Dictionary<string, SecretsManagerResponseFolder> entries, HashSet<string> conflicted)
        {
            var seen = new HashSet<string>();
            var current = uid;
            while (true)
            {
                if (!entries.TryGetValue(current, out var entry) || conflicted.Contains(current) || !seen.Add(current))
                {
                    return null;
                }
                if (string.IsNullOrEmpty(entry.parent))
                {
                    return current;
                }
                current = entry.parent;
            }
        }

        // Reads the live folder tree. Returns a UID that the SDK cannot confirm as part of a classic shared
        // folder, or null when it confirms every UID. A UID is not confirmed when it is not listed, has
        // conflicting parents, or sits in a parent cycle. It is also not confirmed when its root is not a
        // confirmed classic shared folder. When allowRoot is false, a top-level folder is not confirmed either,
        // and the SDK sends no get_secret request for it. The root check is the check that DeleteFolder uses.
        // The caller's folder list is not used, because get_folders cannot mark an NSF (Keeper Drive) folder.
        private static async Task<string> FirstUnconfirmedFolder(SecretsManagerOptions options, bool allowRoot, params string[] folderUids)
        {
            var (listing, appKey, _) = await FetchFoldersResponse(options);
            var (entries, conflicted) = IndexFolders(listing);

            var rootOf = new Dictionary<string, string>();
            foreach (var uid in folderUids)
            {
                var root = FindRoot(uid, entries, conflicted);
                if (root == null || (!allowRoot && root == uid))
                {
                    return uid;
                }
                rootOf[uid] = root;
            }

            var confirmed = await ConfirmClassicRoots(options, entries, appKey, rootOf.Values.Distinct().ToArray());
            return folderUids.FirstOrDefault(uid => !confirmed.Contains(rootOf[uid]));
        }

        private static async Task<HashSet<string>> ConfirmClassicRoots(SecretsManagerOptions options, Dictionary<string, SecretsManagerResponseFolder> entries, byte[] appKey, string[] rootUids)
        {
            var classic = new HashSet<string>();
            var unsure = new List<string>();
            foreach (var uid in rootUids)
            {
                if (IsCbcReadableRoot(entries[uid], appKey))
                {
                    classic.Add(uid);
                }
                else
                {
                    unsure.Add(uid);
                }
            }

            if (unsure.Count == 0)
            {
                return classic;
            }

            var payload = PrepareGetPayload(options.Storage, new QueryOptions(null, unsure.ToArray()));
            var responseData = await PostQuery(options, "get_secret", payload);
            var response = JsonUtils.ParseJson<SecretsManagerResponse>(responseData);
            var scoped = (response?.folders ?? Array.Empty<SecretsManagerResponseFolder>()).ToLookup(f => f.folderUid);
            foreach (var uid in unsure)
            {
                var found = scoped[uid].ToArray();
                if (found.Length > 0 && found.All(f => string.IsNullOrEmpty(f.data)))
                {
                    classic.Add(uid);
                }
            }
            return classic;
        }

        private static bool IsCbcReadableRoot(SecretsManagerResponseFolder root, byte[] appKey)
        {
            try
            {
                var folderKey = CryptoUtils.Decrypt(root.folderKey, appKey);
                var (json, useGcm) = DecryptRootFolderData(CryptoUtils.Base64ToBytes(root.data), folderKey);
                if (useGcm)
                {
                    return false;
                }
                return JsonUtils.ParseJson<KeeperFolderName>(json) != null;
            }
            catch
            {
                return false;
            }
        }

        private static async Task<DeleteFolderResult[]> PostDeleteFolder(SecretsManagerOptions options, string[] folderUids, bool forceDeletion, bool log)
        {
            var payload = PrepareDeleteFolderPayload(options.Storage, folderUids, forceDeletion);
            var responseData = await PostQuery(options, "delete_folder", payload);
            var response = ParseDeleteReply<DeleteFolderResponseBody>(responseData);
            var folders = DeleteRowsInRequestOrder(folderUids, response?.folders, f => f.folderUid);
            foreach (var f in folders.Where(f => string.IsNullOrEmpty(f.responseCode)))
            {
                f.responseCode = "unknown";
            }
            if (log)
            {
                foreach (var f in folders)
                {
                    if (f.responseCode != "ok")
                        Console.Error.WriteLine($"Failed to delete folder {f.folderUid}: {f.responseCode} {f.errorMessage}");
                }
            }
            return folders
                .Select(f => new DeleteFolderResult(f.folderUid, f.responseCode, f.errorMessage))
                .ToArray();
        }

        // The server has already deleted the items when it sends its reply. A reply with no content gives no
        // rows. Any other reply that is not JSON still throws.
        private static T ParseDeleteReply<T>(byte[] reply) where T : class
        {
            return reply.All(b => b == ' ' || b == '\t' || b == '\r' || b == '\n')
                ? null
                : JsonUtils.ParseJson<T>(reply);
        }

        // Maps each UID of a request to the place of its first entry. An entry that is null has no place.
        private static Dictionary<string, int> DeleteRequestPlaces(string[] requested)
        {
            var places = new Dictionary<string, int>();
            for (var i = 0; requested != null && i < requested.Length; i++)
            {
                if (requested[i] != null && !places.ContainsKey(requested[i]))
                {
                    places.Add(requested[i], i);
                }
            }
            return places;
        }

        // This method keeps only the rows that name a requested UID. It returns them in the order of the request.
        // Rows of one UID keep the order of the reply. It drops a row that is null or has no UID.
        private static T[] DeleteRowsInRequestOrder<T>(string[] requested, T[] rows, Func<T, string> uidOf) where T : class
        {
            var places = DeleteRequestPlaces(requested);
            return (rows ?? Array.Empty<T>())
                .Where(row => row != null && uidOf(row) != null && places.ContainsKey(uidOf(row)))
                .OrderBy(row => places[uidOf(row)])
                .ToArray();
        }

        private static DeleteFolderResult DeleteFolderNotFound(string uid)
        {
            return new DeleteFolderResult(uid, "doesnt_exist", $"Folder [{uid}] is either not associated with this device, has already been deleted, or doesn't exist");
        }

        private const string NsfFolderListHint = "To create a record in an NSF (Keeper Drive) folder, pass the folder list from GetFolders(options, true).";

        public static async Task<string> CreateSecret(SecretsManagerOptions options, string folderUid, KeeperRecordData recordData, KeeperSecrets secrets = null)
        {
            secrets ??= await GetSecrets(options);
            
            var recordFromFolder = secrets.Records.FirstOrDefault(x => x.FolderUid == folderUid);
            if (recordFromFolder?.FolderKey == null)
            {
                throw new Exception($"Unable to create record - folder key for {folderUid} not found");
            }

            // The server takes the Drive path when the target folder is NSF, and that path rejects the
            // owner-key body of a classic create. A record that GetSecrets read from an NSF folder has IsDrive.
            var createOptions = new CreateOptions(folderUid);
            var payload = recordFromFolder.IsDrive
                ? PrepareCreateDrivePayload(options.Storage, createOptions, recordData, recordFromFolder.FolderKey)
                : PrepareCreatePayload(options.Storage, createOptions, recordData, recordFromFolder.FolderKey);
            await PostQuery(options, "create_secret", payload);
            return payload.recordUid;
        }

        /// <summary>
        /// Creates a record in a shared folder, in a subfolder, or in an NSF (Keeper Drive) folder.
        /// The default folder list does not hold NSF folders. To create a record in an NSF folder, pass
        /// the list from <c>GetFolders(options, true)</c> as <paramref name="folders"/>.
        /// </summary>
        public static async Task<string> CreateSecret2(SecretsManagerOptions options, CreateOptions createOptions, KeeperRecordData recordData, KeeperFolder[] folders = null)
        {
            folders ??= await GetFolders(options);

            // The server wraps the record key of an NSF record with the key of the target folder: the
            // subfolder when one is given, else the folder. A classic record uses the shared folder key.
            var targetUid = string.IsNullOrEmpty(createOptions.SubFolderUid) ? createOptions.FolderUid : createOptions.SubFolderUid;
            var target = folders.FirstOrDefault(x => x.FolderUid == targetUid);
            CreatePayload payload;
            if (target is { IsDrive: true })
            {
                if (target.FolderKey == null)
                {
                    throw new Exception($"Unable to create record - folder key for {targetUid} not found");
                }
                payload = PrepareCreateDrivePayload(options.Storage, createOptions, recordData, target.FolderKey);
            }
            else
            {
                var sharedFolder = folders.FirstOrDefault(x => x.FolderUid == createOptions.FolderUid);
                if (sharedFolder?.FolderKey == null)
                {
                    throw new Exception($"Unable to create record - folder key for {createOptions.FolderUid} not found. {NsfFolderListHint}");
                }
                // An NSF folder holds only NSF folders, so the target is one that the list does not have.
                // Wrapping with the root key would make a record that nobody can read.
                if (sharedFolder.IsDrive)
                {
                    throw new Exception($"Unable to create record - folder key for {targetUid} not found. {NsfFolderListHint}");
                }
                payload = PrepareCreatePayload(options.Storage, createOptions, recordData, sharedFolder.FolderKey);
            }
            await PostQuery(options, "create_secret", payload);
            return payload.recordUid;
        }

        /// <summary>
        /// Creates a folder in a classic shared folder. The SDK does not create a folder in an NSF (Keeper Drive) folder.
        /// </summary>
        /// <remarks>
        /// A folder that the list from <c>GetFolders(options, true)</c> marks as NSF makes the call fail before any request.
        /// For every other folder, the SDK reads the folder tree again before it writes.
        /// It sends the request only for a classic shared folder, and it checks the shared folder and the parent subfolder.
        /// If it cannot confirm this, it throws an exception and sends no <c>create_folder</c> request.
        /// The server stays the authorization control.
        /// </remarks>
        public static async Task<string> CreateFolder(SecretsManagerOptions options, CreateOptions createOptions, string folderName, KeeperFolder[] folders = null)
        {
            folders ??= await GetFolders(options);

            // A folder that a KSM client creates in an NSF folder is not shared with the application, so
            // refuse before any request. The server stays the authorization control.
            var sharedFolder = folders.FirstOrDefault(x => x.FolderUid == createOptions.FolderUid);
            var targetUid = string.IsNullOrEmpty(createOptions.SubFolderUid) ? createOptions.FolderUid : createOptions.SubFolderUid;
            if (sharedFolder?.IsDrive == true || folders.Any(x => x.FolderUid == targetUid && x.IsDrive))
            {
                throw new Exception("Unable to create folder - the SDK cannot create a folder in an NSF (Keeper Drive) folder.");
            }

            if (sharedFolder?.FolderKey == null)
            {
                throw new Exception($"Unable to create folder - folder key for {createOptions.FolderUid} not found");
            }

            var payload = PrepareCreateFolderPayload(options.Storage, createOptions, folderName, sharedFolder.FolderKey);

            // The folder list in use may not mark an NSF folder, so read the folder tree again right before the write.
            var unconfirmed = await FirstUnconfirmedFolder(options, true, createOptions.FolderUid, targetUid);
            if (unconfirmed != null)
            {
                throw new Exception($"Unable to create folder - the SDK cannot confirm that folder {unconfirmed} is in a classic shared folder. The SDK creates a folder only in a classic shared folder.");
            }

            await PostQuery(options, "create_folder", payload);
            return payload.folderUid;
        }

        /// <summary>
        /// Renames a subfolder of a classic shared folder. The SDK does not rename a classic shared folder or an NSF (Keeper Drive) folder.
        /// </summary>
        /// <remarks>
        /// A folder that the list from <c>GetFolders(options, true)</c> marks as NSF makes the call fail before any request.
        /// For every other folder, the SDK reads the folder tree again before it writes.
        /// It sends the request only when the folder is a subfolder of a classic shared folder.
        /// A top-level folder fails this check, and the SDK sends no get_secret request for it.
        /// If the SDK cannot confirm this, it throws an exception and sends no <c>update_folder</c> request.
        /// The server stays the authorization control.
        /// </remarks>
        public static async Task UpdateFolder(SecretsManagerOptions options, string folderUid, string folderName, KeeperFolder[] folders = null)
        {
            folders ??= await GetFolders(options);

            // The rename request carries only the name, so it would erase other folder data such as the color.
            if (folders.Any(x => x.FolderUid == folderUid && x.IsDrive))
            {
                throw new Exception("Unable to update folder - the SDK cannot update an NSF (Keeper Drive) folder.");
            }

            var sharedFolder = folders.FirstOrDefault(x => x.FolderUid == folderUid);
            if (sharedFolder?.Data == null)
            {
                // A supplied folder without its data would make the rename drop every other field, so read
                // the folders again and use the refreshed data, key and cipher.
                sharedFolder = (await FetchAndDecryptFolders(options)).Folders.FirstOrDefault(x => x.FolderUid == folderUid);
            }

            if (sharedFolder?.FolderKey == null)
            {
                throw new Exception($"Unable to update folder - folder key for {folderUid} not found");
            }

            var payload = PrepareUpdateFolderPayload(options.Storage, folderUid, folderName, sharedFolder.FolderKey, sharedFolder.UseGcm, sharedFolder.Data);

            // The folder list in use may not mark an NSF folder, so read the folder tree again right before the write.
            if (await FirstUnconfirmedFolder(options, false, folderUid) != null)
            {
                throw new Exception($"Unable to update folder - the SDK cannot confirm that folder {folderUid} is a subfolder of a classic shared folder. The SDK updates only a subfolder of a classic shared folder.");
            }

            await PostQuery(options, "update_folder", payload);
        }

        public static async Task<string> UploadFile(SecretsManagerOptions options, KeeperRecord ownerRecord, KeeperFileUpload file)
        {
            var (payload, encryptedFileData) = PrepareFileUploadPayload(options.Storage, ownerRecord, file);
            var responseData = await PostQuery(options, "add_file", payload);
            var response = JsonUtils.ParseJson<SecretsManagerAddFileResponse>(responseData);
            await UploadFile(response.url, response.parameters, response.successStatusCode, encryptedFileData, options.ProxyUrl);
            return payload.fileRecordUid;
        }

        public static byte[] DownloadFile(KeeperFile file)
        {
            return DownloadFile(file, file.Url);
        }

        public static byte[] DownloadThumbnail(KeeperFile file)
        {
            if (file.ThumbnailUrl == null)
            {
                throw new Exception($"Thumbnail does not exist for the file {file.FileUid}");
            }

            return DownloadFile(file, file.ThumbnailUrl);
        }

        private static byte[] DownloadFile(KeeperFile file, string url)
        {
            var request = (HttpWebRequest)WebRequest.Create(url);
            request.Method = "GET";
            var response = (HttpWebResponse)request.GetResponse();
            using var responseStream = response.GetResponseStream();
            return CryptoUtils.Decrypt(StreamToBytes(responseStream), file.FileKey);
        }

        private static async Task UploadFile(string url, string parameters, int successStatusCode, byte[] fileData, string proxyUrl = null)
        {
            var request = (HttpWebRequest)WebRequest.Create(url);
            request.Method = "POST";
            ApplyProxyUrl(request, proxyUrl);
            var boundary = "----------" + DateTime.Now.Ticks.ToString("x");
            var boundaryBytes = Encoding.ASCII.GetBytes("\r\n--" + boundary);
            request.ContentType = "multipart/form-data; boundary=" + boundary;
            var parsedParameters = JsonUtils.ParseJson<Dictionary<string, string>>(CryptoUtils.StringToBytes(parameters));

            using (var requestStream = await Task.Factory.FromAsync(request.BeginGetRequestStream, request.EndGetRequestStream, null))
            {
                const string parameterTemplate = "\r\nContent-Disposition: form-data; name=\"{0}\"\r\n\r\n{1}";
                foreach (var pair in parsedParameters)
                {
                    await requestStream.WriteAsync(boundaryBytes, 0, boundaryBytes.Length);
                    var formItem = string.Format(parameterTemplate, pair.Key, pair.Value);
                    var formItemBytes = Encoding.UTF8.GetBytes(formItem);
                    await requestStream.WriteAsync(formItemBytes, 0, formItemBytes.Length);
                }

                await requestStream.WriteAsync(boundaryBytes, 0, boundaryBytes.Length);
                var fileBytes = Encoding.UTF8.GetBytes("\r\nContent-Disposition: form-data; name=\"file\"\r\nContent-Type: application/octet-stream\r\n\r\n");
                await requestStream.WriteAsync(fileBytes, 0, fileBytes.Length);

                await new MemoryStream(fileData).CopyToAsync(requestStream);

                await requestStream.WriteAsync(boundaryBytes, 0, boundaryBytes.Length);
                var trailer = Encoding.ASCII.GetBytes("--\r\n");
                await requestStream.WriteAsync(trailer, 0, trailer.Length);
            }

            try
            {
                var response = (HttpWebResponse)await Task.Factory.FromAsync(request.BeginGetResponse, request.EndGetResponse, null);
                if ((int)response.StatusCode != successStatusCode)
                {
                    throw new Exception($"Upload failed, code {response.StatusCode}");
                }
            }
            catch (WebException e)
            {
                if (e.Response == null) throw;
                var errorResponseStream = ((HttpWebResponse)e.Response).GetResponseStream();
                if (errorResponseStream == null)
                {
                    throw new InvalidOperationException("Response was expected but not received");
                }
                throw new Exception($"Upload failed ({CryptoUtils.BytesToString(StreamToBytes(errorResponseStream))})");
            }
        }
        
        private static async Task<Tuple<KeeperSecrets, bool>> FetchAndDecryptSecrets(SecretsManagerOptions options, QueryOptions queryOptions)
        {
            var storage = options.Storage;
            var payload = PrepareGetPayload(storage, queryOptions);
            var responseData = await PostQuery(options, "get_secret", payload);
            var response = JsonUtils.ParseJson<SecretsManagerResponse>(responseData);
            var justBound = false;
            byte[] appKey;
            if (response.encryptedAppKey != null)
            {
                justBound = true;
                var clientKey = storage.GetBytes(KeyClientKey);
                if (clientKey == null)
                {
                    throw new Exception("Client key is missing from the storage");
                }

                appKey = CryptoUtils.Decrypt(response.encryptedAppKey, clientKey);
                storage.SaveBytes(KeyAppKey, appKey);
                storage.Delete(KeyClientKey);
                if (response.appOwnerPublicKey != null)
                {
                    storage.SaveString(KeyOwnerPublicKey, response.appOwnerPublicKey);
                }
            }
            else
            {
                appKey = storage.GetBytes(KeyAppKey);
                if (appKey == null)
                {
                    throw new Exception("App key is missing from the storage");
                }
            }

            var driveFolders = new Dictionary<string, KeeperFolder>();
            var records = new List<KeeperRecord>();
            if (response.records != null)
            {
                foreach (var record in response.records)
                {
                    try
                    {
                        var recordKey = CryptoUtils.Decrypt(record.recordKey, appKey);
                        var decryptedRecord = DecryptRecord(record, recordKey);
                        records.Add(decryptedRecord);
                    }
                    catch (Exception ex)
                    {
                        LogSkipped($"Record {record.recordUid}", ex);
                    }
                }
            }

            if (response.folders != null)
            {
                foreach (var folder in response.folders)
                {
                    try
                    {
                        var folderKey = CryptoUtils.Decrypt(folder.folderKey, appKey);
                        if (!string.IsNullOrEmpty(folder.data))
                        {
                            // A repeated UID keeps the later entry
                            driveFolders[folder.folderUid] = new KeeperFolder(folderKey, folder.folderUid, null,
                                ReadNsfFolderName(folder.data, folderKey), useGcm: true, isDrive: true);
                        }
                        foreach (var record in folder.records ?? Array.Empty<SecretsManagerResponseRecord>())
                        {
                            try
                            {
                                var recordKey = CryptoUtils.Decrypt(record.recordKey, folderKey);
                                var decryptedRecord = DecryptRecord(record, recordKey, folder.folderUid, folderKey);
                                records.Add(decryptedRecord);
                            }
                            catch (Exception ex)
                            {
                                LogSkipped($"Record {record.recordUid} in folder {folder.folderUid}", ex);
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        LogSkipped($"Folder {folder.folderUid}", ex);
                    }
                }
            }

            // In get_secret only an NSF folder entry has "data". Read it from the raw response so a folder
            // the SDK cannot decrypt still marks its records.
            var driveRecordUids = new HashSet<string>(
                (response.folders ?? Array.Empty<SecretsManagerResponseFolder>())
                .Where(f => !string.IsNullOrEmpty(f.data))
                .SelectMany(f => f.records ?? Array.Empty<SecretsManagerResponseRecord>())
                .Select(r => r.recordUid));
            foreach (var record in records)
            {
                record.IsDrive = driveRecordUids.Contains(record.RecordUid);
            }

            AppData appData = null;
            if (response.appData != null)
            {
                try
                {
                    appData = JsonUtils.ParseJson<AppData>(CryptoUtils.Decrypt(CryptoUtils.WebSafe64ToBytes(response.appData), appKey));
                }
                catch (JsonException)
                {
                    // No inner exception: System.Text.Json messages echo the offending character of the decrypted data.
                    throw new InvalidOperationException("The application data could not be parsed");
                }
            }
            var secrets = new KeeperSecrets(appData, response.expiresOn == 0 ? null : DateTimeOffset.FromUnixTimeMilliseconds(response.expiresOn), records.ToArray());
            if (response.warnings is { Length: > 0 })
            {
                secrets.Warnings = response.warnings;
            }
            secrets.DriveFolders = driveFolders.Values.ToArray();
            return new Tuple<KeeperSecrets, bool>(secrets, justBound);
        }

        // Log the exception type only. System.Text.Json messages echo the offending character of the
        // decrypted data, wherever it sits in the text, so do not append ex.Message here.
        private static void LogSkipped(string item, Exception ex)
        {
            Console.Error.WriteLine($"{item} skipped due to error: {ex.GetType().Name}");
        }

        private static KeeperRecord DecryptRecord(SecretsManagerResponseRecord record, byte[] recordKey, string folderUid = null, byte[] folderKey = null)
        {
            var decryptedRecord = CryptoUtils.Decrypt(record.data, recordKey);
            var files = new List<KeeperFile>();
            if (record.files != null)
            {
                foreach (var file in record.files)
                {
                    try
                    {
                        var fileKey = CryptoUtils.Decrypt(file.fileKey, recordKey);
                        var decryptedFile = CryptoUtils.Decrypt(file.data, fileKey);
                        files.Add(new KeeperFile(fileKey, file.fileUid, JsonUtils.ParseJson<KeeperFileData>(decryptedFile), file.url, file.thumbnailUrl));
                    }
                    catch (Exception ex)
                    {
                        LogSkipped($"File {file.fileUid}", ex);
                    }
                }
            }

            var recordData = JsonUtils.ParseJson<KeeperRecordData>(decryptedRecord);
            return new KeeperRecord(recordKey, record.recordUid, folderUid, folderKey, record.innerFolderUid, recordData, record.revision, files.ToArray(), record.links);
        }

        private static async Task<(KeeperFolder[] Folders, bool JustBound)> FetchAndDecryptFolders(SecretsManagerOptions options)
        {
            var (response, appKey, justBound) = await FetchFoldersResponse(options);
            return (DecryptFolders(response, appKey), justBound);
        }

        private static async Task<(SecretsManagerResponse Response, byte[] AppKey, bool JustBound)> FetchFoldersResponse(SecretsManagerOptions options)
        {
            var storage = options.Storage;
            var payload = PrepareGetPayload(storage, null);
            var responseData = await PostQuery(options, "get_folders", payload);
            var response = JsonUtils.ParseJson<SecretsManagerResponse>(responseData);
            var justBound = false;
            byte[] appKey;
            if (response.encryptedAppKey != null)
            {
                justBound = true;
                var clientKey = storage.GetBytes(KeyClientKey);
                if (clientKey == null)
                {
                    throw new Exception("Client key is missing from the storage");
                }
                appKey = CryptoUtils.Decrypt(response.encryptedAppKey, clientKey);
                storage.SaveBytes(KeyAppKey, appKey);
                storage.Delete(KeyClientKey);
                if (response.appOwnerPublicKey != null)
                {
                    storage.SaveString(KeyOwnerPublicKey, response.appOwnerPublicKey);
                }
            }
            else
            {
                appKey = storage.GetBytes(KeyAppKey);
                if (appKey == null)
                {
                    throw new Exception("App key is missing from the storage");
                }
            }

            return (response, appKey, justBound);
        }

        private static KeeperFolder[] DecryptFolders(SecretsManagerResponse response, byte[] appKey)
        {
            if (response.folders == null)
            {
                return new KeeperFolder[] {};
            }

            var folders = new List<KeeperFolder>();

            foreach (var folder in response.folders)
            {
                try
                {
                    byte[] folderKey;
                    var useGcm = false;
                    if (folder.parent == null)
                    {
                        folderKey = CryptoUtils.Decrypt(folder.folderKey, appKey);
                    }
                    else
                    {
                        var sharedFolderKey = GetSharedFolderKey(folders, response.folders, folder.folderUid, folder.parent);
                        var folderKeyBytes = CryptoUtils.Base64ToBytes(folder.folderKey);
                        // GCM-wrapped subfolder keys are 60 bytes (12-byte nonce + 32-byte key + 16-byte tag);
                        // legacy CBC-wrapped keys are 64 bytes (16-byte IV + 48-byte padded ciphertext) - always
                        // unambiguous, mirrors the dispatch already landed in the other KSM SDKs (KSM-1043/1058/1061/1062).
                        if (folderKeyBytes.Length == 60)
                        {
                            useGcm = true;
                            folderKey = CryptoUtils.Decrypt(folderKeyBytes, sharedFolderKey);
                        }
                        else
                        {
                            folderKey = CryptoUtils.Decrypt(folderKeyBytes, sharedFolderKey, true);
                        }
                    }

                    byte[] folderNameJson;
                    if (folder.parent == null)
                    {
                        (folderNameJson, useGcm) = DecryptRootFolderData(CryptoUtils.Base64ToBytes(folder.data), folderKey);
                    }
                    else
                    {
                        folderNameJson = CryptoUtils.Decrypt(folder.data, folderKey, !useGcm);
                    }

                    KeeperFolderName folderName;
                    try
                    {
                        folderName = JsonUtils.ParseJson<KeeperFolderName>(folderNameJson);
                    }
                    catch when (folder.parent == null && useGcm)
                    {
                        // A passed GCM tag proves the holder of the folder key wrote these bytes. Keep the
                        // folder and its key so it can still be renamed. The parse error is not kept
                        // because it would echo the bytes.
                        folderName = new KeeperFolderName { name = "" };
                    }
                    folders.Add(new KeeperFolder(folderKey, folder.folderUid, folder.parent, folderName.name, useGcm, folderNameJson));
                }
                catch (Exception ex)
                {
                    LogSkipped($"Folder {folder.folderUid}", ex);
                }
            }
            return folders.ToArray();
        }

        // An NSF folder name is AES-GCM, zero-padded by the server. A name that does not decrypt or parse gives
        // an empty name and keeps the folder, because the folder key is still good. The error is not kept
        // because it would echo bytes.
        private static string ReadNsfFolderName(string data, byte[] folderKey)
        {
            try
            {
                var (json, useGcm) = DecryptRootFolderData(CryptoUtils.Base64ToBytes(data), folderKey);
                return useGcm ? JsonUtils.ParseJson<KeeperFolderName>(json)?.name ?? "" : "";
            }
            catch
            {
                return "";
            }
        }

        // An AES-GCM value is a 12-byte nonce, the ciphertext and a 16-byte tag, so nothing shorter can be one.
        private const int GcmMinLength = 28;
        // Bounds the decrypts spent on a long run of trailing zero bytes.
        private const int MaxGcmTrimRetries = 255;

        // A folder with no parent has no wrapped-key size to name its data cipher, and the server sends an NSF
        // root as AES-GCM zero-padded to 255 bytes. So the GCM tag check decides, never the length of the data.
        // Try the whole value, then each length from the zero-trimmed value upward: a tag can end in 0x00, so
        // the trimmed value can be too short, and the first length whose tag passes is the real one.
        // If no length authenticates, the whole value is a classic AES-CBC root. CBC gets the untrimmed bytes
        // because a CBC ciphertext that ends in 0x00 would be damaged by trimming.
        private static (byte[] Decrypted, bool UseGcm) DecryptRootFolderData(byte[] data, byte[] folderKey)
        {
            var trimmed = data.Length;
            while (trimmed > 0 && data[trimmed - 1] == 0)
            {
                trimmed--;
            }

            var lengths = new List<int> { data.Length };
            for (int length = Math.Max(trimmed, GcmMinLength), retries = 0;
                 length < data.Length && retries < MaxGcmTrimRetries;
                 length++, retries++)
            {
                lengths.Add(length);
            }

            foreach (var length in lengths)
            {
                if (length < GcmMinLength)
                {
                    continue;
                }
                try
                {
                    return (CryptoUtils.Decrypt(data.Take(length).ToArray(), folderKey), true);
                }
                catch
                {
                    // A failed tag check only means this length is not the real one.
                }
            }

            return (CryptoUtils.Decrypt(data, folderKey, true), false);
        }

        // The server data is not trusted to be a tree. A visited set ends the walk on a cycle of any length,
        // including a folder that names itself as its parent. The error names only the UID where the cycle
        // closes. A skip line must not depend on the exception message, so the type is what tells a cycle from
        // a missing parent. Do not replace it with a plain Exception.
        private static byte[] GetSharedFolderKey(List<KeeperFolder> folders, SecretsManagerResponseFolder[] responseFolders, string folderUid, string parent)
        {
            var visited = new HashSet<string> { folderUid };
            while (true)
            {
                if (!visited.Add(parent))
                {
                    throw new FolderParentCycleException(parent);
                }

                var parentFolder = responseFolders.FirstOrDefault(x => x.folderUid == parent);
                if (parentFolder == null)
                {
                    return null;
                }
                if (parentFolder.parent == null)
                {
                    var sharedFolder = folders.FirstOrDefault(x => x.FolderUid == parentFolder.folderUid);
                    return sharedFolder?.FolderKey;
                }
                parent = parentFolder.parent;
            }
        }

        private static GetPayload PrepareGetPayload(IKeyValueStorage storage, QueryOptions queryOptions)
        {
            // A federated configuration is checked first: a mistyped authType, or a missing clientId or
            // appKey, fails here. With its app key present, a federated GetPayload never exports a public key.
            Oidc.CheckConfig(storage);
            var clientId = storage.GetString(KeyClientId);
            if (clientId == null)
            {
                throw new Exception("Client Id is missing from the configuration");
            }

            string publicKey = null;
            var appKey = storage.GetString(KeyAppKey);
            if (appKey == null)
            {
                var privateKeyBytes = storage.GetBytes(KeyPrivateKey);
                if (privateKeyBytes == null)
                {
                    throw new Exception("Public key is missing from the storage");
                }

                publicKey = CryptoUtils.BytesToBase64(CryptoUtils.ExportPublicKey(privateKeyBytes));
            }

            return new GetPayload(GetClientVersion(), clientId, publicKey, queryOptions?.RecordsFilter, queryOptions?.FoldersFilter, queryOptions?.RequestLinks);
        }

        private static UpdatePayload PrepareUpdatePayload(IKeyValueStorage storage, KeeperRecord record, UpdateOptions updateOptions = null)
        {
            // A mistyped authType, or a federated configuration without clientId or appKey, fails here.
            Oidc.CheckConfig(storage);
            var clientId = storage.GetString(KeyClientId);
            if (clientId == null)
            {
                throw new Exception("Client Id is missing from the configuration");
            }

            var linksToRemove = updateOptions?.LinksToRemove ?? new List<string>(0);
            if (linksToRemove.Count > 0)
            {
                var fileRef = record.Data.fields.FirstOrDefault(x => x.type == "fileRef");

                // Cast<string> won't work with JsonValueKind.String
                //var fileRefs = fileRef?.value?.Cast<string>().ToList() ?? new List<string>(0);
                var fobj = fileRef?.value ?? new object[0];
                var frefs = new List<string>(fobj.Length);
                foreach (var obj in fobj)
                {
                    if (obj is JsonElement elem && elem.ValueKind == JsonValueKind.String)
                        frefs.Add(elem.GetString()); // JsonElement.ToString: hello -> "\"hello\""
                    else
                        frefs.Add(obj.ToString());
                }
                if (frefs.Count > 0)
                {
                    int removed = frefs.RemoveAll(item => linksToRemove.Contains(item));
                    if (removed > 0)
                        fileRef.value = new List<object>(frefs).ToArray();
                }
            }

            var recordBytes = JsonUtils.SerializeJson(record.Data);
            var encryptedRecord = CryptoUtils.Encrypt(recordBytes, record.RecordKey);
            var payload = new UpdatePayload(
                GetClientVersion(),
                clientId,
                record.RecordUid,
                CryptoUtils.WebSafe64FromBytes(encryptedRecord),
                record.Revision,
                updateOptions?.TransactionType,
                updateOptions?.LinksToRemove?.ToArray());
            return payload;
        }

        private static CompleteTransactionPayload PrepareCompleteTransactionPayload(IKeyValueStorage storage, string recordUid)
        {
            // A mistyped authType, or a federated configuration without clientId or appKey, fails here.
            Oidc.CheckConfig(storage);
            var clientId = storage.GetString(KeyClientId);
            if (clientId == null)
            {
                throw new Exception("Client Id is missing from the configuration");
            }

            var payload = new CompleteTransactionPayload(
                GetClientVersion(),
                clientId,
                recordUid);
            return payload;
        }

        private static DeletePayload PrepareDeletePayload(IKeyValueStorage storage, string[] recordsUids)
        {
            // A mistyped authType, or a federated configuration without clientId or appKey, fails here.
            Oidc.CheckConfig(storage);
            var clientId = storage.GetString(KeyClientId);
            if (clientId == null)
            {
                throw new Exception("Client Id is missing from the configuration");
            }

            return new DeletePayload(GetClientVersion(), clientId, recordsUids);
        }
        
        private static DeleteFolderPayload PrepareDeleteFolderPayload(IKeyValueStorage storage, string[] folderUids, bool forceDeletion)
        {
            // A mistyped authType, or a federated configuration without clientId or appKey, fails here.
            Oidc.CheckConfig(storage);
            var clientId = storage.GetString(KeyClientId);
            if (clientId == null)
            {
                throw new Exception("Client Id is missing from the configuration");
            }

            return new DeleteFolderPayload(GetClientVersion(), clientId, folderUids, forceDeletion);
        }

        private static CreatePayload PrepareCreatePayload(IKeyValueStorage storage, CreateOptions createOptions, KeeperRecordData recordData, byte[] folderKey)
        {
            // A mistyped authType, or a federated configuration without clientId or appKey, fails here.
            Oidc.CheckConfig(storage);
            var clientId = storage.GetString(KeyClientId);
            if (clientId == null)
            {
                throw new Exception("Client Id is missing from the configuration");
            }

            var ownerPublicKey = storage.GetBytes(KeyOwnerPublicKey);
            if (ownerPublicKey == null)
            {
                throw new Exception("Application owner public key is missing from the configuration");
            }

            var recordBytes = JsonUtils.SerializeJson(recordData);
            var recordKey = CryptoUtils.GetRandomBytes(32);
            var recordUid = CryptoUtils.GetUidBytes();
            var encryptedRecord = CryptoUtils.Encrypt(recordBytes, recordKey);
            var encryptedRecordKey = CryptoUtils.PublicEncrypt(recordKey, ownerPublicKey);
            var encryptedFolderKey = CryptoUtils.Encrypt(recordKey, folderKey);

            return new CreatePayload(GetClientVersion(), clientId,
                CryptoUtils.WebSafe64FromBytes(recordUid), CryptoUtils.BytesToBase64(encryptedRecordKey),
                createOptions.FolderUid, CryptoUtils.BytesToBase64(encryptedFolderKey),
                CryptoUtils.WebSafe64FromBytes(encryptedRecord), createOptions.SubFolderUid);
        }

        // The server rejects NSF record data under 412 encrypted bytes. Pad the JSON with trailing spaces to
        // 384 bytes (then to a multiple of 16), which a JSON parser ignores. Nothing but ciphertext leaves
        // the client: the record key goes out wrapped with the folder key, and there is no owner-key copy.
        private static CreatePayload PrepareCreateDrivePayload(IKeyValueStorage storage, CreateOptions createOptions, KeeperRecordData recordData, byte[] folderKey)
        {
            // A mistyped authType, or a federated configuration without clientId or appKey, fails here.
            Oidc.CheckConfig(storage);
            var clientId = storage.GetString(KeyClientId);
            if (clientId == null)
            {
                throw new Exception("Client Id is missing from the configuration");
            }

            var recordBytes = JsonUtils.SerializeJson(recordData);
            var paddedLength = Math.Max(384, recordBytes.Length);
            paddedLength += (16 - paddedLength % 16) % 16;
            var padded = new byte[paddedLength];
            for (var i = 0; i < padded.Length; i++)
            {
                padded[i] = (byte)' ';
            }
            Array.Copy(recordBytes, padded, recordBytes.Length);

            var recordKey = CryptoUtils.GetRandomBytes(32);
            var recordUid = CryptoUtils.GetUidBytes();
            var encryptedRecord = CryptoUtils.Encrypt(padded, recordKey);
            var wrappedRecordKey = CryptoUtils.Encrypt(recordKey, folderKey);

            return new CreatePayload(GetClientVersion(), clientId,
                CryptoUtils.WebSafe64FromBytes(recordUid), CryptoUtils.BytesToBase64(wrappedRecordKey),
                createOptions.FolderUid, null,
                CryptoUtils.WebSafe64FromBytes(encryptedRecord), createOptions.SubFolderUid);
        }

        private static CreateFolderPayload PrepareCreateFolderPayload(IKeyValueStorage storage, CreateOptions createOptions, string folderName, byte[] sharedFolderKey)
        {
            // A mistyped authType, or a federated configuration without clientId or appKey, fails here.
            Oidc.CheckConfig(storage);
            var clientId = storage.GetString(KeyClientId);
            if (clientId == null)
            {
                throw new Exception("Client Id is missing from the configuration");
            }

            var folderDataBytes = JsonUtils.SerializeJson(new KeeperFolderName { name = folderName });
            var folderKey = CryptoUtils.GetRandomBytes(32);
            var folderUid = CryptoUtils.GetUidBytes();
            // Classic subfolders stay AES-CBC (64-byte wrapped key) until AES-CBC is retired across
            // the SDKs. Do not switch to GCM: .NET 17.x, Python 17.x, and Commander cannot read a
            // 60-byte wrapped key, so the folder would be unreadable to them.
            var encryptedFolderData = CryptoUtils.Encrypt(folderDataBytes, folderKey, true);
            var encryptedFolderKey = CryptoUtils.Encrypt(folderKey, sharedFolderKey, true);

            return new CreateFolderPayload(GetClientVersion(), clientId,
                CryptoUtils.WebSafe64FromBytes(folderUid), createOptions.FolderUid,
                CryptoUtils.WebSafe64FromBytes(encryptedFolderKey), CryptoUtils.WebSafe64FromBytes(encryptedFolderData),
                createOptions.SubFolderUid);
        }

        private static readonly JsonSerializerOptions FolderDataJsonOptions = new JsonSerializerOptions
        {
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };

        private static UpdateFolderPayload PrepareUpdateFolderPayload(IKeyValueStorage storage, string folderUid, string folderName, byte[] folderKey, bool useGcm, byte[] folderData)
        {
            // A mistyped authType, or a federated configuration without clientId or appKey, fails here.
            Oidc.CheckConfig(storage);
            var clientId = storage.GetString(KeyClientId);
            if (clientId == null)
            {
                throw new Exception("Client Id is missing from the configuration");
            }

            // Replace only "name" in the folder's own JSON. Rebuilding the JSON from the name alone drops fields
            // the SDK does not model, such as the folder color. The parse and the set both sit in the try
            // because System.Text.Json echoes data in its messages: the first character of malformed JSON,
            // and the key of a duplicate property. Keep neither the message nor the exception.
            string updatedJson = null;
            try
            {
                if (JsonNode.Parse(folderData) is JsonObject folderJson)
                {
                    folderJson["name"] = folderName;
                    updatedJson = folderJson.ToJsonString(FolderDataJsonOptions);
                }
            }
            catch (Exception)
            {
                updatedJson = null;
            }

            if (updatedJson == null)
            {
                throw new Exception($"Unable to update folder - data for {folderUid} is not a JSON object");
            }

            var folderDataBytes = Encoding.UTF8.GetBytes(updatedJson);
            var encryptedFolderData = CryptoUtils.Encrypt(folderDataBytes, folderKey, !useGcm);

            return new UpdateFolderPayload(GetClientVersion(), clientId, folderUid, CryptoUtils.WebSafe64FromBytes(encryptedFolderData));
        }

        private static Tuple<FileUploadPayload, byte[]> PrepareFileUploadPayload(IKeyValueStorage storage, KeeperRecord ownerRecord, KeeperFileUpload file)
        {
            // A mistyped authType, or a federated configuration without clientId or appKey, fails here.
            Oidc.CheckConfig(storage);
            var clientId = storage.GetString(KeyClientId);
            if (clientId == null)
            {
                throw new Exception("Client Id is missing from the configuration");
            }

            var ownerPublicKey = storage.GetBytes(KeyOwnerPublicKey);
            if (ownerPublicKey == null)
            {
                throw new Exception("Application owner public key is missing from the configuration");
            }

            var fileData = new KeeperFileData
            {
                title = file.Title,
                name = file.Name,
                type = file.Type,
                size = file.Data.Length,
                lastModified = DateTimeOffset.Now.ToUnixTimeMilliseconds()
            };

            var fileRecordBytes = JsonUtils.SerializeJson(fileData);
            var fileRecordKey = CryptoUtils.GetRandomBytes(32);
            var fileRecordUid = CryptoUtils.WebSafe64FromBytes(CryptoUtils.GetRandomBytes(16));
            var encryptedFileRecord = CryptoUtils.Encrypt(fileRecordBytes, fileRecordKey);
            var encryptedFileRecordKey = CryptoUtils.PublicEncrypt(fileRecordKey, ownerPublicKey);
            var encryptedLinkKey = CryptoUtils.Encrypt(fileRecordKey, ownerRecord.RecordKey);
            var encryptedFileData = CryptoUtils.Encrypt(file.Data, fileRecordKey);

            var fileRef = ownerRecord.Data.fields.FirstOrDefault(x => x.type == "fileRef");
            if (fileRef != null)
            {
                fileRef.value = new List<object>(fileRef.value) { fileRecordUid }.ToArray();
            }
            else
            {
                fileRef = new KeeperRecordField { type = "fileRef", value = new object[] { fileRecordUid } };
                ownerRecord.Data.fields = new List<KeeperRecordField>(ownerRecord.Data.fields) { fileRef }.ToArray();
            }
            var ownerRecordBytes = JsonUtils.SerializeJson(ownerRecord.Data);
            var encryptedOwnerRecord = CryptoUtils.Encrypt(ownerRecordBytes, ownerRecord.RecordKey);

            var fileUploadPayload = new FileUploadPayload(GetClientVersion(), clientId,
                fileRecordUid,
                CryptoUtils.BytesToBase64(encryptedFileRecordKey),
                CryptoUtils.WebSafe64FromBytes(encryptedFileRecord),
                ownerRecord.RecordUid,
                CryptoUtils.WebSafe64FromBytes(encryptedOwnerRecord),
                ownerRecord.Revision,
                CryptoUtils.BytesToBase64(encryptedLinkKey),
                encryptedFileData.Length);
            return Tuple.Create(fileUploadPayload, encryptedFileData);
        }

        private static string GetClientVersion()
        {
            var version = Assembly.GetExecutingAssembly().GetName().Version;
            return $"mn{version.Major}.{version.Minor}.{version.Build}";
        }

        private static Dictionary<int, byte[]> InitKeeperKeys()
        {
            var keyId = 7;
            return new[]
                {
                    "BK9w6TZFxE6nFNbMfIpULCup2a8xc6w2tUTABjxny7yFmxW0dAEojwC6j6zb5nTlmb1dAx8nwo3qF7RPYGmloRM",
                    "BKnhy0obglZJK-igwthNLdknoSXRrGB-mvFRzyb_L-DKKefWjYdFD2888qN1ROczz4n3keYSfKz9Koj90Z6w_tQ",
                    "BAsPQdCpLIGXdWNLdAwx-3J5lNqUtKbaOMV56hUj8VzxE2USLHuHHuKDeno0ymJt-acxWV1xPlBfNUShhRTR77g",
                    "BNYIh_Sv03nRZUUJveE8d2mxKLIDXv654UbshaItHrCJhd6cT7pdZ_XwbdyxAOCWMkBb9AZ4t1XRCsM8-wkEBRg",
                    "BA6uNfeYSvqagwu4TOY6wFK4JyU5C200vJna0lH4PJ-SzGVXej8l9dElyQ58_ljfPs5Rq6zVVXpdDe8A7Y3WRhk",
                    "BMjTIlXfohI8TDymsHxo0DqYysCy7yZGJ80WhgOBR4QUd6LBDA6-_318a-jCGW96zxXKMm8clDTKpE8w75KG-FY",
                    "BJBDU1P1H21IwIdT2brKkPqbQR0Zl0TIHf7Bz_OO9jaNgIwydMkxt4GpBmkYoprZ_DHUGOrno2faB7pmTR7HhuI",
                    "BJFF8j-dH7pDEw_U347w2CBM6xYM8Dk5fPPAktjib-opOqzvvbsER-WDHM4ONCSBf9O_obAHzCyygxmtpktDuiE",
                    "BDKyWBvLbyZ-jMueORl3JwJnnEpCiZdN7yUvT0vOyjwpPBCDf6zfL4RWzvSkhAAFnwOni_1tQSl8dfXHbXqXsQ8",
                    "BDXyZZnrl0tc2jdC5I61JjwkjK2kr7uet9tZjt8StTiJTAQQmnVOYBgbtP08PWDbecxnHghx3kJ8QXq1XE68y8c",
                    "BFX68cb97m9_sweGdOVavFM3j5ot6gveg6xT4BtGahfGhKib-zdZyO9pwvv1cBda9ahkSzo1BQ4NVXp9qRyqVGU",
                    "BNhngQqTT1bPKxGuB6FhbPTAeNVFl8PKGGSGo5W06xWIReutm6ix6JPivqnbvkydY-1uDQTr-5e6t70G01Bb5JA"
                }
                .ToDictionary(_ => keyId++, CryptoUtils.WebSafe64ToBytes);
        }

        private static readonly Dictionary<int, byte[]> KeeperPublicKeys = InitKeeperKeys();

        private static TransmissionKey GenerateTransmissionKey(IKeyValueStorage storage, bool oidc = false)
        {
            var transmissionKey = TransmissionKeyStub == null
                ? CryptoUtils.GetRandomBytes(32)
                : TransmissionKeyStub(32);
            int keyNumber;
            if (oidc)
            {
                // A federated configuration may be read-only, so the id comes from Oidc.ServerKeyId, which writes nothing.
                keyNumber = Oidc.ServerKeyId(storage, KeeperPublicKeys.ContainsKey, DefaultServerKeyId);
            }
            else
            {
                var keyNumberString = storage.GetString(KeyServerPubicKeyId);
                keyNumber = keyNumberString == null ? DefaultServerKeyId : int.Parse(keyNumberString);
            }
            if (!KeeperPublicKeys.TryGetValue(keyNumber, out var keeperPublicKey))
            {
                throw new Exception($"Key number {keyNumber} is not supported");
            }

            var encryptedKey = CryptoUtils.PublicEncrypt(transmissionKey, keeperPublicKey);
            return new TransmissionKey(keyNumber, transmissionKey, encryptedKey);
        }

        public static GetRandomBytesFunction TransmissionKeyStub { get; set; }

        private static EncryptedPayload EncryptAndSignPayload<T>(IKeyValueStorage storage,
            TransmissionKey transmissionKey, T payload)
        {
            var payloadBytes = JsonUtils.SerializeJson(payload);
            var encryptedPayload = CryptoUtils.Encrypt(payloadBytes, transmissionKey.Key);
            var privateKey = storage.GetBytes(KeyPrivateKey);
            if (privateKey == null)
            {
                throw new Exception("Private key is missing from the storage");
            }

            var signatureBase = transmissionKey.EncryptedKey.Concat(encryptedPayload).ToArray();
            var signature = CryptoUtils.Sign(signatureBase, privateKey);
            return new EncryptedPayload(encryptedPayload, signature);
        }

        public static async Task<KeeperHttpResponse> CachingPostFunction(string url, TransmissionKey transmissionKey, EncryptedPayload payload, string proxyUrl = null)
        {
            try
            {
                var response = await PostFunction(url, transmissionKey, payload, false, proxyUrl);
                if (!response.IsError)
                {
                    CacheStorage.SaveCachedValue(transmissionKey.Key.Concat(response.Data).ToArray());
                }

                return response;
            }
            catch (Exception)
            {
                var cachedData = CacheStorage.GetCachedValue();
                var cachedTransmissionKey = cachedData.Take(32).ToArray();
                transmissionKey.Key = cachedTransmissionKey;
                var data = cachedData.Skip(32).ToArray();
                return new KeeperHttpResponse(data, false, 200);
            }
        }

        private static byte[] StreamToBytes(Stream stream)
        {
            using var memoryStream = new MemoryStream();
            stream.CopyTo(memoryStream);
            return memoryStream.ToArray();
        }

        public static async Task<KeeperHttpResponse> PostFunction(string url, TransmissionKey transmissionKey, EncryptedPayload payload, bool allowUnverifiedCertificate, string proxyUrl = null)
        {
            var request = (HttpWebRequest)WebRequest.Create(url);
            if (allowUnverifiedCertificate)
            {
                request.ServerCertificateValidationCallback += (_, _, _, _) => true;
            }

            ApplyProxyUrl(request, proxyUrl);

            request.ContentType = "application/octet-stream";
            request.Headers["PublicKeyId"] = transmissionKey.PublicKeyId.ToString();
            request.Headers["TransmissionKey"] = CryptoUtils.BytesToBase64(transmissionKey.EncryptedKey);
            // A federated (OIDC) request carries an encrypted bearer token and no signature.
            request.Headers["Authorization"] = payload.Authorization ?? $"Signature {CryptoUtils.BytesToBase64(payload.Signature)}";
            request.Method = "POST";

            HttpWebResponse response;
            try
            {
                using (var requestStream = request.GetRequestStream())
                {
                    await requestStream.WriteAsync(payload.Payload, 0, payload.Payload.Length);
                }

                response = (HttpWebResponse)request.GetResponse();
            }
            catch (WebException e)
            {
                if (e.Response == null) throw;
                var errorResponseStream = ((HttpWebResponse)e.Response).GetResponseStream();
                if (errorResponseStream == null)
                {
                    throw new InvalidOperationException("Response was expected but not received");
                }

                return new KeeperHttpResponse(StreamToBytes(errorResponseStream), true, (int)((HttpWebResponse)e.Response).StatusCode);
            }

            using var responseStream = response.GetResponseStream();
            return new KeeperHttpResponse(StreamToBytes(responseStream), false, (int)response.StatusCode);
        }

        /// <summary>
        /// If <paramref name="data"/> is a backend throttle error (result_code/error == "throttled")
        /// returns its retry_after in seconds (>= 0); otherwise null so the caller falls through to
        /// normal error handling. Non-JSON / non-object bodies return null.
        /// </summary>
        internal static double? ParseThrottle(byte[] data)
        {
            if (data == null || data.Length == 0) return null;
            try
            {
                using var doc = JsonDocument.Parse(data);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object) return null;
                string resultCode = null;
                if (root.TryGetProperty("result_code", out var rcEl) && rcEl.ValueKind == JsonValueKind.String)
                    resultCode = rcEl.GetString();
                else if (root.TryGetProperty("error", out var errEl) && errEl.ValueKind == JsonValueKind.String)
                    resultCode = errEl.GetString();
                if (resultCode != "throttled") return null;
                double retryAfter = 0;
                if (root.TryGetProperty("retry_after", out var raEl))
                {
                    if (raEl.ValueKind == JsonValueKind.Number) retryAfter = raEl.GetDouble();
                    else if (raEl.ValueKind == JsonValueKind.String && double.TryParse(raEl.GetString(),
                        System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var parsed)) retryAfter = parsed;
                }
                return Math.Max(retryAfter, 0);
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Returns true for the HTTP statuses that the SDK treats as a throttle response: 429 and
        /// 403. The SDK does not retry a throttle body on any other status.
        /// </summary>
        private static bool IsThrottleStatus(int statusCode)
        {
            return statusCode == 429 || statusCode == 403;
        }

        /// <summary>
        /// Returns the wait in milliseconds for a 0-based attempt. A retry_after value above 0 (in
        /// seconds) is the base. Otherwise the base is BaseThrottleDelaySec * 2**attempt (11, 22, 44,
        /// 88, 176 s). The base has a cap of MaxThrottleDelaySec. The method then adds a jitter of
        /// 0 to +25%. It clamps the jitter to that range, so the wait is never shorter than its base.
        /// </summary>
        internal static int ThrottleDelayMs(int attempt, double retryAfter, double? jitter = null)
        {
            var baseSec = retryAfter > 0 ? retryAfter : BaseThrottleDelaySec * Math.Pow(2, attempt);
            if (baseSec > MaxThrottleDelaySec) baseSec = MaxThrottleDelaySec;
            var jitterFraction = jitter ?? ThrottleJitter();
            // A comparison with NaN is false, so a NaN jitter counts as 0.
            if (!(jitterFraction > 0)) jitterFraction = 0;
            else if (jitterFraction > MaxThrottleJitter) jitterFraction = MaxThrottleJitter;
            return (int)((baseSec + baseSec * jitterFraction) * 1000);
        }

        /// <summary>
        /// Returns a copy of <paramref name="options"/> for the follow-up request after a first bind.
        /// The SDK does not use the result of that request. Its throttle waits have a limit of
        /// MaxFollowUpWaitSec in total. The throttle sleep of the copy throws a
        /// <see cref="KeeperThrottleException"/> when the next wait passes the limit. Every other
        /// setting of the copy is the same as in <paramref name="options"/>.
        /// </summary>
        internal static SecretsManagerOptions WithFollowUpWaitCap(SecretsManagerOptions options)
        {
            var throttleSleep = options.ThrottleSleep ?? (ms => Task.Delay(ms));
            var remainingMs = MaxFollowUpWaitSec * 1000;
            return new SecretsManagerOptions(options.Storage, options.QueryFunction, options.AllowUnverifiedCertificate, options.ProxyUrl, ms =>
            {
                if (ms > remainingMs)
                {
                    throw new KeeperThrottleException($"Request throttled by Keeper backend; the next wait passes the limit of {MaxFollowUpWaitSec} s");
                }

                remainingMs -= ms;
                return throttleSleep(ms);
            })
            {
                OidcToken = options.OidcToken,
                OidcTokenFunction = options.OidcTokenFunction,
            };
        }

        private static async Task<byte[]> PostQuery<T>(SecretsManagerOptions options, string path, T payload)
        {
            // A federated (OIDC) configuration is checked before any request: a mistyped authType, a
            // missing clientId or appKey, or both token options set is an error.
            var oidc = Oidc.CheckConfig(options.Storage);
            if (oidc)
            {
                Oidc.CheckTokenOptions(options);
                Oidc.WarnMissingOwnerKeyOnce(options.Storage);
            }
            else if (options.OidcToken != null || options.OidcTokenFunction != null)
            {
                Oidc.WarnIgnoredTokenOptionOnce(options.Storage);
            }

            var hostName = options.Storage.GetString(KeyHostname);
            if (hostName == null)
            {
                throw new Exception("hostname is missing from the storage");
            }

            var url = $"https://{hostName}/api/rest/sm/v1/{path}";
            var throttleSleep = options.ThrottleSleep ?? (ms => Task.Delay(ms));
            var throttleAttempt = 0;
            var keyRotations = 0;
            while (true)
            {
                var transmissionKey = GenerateTransmissionKey(options.Storage, oidc);
                EncryptedPayload encryptedPayload;
                string oidcToken = null;
                string oidcTokenSource = null;
                if (oidc)
                {
                    // The token is resolved again for every attempt, so a rotated token is never reused.
                    (oidcToken, oidcTokenSource) = await Oidc.ResolveToken(options);
                    encryptedPayload = Oidc.EncryptWithBearer(JsonUtils.SerializeJson(payload), transmissionKey, oidcToken);
                }
                else
                {
                    encryptedPayload = EncryptAndSignPayload(options.Storage, transmissionKey, payload);
                }
                var response = options.QueryFunction == null
                    ? await PostFunction(url, transmissionKey, encryptedPayload, options.AllowUnverifiedCertificate, options.ProxyUrl)
                    : await options.QueryFunction(url, transmissionKey, encryptedPayload, options.ProxyUrl);
                if (response.IsError)
                {
                    // Throttle retry with exponential backoff and jitter. This check runs before the
                    // key rotation check, so the rotation path is unchanged. The SDK retries only a
                    // throttle body on an HTTP 429 or 403 response (see IsThrottleStatus).
                    if (IsThrottleStatus(response.StatusCode))
                    {
                        var retryAfter = ParseThrottle(response.Data);
                        if (retryAfter.HasValue)
                        {
                            if (throttleAttempt >= MaxThrottleRetries)
                            {
                                throw new KeeperThrottleException($"Request throttled by Keeper backend; exhausted {MaxThrottleRetries} retries");
                            }
                            var delayMs = ThrottleDelayMs(throttleAttempt, retryAfter.Value);
                            Console.Error.WriteLine(FormattableString.Invariant($"WARNING: Request throttled (attempt {throttleAttempt + 1}/{MaxThrottleRetries}); retrying in {delayMs / 1000.0:F1}s"));
                            await throttleSleep(delayMs);
                            throttleAttempt++;
                            continue;
                        }
                    }

                    KeeperError error = null;
                    try
                    {
                        error = JsonSerializer.Deserialize<KeeperError>(response.Data);
                    }
                    catch
                    {
                        // ignored
                    }

                    if (error?.error == "key")
                    {
                        keyRotations++;
                        if (keyRotations > MaxKeyRotationRetries)
                        {
                            throw new Exception($"The server public key rotation did not complete after {MaxKeyRotationRetries} attempts");
                        }

                        if (oidc)
                        {
                            if (!KeeperPublicKeys.ContainsKey(error.key_id))
                            {
                                throw new Exception($"The server asked for public key id {error.key_id}, which this SDK version does not support");
                            }
                            Oidc.KeepServerKeyId(options.Storage, error.key_id);
                            continue;
                        }

                        try
                        {
                            options.Storage.SaveString(KeyServerPubicKeyId, error.key_id.ToString());
                            continue;
                        }
                        catch
                        {
                            // ignored: the server reply is thrown below, as before
                        }
                    }

                    if (oidc)
                    {
                        throw Oidc.Rejection(response.StatusCode, response.Data, oidcTokenSource, oidcToken, hostName);
                    }

                    throw new Exception(CryptoUtils.BytesToString(response.Data));
                }

                return response.Data.Length == 0
                    ? response.Data
                    : CryptoUtils.Decrypt(response.Data, transmissionKey.Key);
            }
        }

        private static void ApplyProxyUrl(HttpWebRequest request, string proxyUrl)
        {
            if (!string.IsNullOrEmpty(proxyUrl))
            {
                request.Proxy = new WebProxy(proxyUrl);

                // Check if proxyUrl contains credentials (e.g., http://user:pass@host:port)
                var uri = new Uri(proxyUrl);
                if (!string.IsNullOrEmpty(uri.UserInfo))
                {
                    var userInfo = uri.UserInfo.Split(':');
                    if (userInfo.Length == 2)
                    {
                        request.Proxy.Credentials = new NetworkCredential(userInfo[0], userInfo[1]);
                    }
                }
            }
        }
    }
}
