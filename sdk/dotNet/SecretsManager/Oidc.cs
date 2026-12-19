using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace SecretsManager
{
    // Federated (OIDC) clients.
    //
    // A configuration whose authType is "oauth" belongs to a federated client. It has a clientId and an
    // appKey but no private key. Instead of signing each request, the SDK sends an OIDC token that the
    // identity provider bound to the client issued (for example GitHub Actions or a Kubernetes
    // ServiceAccount). The token is encrypted with the request's transmission key and sent as
    // "Authorization: EncryptedBearer <base64>". It is never sent in the clear.

    /// <summary>
    /// Names and limits of federated (OIDC) client authentication.
    /// </summary>
    public static class OidcAuth
    {
        /// <summary>The authType value that marks a federated (OIDC) configuration.</summary>
        public const string AuthTypeOidc = "oauth";

        /// <summary>
        /// Names a file that holds the OIDC token. The SDK reads it before every request, so a token that
        /// the platform rotates in place (a Kubernetes projected ServiceAccount token, for example) is
        /// picked up on the next request.
        /// </summary>
        public const string EnvTokenFile = "KSM_OIDC_TOKEN_FILE";

        /// <summary>Holds the OIDC token itself. The SDK reads it only when KSM_OIDC_TOKEN_FILE is not set.</summary>
        public const string EnvToken = "KSM_OIDC_TOKEN";

        /// <summary>The largest token the SDK sends, in characters. A token file may not be larger, in bytes.</summary>
        public const int MaxTokenLength = 16384;

        /// <summary>
        /// Returns true when the storage holds a federated (OIDC) configuration: its authType is exactly
        /// "oauth". A case or space variant of "oauth" returns false here, and every request with that
        /// configuration fails, so the SDK never signs a request for a mistyped federated configuration.
        /// </summary>
        public static bool IsOidcConfig(IKeyValueStorage storage)
        {
            return storage?.GetString(Oidc.KeyAuthType) == AuthTypeOidc;
        }
    }

    /// <summary>
    /// The SDK throws this exception when a federated (OIDC) configuration or its token cannot be used.
    /// It throws it before it sends a request. The message names the token source (an option or an
    /// environment variable) and never contains the token, the token file path, or the file content.
    /// </summary>
    public class KeeperOidcException : Exception
    {
        /// <summary>Where the SDK read the token, or null when the error is not about a token source.</summary>
        public string TokenSource { get; }

        public KeeperOidcException(string message) : base(message)
        {
        }

        public KeeperOidcException(string message, string tokenSource, Exception innerException = null) : base(message, innerException)
        {
            TokenSource = tokenSource;
        }
    }

    /// <summary>
    /// The SDK throws this exception when the Keeper server rejects a request that carried an OIDC token.
    /// It keeps the HTTP status and the server's error code and message, names the token source, and
    /// adds a hint for the known rejections. The message never contains the token.
    /// </summary>
    public class KeeperOidcRequestException : KeeperOidcException
    {
        /// <summary>The HTTP status of the server's reply.</summary>
        public int StatusCode { get; }

        /// <summary>The server's error code ("error" or "result_code"), or null when the reply has none.</summary>
        public string ErrorCode { get; }

        /// <summary>The server's "message", or null when the reply has none.</summary>
        public string ServerMessage { get; }

        /// <summary>What to check for a known rejection, or null.</summary>
        public string Hint { get; }

        public KeeperOidcRequestException(string message, int statusCode, string errorCode, string serverMessage, string tokenSource, string hint)
            : base(message, tokenSource)
        {
            StatusCode = statusCode;
            ErrorCode = errorCode;
            ServerMessage = serverMessage;
            Hint = hint;
        }
    }

    internal static class Oidc
    {
        internal const string KeyAuthType = "authType";
        internal const string SourceFunction = "SecretsManagerOptions.OidcTokenFunction";
        internal const string SourceOption = "SecretsManagerOptions.OidcToken";

        private const string TokenRule = "three base64url parts, at most 16384 characters";
        private const string FilePrefix = "The file named by " + OidcAuth.EnvTokenFile;

        private static readonly Regex TokenShape = new Regex(@"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z", RegexOptions.CultureInvariant);

        // ---------------------------------------------------------------- configuration

        // Returns true for a federated configuration and checks it. Only the exact value "oauth" counts.
        // A case or space variant is an error, so the SDK never signs a request for a mistyped federated
        // configuration. A federated configuration without clientId or appKey is an error before any
        // request or key export.
        internal static bool CheckConfig(IKeyValueStorage storage)
        {
            var authType = storage.GetString(KeyAuthType);
            if (authType == OidcAuth.AuthTypeOidc)
            {
                if (string.IsNullOrWhiteSpace(storage.GetString("clientId")))
                {
                    throw new KeeperOidcException("The OIDC configuration is missing clientId");
                }
                if (string.IsNullOrWhiteSpace(storage.GetString("appKey")))
                {
                    throw new KeeperOidcException("The OIDC configuration is missing appKey");
                }
                return true;
            }
            if (authType != null && authType.Trim().ToLowerInvariant() == OidcAuth.AuthTypeOidc)
            {
                throw new KeeperOidcException("The authType in the configuration must be 'oauth' in lowercase, with no spaces");
            }
            return false;
        }

        // Refuses a one-time token for a federated or mistyped federated configuration, before anything
        // is written into it.
        internal static void RefuseOneTimeToken(IKeyValueStorage storage)
        {
            var authType = storage.GetString(KeyAuthType);
            if (authType != null && authType.Trim().ToLowerInvariant() == OidcAuth.AuthTypeOidc)
            {
                throw new KeeperOidcException("A one-time token cannot be used with a federated (authType 'oauth') configuration");
            }
        }

        // Per-storage state: a federated client is identified by its storage, as the JavaScript SDK does.
        private sealed class State
        {
            internal readonly object Lock = new object();
            internal bool HasUnsavedKeyId;
            internal string UnsavedStored;
            internal int UnsavedRotated;
            internal bool UnsavedWarned;
            internal bool OwnerKeyWarned;
            internal bool IgnoredOptionWarned;
        }

        private static readonly ConditionalWeakTable<IKeyValueStorage, State> States = new ConditionalWeakTable<IKeyValueStorage, State>();

        private static State StateOf(IKeyValueStorage storage) => States.GetValue(storage, _ => new State());

        private static bool Once(IKeyValueStorage storage, Func<State, bool> get, Action<State> set)
        {
            var state = StateOf(storage);
            lock (state.Lock)
            {
                if (get(state))
                {
                    return false;
                }
                set(state);
                return true;
            }
        }

        internal static void WarnMissingOwnerKeyOnce(IKeyValueStorage storage)
        {
            if (string.IsNullOrWhiteSpace(storage.GetString("appOwnerPublicKey"))
                && Once(storage, s => s.OwnerKeyWarned, s => s.OwnerKeyWarned = true))
            {
                Console.Error.WriteLine("WARNING: The OIDC configuration has no appOwnerPublicKey. Reads work, but creating records in classic shared folders and uploading files will fail.");
            }
        }

        internal static void WarnIgnoredTokenOptionOnce(IKeyValueStorage storage)
        {
            if (Once(storage, s => s.IgnoredOptionWarned, s => s.IgnoredOptionWarned = true))
            {
                Console.Error.WriteLine("WARNING: An OIDC token option is set, but the configuration is not a federated (authType 'oauth') configuration. The SDK ignores the token and signs requests.");
            }
        }

        // ---------------------------------------------------------------- server key id

        private static string Normalize(string value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

        // Returns the server public key id for the next federated request. A rotated id that could not be
        // saved applies only while the stored id is still the one the failed save left behind: when the
        // stored id changes later (an operator updates the mounted Secret, say), the stored id wins. An id
        // this SDK doesn't know (written by a newer SDK, say) falls back to the default in memory; the
        // server answers with the id it wants. Nothing is written: the configuration may be read-only.
        internal static int ServerKeyId(IKeyValueStorage storage, Func<int, bool> isKnown, int defaultKeyId)
        {
            var stored = Normalize(storage.GetString("serverPublicKeyId"));
            var state = StateOf(storage);
            lock (state.Lock)
            {
                if (state.HasUnsavedKeyId && state.UnsavedStored == stored)
                {
                    return state.UnsavedRotated;
                }
            }
            return stored != null && int.TryParse(stored, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var id) && isKnown(id)
                ? id
                : defaultKeyId;
        }

        // Saves a server key rotation for a federated configuration. A federated configuration is often
        // mounted read-only (a Kubernetes Secret, for example), so a failed save keeps the new id in memory
        // for this client and logs one warning. The warning holds no exception text, which can name the path.
        internal static void KeepServerKeyId(IKeyValueStorage storage, int keyId)
        {
            var rotated = keyId.ToString(System.Globalization.CultureInfo.InvariantCulture);
            var saveFailed = false;
            try
            {
                storage.SaveString("serverPublicKeyId", rotated);
            }
            catch (Exception)
            {
                saveFailed = true;
            }

            string stored;
            try
            {
                stored = Normalize(storage.GetString("serverPublicKeyId"));
            }
            catch (Exception)
            {
                stored = null;
                saveFailed = true;
            }

            var state = StateOf(storage);
            bool warn;
            lock (state.Lock)
            {
                if (stored == rotated)
                {
                    state.HasUnsavedKeyId = false;
                }
                else
                {
                    state.HasUnsavedKeyId = true;
                    state.UnsavedStored = stored;
                    state.UnsavedRotated = keyId;
                    saveFailed = true;
                }
                warn = saveFailed && !state.UnsavedWarned;
                if (warn)
                {
                    state.UnsavedWarned = true;
                }
            }
            if (warn)
            {
                Console.Error.WriteLine("WARNING: Could not save the serverPublicKeyId to the configuration. The SDK keeps the id in memory only.");
            }
        }

        // ---------------------------------------------------------------- token sources

        // Throws when both token options are set.
        internal static void CheckTokenOptions(SecretsManagerOptions options)
        {
            if (options.OidcToken != null && options.OidcTokenFunction != null)
            {
                throw new KeeperOidcException($"Set {SourceOption} or {SourceFunction}, not both");
            }
        }

        // Returns the token for one request attempt and names its source. The order is the OidcTokenFunction
        // option (called once per attempt), the OidcToken option, the file named by KSM_OIDC_TOKEN_FILE (read
        // before every request), then KSM_OIDC_TOKEN. It runs for every attempt, so a rotated token is never
        // reused. When KSM_OIDC_TOKEN_FILE is set but the file cannot be used, the SDK does not fall back to
        // KSM_OIDC_TOKEN. Errors name the source, never the token, the path or the file content.
        internal static async Task<(string Token, string Source)> ResolveToken(SecretsManagerOptions options)
        {
            CheckTokenOptions(options);
            string token;
            string source;
            if (options.OidcTokenFunction != null)
            {
                source = SourceFunction;
                try
                {
                    var pending = options.OidcTokenFunction();
                    token = pending == null ? null : await pending.ConfigureAwait(false);
                }
                catch (Exception e)
                {
                    // The callback's own exception is kept as the inner exception, not in the message.
                    throw new KeeperOidcException($"The {source} callback failed", source, e);
                }
                if (token == null)
                {
                    throw new KeeperOidcException($"The {source} callback returned no token", source);
                }
            }
            else if (options.OidcToken != null)
            {
                source = SourceOption;
                token = options.OidcToken;
            }
            else if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(OidcAuth.EnvTokenFile)))
            {
                source = OidcAuth.EnvTokenFile;
                token = ReadTokenFile(Environment.GetEnvironmentVariable(OidcAuth.EnvTokenFile).Trim());
            }
            else if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(OidcAuth.EnvToken)))
            {
                source = OidcAuth.EnvToken;
                token = Environment.GetEnvironmentVariable(OidcAuth.EnvToken);
            }
            else
            {
                throw new KeeperOidcException($"No OIDC token source is configured: set {SourceOption} or {SourceFunction}, or set {OidcAuth.EnvTokenFile} or {OidcAuth.EnvToken}");
            }
            return (CheckToken(token, source), source);
        }

        // Trims the token and checks that it is a compact signed JWT.
        internal static string CheckToken(string token, string source)
        {
            token = token.Trim();
            if (token.Length == 0)
            {
                throw new KeeperOidcException($"The OIDC token from {source} is empty", source);
            }
            if (token.Length > OidcAuth.MaxTokenLength || !TokenShape.IsMatch(token))
            {
                throw new KeeperOidcException($"The OIDC token from {source} is not a signed JWT ({TokenRule})", source);
            }
            return token;
        }

        private static KeeperOidcException FileError(string problem) =>
            new KeeperOidcException($"{FilePrefix} {problem}", OidcAuth.EnvTokenFile);

        // Test hooks. On Windows a link reports a size of 0 and there is no FIFO at a path, so the size check
        // before the open is skipped there and the opened file's length is checked instead.
        internal static bool SkipPreOpenSizeCheck = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
        internal static bool ForceBlockingOpen;

        // Reads the token file named by KSM_OIDC_TOKEN_FILE. It must be a regular file of at most
        // MaxTokenLength bytes, including any line end. Symbolic links are followed (a Kubernetes projected
        // token is a link into the volume's current data directory). Errors never contain the path or the
        // file content, and keep no inner exception, whose message could name the path.
        internal static string ReadTokenFile(string path)
        {
            // Check the path before opening it: opening a FIFO for reading blocks until a writer appears.
            try
            {
                if (Directory.Exists(path))
                {
                    throw FileError("is not a regular file");
                }
                if (!SkipPreOpenSizeCheck)
                {
                    // FileInfo.Length of a Unix link is the length of the link itself, so measure its final
                    // target. A FIFO, a socket and a device report a size of 0, so a size of 0 is never opened.
                    // FileInfo.Exists is true for a dangling link, so a link is still resolved below.
                    if (!new FileInfo(path).Exists)
                    {
                        throw FileError("does not exist");
                    }
                    var target = FinalLinkTarget(path);
                    var info = new FileInfo(target);
                    if (Directory.Exists(target))
                    {
                        throw FileError("is not a regular file");
                    }
                    if (!info.Exists)
                    {
                        throw FileError("does not exist");
                    }
                    if (info.Length == 0)
                    {
                        throw FileError("is empty or is not a regular file");
                    }
                    if (info.Length > OidcAuth.MaxTokenLength)
                    {
                        throw FileError($"is larger than {OidcAuth.MaxTokenLength} bytes");
                    }
                }
            }
            catch (KeeperOidcException)
            {
                throw;
            }
            catch (Exception)
            {
                throw FileError("cannot be read");
            }
            return ReadOpenedTokenFile(path);
        }

        private static readonly System.Reflection.MethodInfo ResolveLinkTarget =
            typeof(FileSystemInfo).GetMethod("ResolveLinkTarget", new[] { typeof(bool) });

        private const int MaxLinkHops = 40;

        // Returns the path at the end of a chain of symbolic links, or the path itself when it is not a link.
        // .NET 6 and later resolve it themselves. On an older runtime the SDK reads the links with readlink(2).
        // A link loop throws, and the caller reports that the file cannot be read.
        internal static string FinalLinkTarget(string path)
        {
            if (ResolveLinkTarget != null)
            {
                try
                {
                    var target = (FileSystemInfo)ResolveLinkTarget.Invoke(new FileInfo(path), new object[] { true });
                    return target?.FullName ?? path;
                }
                catch (System.Reflection.TargetInvocationException e) when (e.InnerException is FileNotFoundException || e.InnerException is DirectoryNotFoundException)
                {
                    throw FileError("does not exist");
                }
            }
            var current = path;
            for (var hops = 0; hops < MaxLinkHops; hops++)
            {
                var link = Libc.ReadLink(current);
                if (link == null)
                {
                    return current;
                }
                current = Path.IsPathRooted(link) ? link : Path.Combine(Path.GetDirectoryName(Path.GetFullPath(current)) ?? "", link);
            }
            throw FileError("cannot be read");
        }

        // Opens and reads the token file. The open does not block on a FIFO where the platform allows it,
        // and the open file is checked again, because the path can change after the checks above.
        internal static string ReadOpenedTokenFile(string path)
        {
            var stream = OpenNoBlock(path);
            try
            {
                bool seekable;
                long length;
                try
                {
                    seekable = stream.CanSeek;
                    length = seekable ? stream.Length : -1;
                }
                catch (Exception)
                {
                    seekable = false;
                    length = -1;
                }
                // A FIFO or a socket cannot seek. Nothing is read from it.
                if (!seekable)
                {
                    throw FileError("is not a regular file");
                }
                if (length > OidcAuth.MaxTokenLength)
                {
                    throw FileError($"is larger than {OidcAuth.MaxTokenLength} bytes");
                }

                var buffer = new byte[OidcAuth.MaxTokenLength + 1];
                var total = 0;
                try
                {
                    int read;
                    while (total < buffer.Length && (read = stream.Read(buffer, total, buffer.Length - total)) > 0)
                    {
                        total += read;
                    }
                }
                catch (Exception)
                {
                    throw FileError("cannot be read");
                }
                if (total > OidcAuth.MaxTokenLength)
                {
                    throw FileError($"is larger than {OidcAuth.MaxTokenLength} bytes");
                }
                return Encoding.UTF8.GetString(buffer, 0, total);
            }
            finally
            {
                stream.Dispose();
            }
        }

        // O_RDONLY | O_NONBLOCK | O_CLOEXEC, by platform. Null where the SDK opens the file the usual way.
        private static int? NoBlockFlags()
        {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            {
                switch (RuntimeInformation.ProcessArchitecture)
                {
                    case Architecture.X64:
                    case Architecture.X86:
                    case Architecture.Arm:
                    case Architecture.Arm64:
                        return 0x800 | 0x80000;
                }
                return null;
            }
            if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            {
                return 0x4 | 0x1000000;
            }
            return null;
        }

        // Set by OpenNoBlock: true when the last open used the non-blocking system call. Tests read it.
        internal static bool LastOpenWasNonBlocking;

        private static FileStream OpenNoBlock(string path)
        {
            var flags = NoBlockFlags();
            if (flags.HasValue && !ForceBlockingOpen && Libc.TryOpen(path, flags.Value, out var fd, out var errno))
            {
                if (fd >= 0)
                {
                    LastOpenWasNonBlocking = true;
                    var handle = new SafeFileHandle((IntPtr)fd, true);
                    try
                    {
                        return new FileStream(handle, FileAccess.Read, 1);
                    }
                    catch (Exception)
                    {
                        handle.Dispose();
                        throw FileError("is not a regular file");
                    }
                }
                switch (errno)
                {
                    case 2: // ENOENT
                        throw FileError("does not exist");
                    case 1: // EPERM
                    case 13: // EACCES
                        throw FileError("cannot be read: permission denied");
                    default:
                        throw FileError("cannot be read");
                }
            }

            // No known C library (or Windows): the usual open. The checks before the open keep a FIFO out.
            LastOpenWasNonBlocking = false;
            try
            {
                return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);
            }
            catch (FileNotFoundException)
            {
                throw FileError("does not exist");
            }
            catch (DirectoryNotFoundException)
            {
                throw FileError("does not exist");
            }
            catch (UnauthorizedAccessException)
            {
                throw FileError("cannot be read: permission denied");
            }
            catch (Exception)
            {
                throw FileError("cannot be read");
            }
        }

        // open(2) and readlink(2) from the C library. DllImport needs a constant library name, so each C
        // library the SDK knows has its own entry: glibc, musl (Alpine names it by architecture), then plain
        // "libc", which is the macOS libSystem. The first one that loads is kept.
        internal static class Libc
        {
            private sealed class Library
            {
                internal Func<string, int, int> Open;
                internal Func<string, byte[], IntPtr> ReadLink;
            }

            [DllImport("libc.so.6", EntryPoint = "open", SetLastError = true)]
            private static extern int GlibcOpen([MarshalAs(UnmanagedType.LPStr)] string path, int flags);
            [DllImport("libc.so.6", EntryPoint = "readlink", SetLastError = true)]
            private static extern IntPtr GlibcReadLink([MarshalAs(UnmanagedType.LPStr)] string path, byte[] buffer, UIntPtr size);

            [DllImport("libc.musl-x86_64.so.1", EntryPoint = "open", SetLastError = true)]
            private static extern int MuslX64Open([MarshalAs(UnmanagedType.LPStr)] string path, int flags);
            [DllImport("libc.musl-x86_64.so.1", EntryPoint = "readlink", SetLastError = true)]
            private static extern IntPtr MuslX64ReadLink([MarshalAs(UnmanagedType.LPStr)] string path, byte[] buffer, UIntPtr size);

            [DllImport("libc.musl-aarch64.so.1", EntryPoint = "open", SetLastError = true)]
            private static extern int MuslArm64Open([MarshalAs(UnmanagedType.LPStr)] string path, int flags);
            [DllImport("libc.musl-aarch64.so.1", EntryPoint = "readlink", SetLastError = true)]
            private static extern IntPtr MuslArm64ReadLink([MarshalAs(UnmanagedType.LPStr)] string path, byte[] buffer, UIntPtr size);

            [DllImport("libc.musl-armv7.so.1", EntryPoint = "open", SetLastError = true)]
            private static extern int MuslArmv7Open([MarshalAs(UnmanagedType.LPStr)] string path, int flags);
            [DllImport("libc.musl-armv7.so.1", EntryPoint = "readlink", SetLastError = true)]
            private static extern IntPtr MuslArmv7ReadLink([MarshalAs(UnmanagedType.LPStr)] string path, byte[] buffer, UIntPtr size);

            [DllImport("libc.musl-armhf.so.1", EntryPoint = "open", SetLastError = true)]
            private static extern int MuslArmhfOpen([MarshalAs(UnmanagedType.LPStr)] string path, int flags);
            [DllImport("libc.musl-armhf.so.1", EntryPoint = "readlink", SetLastError = true)]
            private static extern IntPtr MuslArmhfReadLink([MarshalAs(UnmanagedType.LPStr)] string path, byte[] buffer, UIntPtr size);

            [DllImport("libc.musl-x86.so.1", EntryPoint = "open", SetLastError = true)]
            private static extern int MuslX86Open([MarshalAs(UnmanagedType.LPStr)] string path, int flags);
            [DllImport("libc.musl-x86.so.1", EntryPoint = "readlink", SetLastError = true)]
            private static extern IntPtr MuslX86ReadLink([MarshalAs(UnmanagedType.LPStr)] string path, byte[] buffer, UIntPtr size);

            [DllImport("libc", EntryPoint = "open", SetLastError = true)]
            private static extern int PlainOpen([MarshalAs(UnmanagedType.LPStr)] string path, int flags);
            [DllImport("libc", EntryPoint = "readlink", SetLastError = true)]
            private static extern IntPtr PlainReadLink([MarshalAs(UnmanagedType.LPStr)] string path, byte[] buffer, UIntPtr size);

            private static readonly Library[] Candidates = BuildCandidates();

            // The index of the first library that loaded, -1 before the first call, -2 when none loads.
            private static int _selected = -1;

            private static Library[] BuildCandidates()
            {
                var list = new System.Collections.Generic.List<Library>();
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                {
                    list.Add(new Library { Open = GlibcOpen, ReadLink = (p, b) => GlibcReadLink(p, b, (UIntPtr)b.Length) });
                    switch (RuntimeInformation.ProcessArchitecture)
                    {
                        case Architecture.X64:
                            list.Add(new Library { Open = MuslX64Open, ReadLink = (p, b) => MuslX64ReadLink(p, b, (UIntPtr)b.Length) });
                            break;
                        case Architecture.Arm64:
                            list.Add(new Library { Open = MuslArm64Open, ReadLink = (p, b) => MuslArm64ReadLink(p, b, (UIntPtr)b.Length) });
                            break;
                        case Architecture.Arm:
                            list.Add(new Library { Open = MuslArmv7Open, ReadLink = (p, b) => MuslArmv7ReadLink(p, b, (UIntPtr)b.Length) });
                            list.Add(new Library { Open = MuslArmhfOpen, ReadLink = (p, b) => MuslArmhfReadLink(p, b, (UIntPtr)b.Length) });
                            break;
                        case Architecture.X86:
                            list.Add(new Library { Open = MuslX86Open, ReadLink = (p, b) => MuslX86ReadLink(p, b, (UIntPtr)b.Length) });
                            break;
                    }
                    list.Add(new Library { Open = PlainOpen, ReadLink = (p, b) => PlainReadLink(p, b, (UIntPtr)b.Length) });
                }
                else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                {
                    list.Add(new Library { Open = PlainOpen, ReadLink = (p, b) => PlainReadLink(p, b, (UIntPtr)b.Length) });
                }
                return list.ToArray();
            }

            // Calls the first C library that loads. Returns false when none does.
            private static bool TryCall<T>(Func<Library, T> call, out T result)
            {
                var selected = _selected;
                if (selected != -2)
                {
                    for (var i = selected >= 0 ? selected : 0; i < Candidates.Length; i++)
                    {
                        try
                        {
                            result = call(Candidates[i]);
                            _selected = i;
                            return true;
                        }
                        catch (Exception e) when (e is DllNotFoundException || e is EntryPointNotFoundException || e is BadImageFormatException)
                        {
                            // Not this C library: try the next one.
                        }
                    }
                    _selected = -2;
                }
                result = default;
                return false;
            }

            internal static bool TryOpen(string path, int flags, out int fd, out int errno)
            {
                var ok = TryCall(library =>
                {
                    var opened = library.Open(path, flags);
                    return (opened, Marshal.GetLastWin32Error());
                }, out var result);
                fd = result.Item1;
                errno = result.Item2;
                return ok;
            }

            // The target of a symbolic link, or null when the path is not a link or no C library loads.
            internal static string ReadLink(string path)
            {
                var buffer = new byte[4096];
                if (!TryCall(library => (long)library.ReadLink(path, buffer), out var length) || length <= 0 || length >= buffer.Length)
                {
                    return null;
                }
                return Encoding.UTF8.GetString(buffer, 0, (int)length);
            }

            // True once a C library has loaded. Tests read it.
            internal static bool Loaded => _selected >= 0;
        }

        // ---------------------------------------------------------------- request and errors

        // Encrypts the payload and the token with the attempt's transmission key, with the same AES-GCM
        // routine. A federated client has no private key, so nothing is signed.
        internal static EncryptedPayload EncryptWithBearer(byte[] payloadBytes, TransmissionKey transmissionKey, string token)
        {
            var encryptedPayload = CryptoUtils.Encrypt(payloadBytes, transmissionKey.Key);
            var encryptedToken = CryptoUtils.Encrypt(Encoding.UTF8.GetBytes(token), transmissionKey.Key);
            return new EncryptedPayload(encryptedPayload, null, "EncryptedBearer " + CryptoUtils.BytesToBase64(encryptedToken));
        }

        private const int MaxServerMessageLength = 300;
        private const int MaxServerCodeLength = 100;

        // Builds the exception for a server rejection of a federated request. The server's code and
        // message are kept (shortened), any copy of the token is removed from them, and the token source
        // and a hint are added.
        internal static KeeperOidcRequestException Rejection(int statusCode, byte[] body, string source, string token, string host)
        {
            string code = null;
            string message = null;
            try
            {
                using var doc = JsonDocument.Parse(body ?? Array.Empty<byte>());
                var root = doc.RootElement;
                if (root.ValueKind == JsonValueKind.Object)
                {
                    if (root.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.String)
                        code = e.GetString();
                    else if (root.TryGetProperty("result_code", out var rc) && rc.ValueKind == JsonValueKind.String)
                        code = rc.GetString();
                    if (root.TryGetProperty("message", out var m) && m.ValueKind == JsonValueKind.String)
                        message = m.GetString();
                }
            }
            catch (Exception)
            {
                // Not JSON (an HTML page from a proxy, say): no code and no message.
            }

            code = Shorten(Scrub(code, token), MaxServerCodeLength);
            message = Shorten(Scrub(message, token), MaxServerMessageLength);

            var hint = Hint(message, host);
            if (hint == null && statusCode == 400 && code == null)
            {
                hint = "A 400 reply without a Keeper error code can mean that the request headers are too large. Check the size of the OIDC token.";
            }

            var text = new StringBuilder();
            text.Append("The server rejected the OIDC request (HTTP ")
                .Append(statusCode.ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Append(", ").Append(code ?? "no error code").Append(')');
            if (message != null)
            {
                text.Append(": ").Append(message.TrimEnd('.'));
            }
            text.Append(". The SDK sent the token from ").Append(source).Append('.');
            if (hint != null)
            {
                text.Append(' ').Append(hint);
            }
            return new KeeperOidcRequestException(text.ToString(), statusCode, code, message, source, hint);
        }

        private static string Hint(string message, string host)
        {
            switch (message)
            {
                case "Token is invalid":
                    return $"Check the token's issuer (iss), subject (sub), audience (aud, which must be https://{host}) and expiry (exp) against the federated client.";
                case "Unable to verify token":
                    return "Keeper could not fetch the issuer's signing keys (the OIDC discovery document or the JWKS URI) over public HTTPS.";
                case "Federated authentication is not available":
                    return "Federated authentication is not enabled on this Keeper server.";
                case "Federated authentication is only allowed for general clients":
                case "Secrets Manager access is not allowed for this client":
                case "Vault session is not available for this client":
                    return "Check the federated client settings with your Keeper administrator.";
            }
            return null;
        }

        private static string Shorten(string value, int max)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }
            value = value.Trim();
            return value.Length > max ? value.Substring(0, max).TrimEnd() : value;
        }

        // Removes the token, and each of its three parts, from server text. The server has no reason to
        // echo the token, but the SDK must never put it in an exception message.
        private static string Scrub(string value, string token)
        {
            if (value == null || string.IsNullOrEmpty(token))
            {
                return value;
            }
            value = value.Replace(token, "[token]");
            foreach (var part in token.Split('.'))
            {
                if (part.Length >= 8)
                {
                    value = value.Replace(part, "[token]");
                }
            }
            return value;
        }
    }
}
