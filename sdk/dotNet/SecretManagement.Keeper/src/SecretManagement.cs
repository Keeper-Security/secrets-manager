using SecretsManager;
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace SecretManagement.Keeper
{
    public static class Client
    {
        public static async Task<KeeperResult> GetVaultConfigFromToken(string oneTimeToken)
        {
            var storage = new InMemoryStorage();
            SecretsManagerClient.InitializeStorage(storage, oneTimeToken);
            try
            {
                await SecretsManagerClient.GetSecrets(ThrottleSleep.CreateOptions(storage), new string[] { new string('A', 22) });
            }
            catch (Exception e)
            {
                return KeeperResult.Error(e.Message);
            }

            return KeeperResult.Ok(storage.AsHashTable());
        }

        public static async Task<KeeperResult> GetVaultConfigFromConfigString(string config)
        {
            var storage = new InMemoryStorage(config);
            try
            {
                await SecretsManagerClient.GetSecrets(ThrottleSleep.CreateOptions(storage), new string[] { new string('A', 22) });
            }
            catch (Exception e)
            {
                return KeeperResult.Error(e.Message);
            }

            return KeeperResult.Ok(storage.AsHashTable());
        }

        public class KeeperResult
        {
            private object result;
            public bool IsFailure { get; private set; }
            public object Data => result;
            public string ErrorMessage => result as string;

            private KeeperResult()
            {
            }

            public static KeeperResult Ok(object result = null)
            {
                return new KeeperResult
                {
                    result = result
                };
            }

            public static KeeperResult Error(string errorMsg)
            {
                return new KeeperResult
                {
                    result = errorMsg,
                    IsFailure = true
                };
            }
        }

        private const char EscapeChar = '\\';
        private static readonly char[] EscapedChars = { '\\', '.' };
        private static string[] ParseQuery(string query)
        {
            // escape char to be used only in title and only when title has dot(s)
            if (string.IsNullOrEmpty(query)) return new string[] { "" };
            if (!query.Contains('.') || !query.Contains(EscapeChar)) return query.Split(new[] { '.' }, 2);

            int pos = 0;
            bool inEscSequence = query[pos].Equals(EscapeChar);
            StringBuilder title = inEscSequence ? new StringBuilder() : new StringBuilder(query[pos].ToString());
            while (++pos <= query.Length)
            {
                if (pos >= query.Length)
                {
                    // unfinished escape sequence - treat last EscapeChar as regular character
                    if (inEscSequence) title.Append(EscapeChar);
                    break;
                }
                if (inEscSequence)
                {
                    // \N (where N not in EscapedChars) is bad esc sequence but treat \ as single non esc char
                    if (!EscapedChars.Contains(query[pos]))
                        title.Append(EscapeChar);
                    title.Append(query[pos]);
                    inEscSequence = false;
                }
                else
                {
                    inEscSequence = query[pos].Equals(EscapeChar);
                    if (!inEscSequence)
                    {
                        if ('.'.Equals(query[pos])) break;
                        title.Append(query[pos]);
                    }
                }
            }

            // return cleaned up title with escape chars removed
            if (pos >= query.Length) return new string[] { title.ToString() };
            return new string[] { title.ToString(), query.Substring(pos + 1) };
        }

        // Vault clients write label "" (not null) on standard fields, so `label ?? type` would never fall back to the type.
        internal static string FieldName(KeeperRecordField field)
        {
            return string.IsNullOrEmpty(field.label) ? field.type : field.label;
        }

        // A field with a label comes first in the lookup order.
        // A field with an empty label comes after it. The type is the name of this field.
        // A field with a null or empty label and a null type has no name. A lookup skips this field.
        private static IEnumerable<KeeperRecordField> FieldLookupOrder(IEnumerable<KeeperRecordField> fields)
        {
            return fields
                .Where(x => FieldName(x) != null)
                .OrderBy(x => string.IsNullOrEmpty(x.label) ? 1 : 0);
        }

        // This method returns the first field with this name that has a value.
        // If no field with this name has a value, it returns the first field with this name.
        // A name that has the same letter case as the requested name comes first.
        // A name that has a different letter case comes after it.
        internal static KeeperRecordField FindRecordField(KeeperRecordData data, string fieldName)
        {
            var matches = FieldLookupOrder(data.fields.Concat(data.custom ?? Enumerable.Empty<KeeperRecordField>()))
                .Where(x => FieldName(x).Equals(fieldName, StringComparison.OrdinalIgnoreCase))
                .OrderBy(x => FieldName(x) == fieldName ? 0 : 1)
                .ToList();
            return matches.FirstOrDefault(x => x.value != null && x.value.Length > 0) ?? matches.FirstOrDefault();
        }

        internal static KeeperRecordField FindSettableField(KeeperRecordData data, string fieldName)
        {
            var field = FindRecordField(data, fieldName);
            return field == null || field.value == null || field.value.Length == 0 ? null : field;
        }

        public static async Task<object> GetSecret(string name, Hashtable config)
        {
            var (records, _) = await GetKeeperSecrets(config);
            return ReadSecret(records, name);
        }

        internal static object ReadSecret(KeeperRecord[] records, string name)
        {
            var parts = ParseQuery(name);
            var found = records.FirstOrDefault(x => x.RecordUid == parts[0] || x.Data.title == parts[0]);
            if (found == null)
            {
                return null;
            }

            var dict = new Dictionary<string, object>();
            if (parts.Length > 1)
            {
                if (parts[1] == "Notes") {
                    return found.Data.notes;
                }
                if (parts[1].StartsWith("Files[", true, CultureInfo.InvariantCulture))
                {
                    if (found.Files == null)
                    {
                        return null;
                    }
                    var fileTitle = parts[1].Substring(6, parts[1].IndexOf(']') - 6).Trim('"', '\'');
                    var file = found.Files.FirstOrDefault(x => x.Data.title.Equals(fileTitle, StringComparison.OrdinalIgnoreCase));
                    return file == null
                        ? null
                        : SecretsManagerClient.DownloadFile(file);
                }

                var field = FindSettableField(found.Data, parts[1]);
                return field?.value[0].ToString();
            }

            foreach (var field in FieldLookupOrder(found.Data.fields.Concat(found.Data.custom)))
            {
                if (field.type == "fileRef" || field.value.Length == 0)
                {
                    continue;
                }

                // Each name keeps its first value. A read of a single field also gives the first value.
                var key = FieldName(field);
                if (!dict.ContainsKey(key))
                {
                    dict[key] = field.value[0].ToString();
                }
            }

            if (found.Data.notes != null) {
                dict["Notes"] = found.Data.notes;
            }

            if (found.Files != null && found.Files.Length > 0)
            {
                dict["Files"] = found.Files.Select(x => x.Data.title).ToArray();
            }

            return new Hashtable(dict);
        }

        private class RecordComparer : IEqualityComparer<KeeperRecord>
        {
            public bool Equals(KeeperRecord x, KeeperRecord y)
            {
                return x.RecordUid == y.RecordUid;
            }

            public int GetHashCode(KeeperRecord obj)
            {
                return obj.RecordUid.GetHashCode();
            }
        }

        public static async Task<string[]> GetSecretsInfo(string filter, Hashtable config)
        {
            var (records, _) = await GetKeeperSecrets(config);
            var filterPattern = new WildcardPattern(
                pattern: filter,
                options: WildcardOptions.IgnoreCase);
            return records
                .Where(x => x.RecordUid == filter || filterPattern.IsMatch(x.Data.title))
                .Distinct(new RecordComparer())
                .Select(x => string.IsNullOrEmpty(x.Data.title) ? x.RecordUid : x.Data.title).ToArray();
        }

        public static async Task<KeeperResult> SetSecret(string name, object secret, Hashtable config)
        {
            var parts = ParseQuery(name);
            if (parts.Length == 1)
            {
                return KeeperResult.Error("Set-Secret can be used only on a single field");
            }

            var (records, options) = await GetKeeperSecrets(config);
            var applied = ApplySecret(records, parts, secret, out var found);
            if (applied.IsFailure)
            {
                return applied;
            }

            try
            {
                await SecretsManagerClient.UpdateSecret(options, found);
            }
            catch (Exception e)
            {
                return KeeperResult.Error(e.Message);
            }

            return KeeperResult.Ok();
        }

        internal static KeeperResult ApplySecret(KeeperRecord[] records, string[] parts, object secret, out KeeperRecord found)
        {
            found = records.FirstOrDefault(x => x.RecordUid == parts[0] || x.Data.title == parts[0]);
            if (found == null)
            {
                return KeeperResult.Error("Set-Secret can only be used to update existing Keeper secrets");
            }

            // The name Notes means the record notes, as in a read.
            if (parts[1] == "Notes")
            {
                if (!(secret is string))
                {
                    return KeeperResult.Error($"The new value for field {parts[1]} does not match the existing type");
                }

                found.Data.notes = (string)secret;
                return KeeperResult.Ok();
            }

            var field = FindRecordField(found.Data, parts[1]);
            if (field == null)
            {
                return KeeperResult.Error("Set-Secret can only be used to update existing Keeper secrets");
            }

            if (field.value == null || field.value.Length == 0)
            {
                return KeeperResult.Error($"Set-Secret cannot update the field {parts[1]} because it has no value");
            }

            var fieldValueJson = (JsonElement)field.value[0];

            // ReSharper disable once SwitchStatementHandlesSomeKnownEnumValuesWithDefault
            var typeMismatch = false;
            switch (fieldValueJson.ValueKind)
            {
                case JsonValueKind.String:
                    if (!(secret is string))
                    {
                        typeMismatch = true;
                    }

                    break;
                case JsonValueKind.Number:
                    if (!(secret is int))
                    {
                        typeMismatch = true;
                    }

                    break;
                default:
                    return KeeperResult.Error($"Setting values for the field {parts[1]} is not supported");
            }

            if (typeMismatch)
            {
                return KeeperResult.Error($"The new value for field {parts[1]} does not match the existing type");
            }

            field.value[0] = secret;
            return KeeperResult.Ok();
        }

        public static async Task<bool> TestVault(Hashtable config)
        {
            try
            {
                await GetKeeperSecrets(config);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static async Task<Tuple<KeeperRecord[], SecretsManagerOptions>> GetKeeperSecrets(Hashtable config)
        {
            var storage = new InMemoryStorage(config);
            var options = ThrottleSleep.CreateOptions(storage);
            var secrets = await SecretsManagerClient.GetSecrets(options);
            return new Tuple<KeeperRecord[], SecretsManagerOptions>(secrets.Records, options);
        }

        public static async Task<string> GetNotation(string config, string notation)
        {
            var storage = new InMemoryStorage(config);
            var options = ThrottleSleep.CreateOptions(storage);
            var secrets = await SecretsManagerClient.GetNotationResults(options, notation);
            string result = (secrets != null && secrets.Count > 0) ? secrets[0] : "";
            return result;
        }
    }
}
