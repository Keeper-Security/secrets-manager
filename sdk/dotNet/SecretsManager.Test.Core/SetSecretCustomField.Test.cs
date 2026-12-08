using NUnit.Framework;
using System.Collections;
using SecretManagement.Keeper;
using System.Text.Json;

namespace SecretsManager.Test
{
    public class SetSecretCustomFieldTests
    {
        [Test]
        public void FindRecordField_FindsCustomFieldByLabel()
        {
            var data = new KeeperRecordData
            {
                title = "Record",
                type = "login",
                fields = new[]
                {
                    new KeeperRecordField { type = "password", value = new object[] { JsonSerializer.SerializeToElement("secret") } }
                },
                custom = new[]
                {
                    new KeeperRecordField { type = "text", label = "API Key", value = new object[] { JsonSerializer.SerializeToElement("old") } }
                }
            };

            var field = Client.FindRecordField(data, "API Key");

            Assert.That(field, Is.Not.Null);
            Assert.That(field.value[0].ToString(), Is.EqualTo("old"));
        }

        [Test]
        public void FindRecordField_MatchesStandardFieldWithEmptyLabel()
        {
            var data = new KeeperRecordData
            {
                title = "Record",
                type = "login",
                fields = new[]
                {
                    new KeeperRecordField { type = "password", label = "", value = new object[] { JsonSerializer.SerializeToElement("secret") } }
                },
                custom = new KeeperRecordField[0]
            };

            var field = Client.FindRecordField(data, "password");

            Assert.That(field, Is.Not.Null);
        }

        [Test]
        public void FindSettableField_ReturnsNullWhenFieldHasNoValue()
        {
            var data = new KeeperRecordData
            {
                title = "Record",
                type = "login",
                fields = new[]
                {
                    new KeeperRecordField { type = "url", value = new object[0] }
                },
                custom = new KeeperRecordField[0]
            };

            Assert.That(Client.FindSettableField(data, "url"), Is.Null);
        }

        private static KeeperRecord RecordWith(KeeperRecordField[] fields, KeeperRecordField[] custom)
        {
            var data = new KeeperRecordData { title = "Record", type = "login", fields = fields, custom = custom };
            return new KeeperRecord(new byte[32], "rec1", null, null, null, data, 0, null, null);
        }

        private static KeeperRecordField Field(string type, string label, string value)
        {
            return new KeeperRecordField { type = type, label = label, value = new object[] { JsonSerializer.SerializeToElement(value) } };
        }

        [Test]
        public void ReadSecret_SingleField_ReadsStandardFieldWithEmptyLabel()
        {
            var record = RecordWith(new[] { Field("password", "", "secret") }, new KeeperRecordField[0]);

            Assert.That(Client.ReadSecret(new[] { record }, "rec1.password"), Is.EqualTo("secret"));
        }

        [Test]
        public void ReadSecret_SingleField_ReadsCustomFieldByLabel()
        {
            var record = RecordWith(new[] { Field("password", "", "secret") }, new[] { Field("text", "API Key", "key-1") });

            Assert.That(Client.ReadSecret(new[] { record }, "rec1.API Key"), Is.EqualTo("key-1"));
        }

        [Test]
        public void ReadSecret_WholeRecord_KeysEmptyLabelFieldsByType()
        {
            var record = RecordWith(
                new[] { Field("login", "", "user"), Field("password", "", "secret") },
                new[] { Field("text", "API Key", "key-1") });

            var result = (Hashtable)Client.ReadSecret(new[] { record }, "rec1");

            Assert.That(result["login"], Is.EqualTo("user"));
            Assert.That(result["password"], Is.EqualTo("secret"));
            Assert.That(result["API Key"], Is.EqualTo("key-1"));
            Assert.That(result.ContainsKey(""), Is.False);
        }

        [Test]
        public void ApplySecret_UpdatesCustomFieldValue()
        {
            var record = RecordWith(new[] { Field("password", "", "secret") }, new[] { Field("text", "API Key", "old") });

            var result = Client.ApplySecret(new[] { record }, new[] { "rec1", "API Key" }, "new", out var found);

            Assert.That(result.IsFailure, Is.False);
            Assert.That(found, Is.SameAs(record));
            Assert.That(record.Data.custom[0].value[0], Is.EqualTo("new"));
        }

        [Test]
        public void ApplySecret_UpdatesStandardFieldWithEmptyLabel()
        {
            var record = RecordWith(new[] { Field("password", "", "old") }, new KeeperRecordField[0]);

            var result = Client.ApplySecret(new[] { record }, new[] { "rec1", "password" }, "new", out _);

            Assert.That(result.IsFailure, Is.False);
            Assert.That(record.Data.fields[0].value[0], Is.EqualTo("new"));
        }

        [Test]
        public void ApplySecret_FieldWithNoValue_ReturnsErrorInsteadOfThrowing()
        {
            var empty = new KeeperRecordField { type = "url", value = new object[0] };
            var record = RecordWith(new[] { empty }, new KeeperRecordField[0]);

            var result = Client.ApplySecret(new[] { record }, new[] { "rec1", "url" }, "https://example.com", out _);

            Assert.That(result.IsFailure, Is.True);
        }
    }
}
