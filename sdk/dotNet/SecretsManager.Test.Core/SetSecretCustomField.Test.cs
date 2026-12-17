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

        private static KeeperRecordField NoValueField(string type, string label)
        {
            return new KeeperRecordField { type = type, label = label, value = new object[0] };
        }

        [Test]
        public void ReadSecret_FieldWithoutValue_DoesNotHideFieldWithSameName()
        {
            var emptyStandard = RecordWith(new[] { NoValueField("password", "") }, new[] { Field("text", "password", "custom") });
            var emptyCustom = RecordWith(new[] { Field("password", "", "standard") }, new[] { NoValueField("text", "password") });

            Assert.That(Client.ReadSecret(new[] { emptyStandard }, "rec1.password"), Is.EqualTo("custom"));
            Assert.That(Client.ReadSecret(new[] { emptyCustom }, "rec1.password"), Is.EqualTo("standard"));
            Assert.That(Client.FindSettableField(emptyCustom.Data, "password"), Is.SameAs(emptyCustom.Data.fields[0]));
            Assert.That(((Hashtable)Client.ReadSecret(new[] { emptyStandard }, "rec1"))["password"], Is.EqualTo("custom"));
            Assert.That(((Hashtable)Client.ReadSecret(new[] { emptyCustom }, "rec1"))["password"], Is.EqualTo("standard"));
        }

        [Test]
        public void ApplySecret_EmptyLabelFieldWithoutValue_UpdatesCustomFieldWithSameName()
        {
            var empty = NoValueField("password", "");
            var record = RecordWith(new[] { empty }, new[] { Field("text", "password", "old") });

            var result = Client.ApplySecret(new[] { record }, new[] { "rec1", "password" }, "new", out _);

            Assert.That(result.IsFailure, Is.False, result.ErrorMessage);
            Assert.That(record.Data.custom[0].value[0], Is.EqualTo("new"));
            Assert.That(empty.value, Is.Empty);
        }

        [TestCase(null)]
        [TestCase("")]
        public void ReadSecret_WholeRecord_FieldWithEmptyLabelAndNoType_DoesNotThrow(string label)
        {
            var nameless = new KeeperRecordField { label = label, value = new object[] { JsonSerializer.SerializeToElement("x") } };
            var record = RecordWith(new[] { nameless, Field("password", "", "secret") }, new[] { Field("text", "API Key", "key-1") });

            var result = (Hashtable)Client.ReadSecret(new[] { record }, "rec1");

            Assert.That(result["password"], Is.EqualTo("secret"));
            Assert.That(result["API Key"], Is.EqualTo("key-1"));
            Assert.That(result.ContainsKey(""), Is.False);
            Assert.That(result.Count, Is.EqualTo(2));
        }

        [TestCase(null)]
        [TestCase("")]
        public void ReadSecret_SingleField_SkipsFieldWithEmptyLabelAndNoType(string label)
        {
            var nameless = new KeeperRecordField { label = label, value = new object[] { JsonSerializer.SerializeToElement("x") } };
            var record = RecordWith(new[] { nameless, Field("password", "", "secret") }, new[] { Field("text", "API Key", "key-1") });

            Assert.That(Client.ReadSecret(new[] { record }, "rec1.password"), Is.EqualTo("secret"));
            Assert.That(Client.ReadSecret(new[] { record }, "rec1.API Key"), Is.EqualTo("key-1"));
            Assert.That(Client.ReadSecret(new[] { record }, "rec1.missing"), Is.Null);
        }

        [Test]
        public void ApplySecret_SkipsFieldWithEmptyLabelAndNoType()
        {
            var nameless = new KeeperRecordField { value = new object[] { JsonSerializer.SerializeToElement("x") } };
            var record = RecordWith(new[] { nameless, Field("password", "", "old") }, new KeeperRecordField[0]);

            var result = Client.ApplySecret(new[] { record }, new[] { "rec1", "password" }, "new", out _);

            Assert.That(result.IsFailure, Is.False, result.ErrorMessage);
            Assert.That(record.Data.fields[1].value[0], Is.EqualTo("new"));
        }

        [Test]
        public void ReadSecret_SameLabelInStandardAndCustomField_BothViewsGiveTheFirstValue()
        {
            var record = RecordWith(new[] { Field("text", "name", "first") }, new[] { Field("text", "name", "second") });

            var whole = (Hashtable)Client.ReadSecret(new[] { record }, "rec1");

            Assert.That(Client.ReadSecret(new[] { record }, "rec1.name"), Is.EqualTo("first"));
            Assert.That(whole["name"], Is.EqualTo("first"));
        }

        [Test]
        public void ReadSecret_SameTypeNameInTwoEmptyLabelFields_BothViewsGiveTheFirstValue()
        {
            var record = RecordWith(new[] { Field("url", "", "https://one.example") }, new[] { Field("url", "", "https://two.example") });

            var whole = (Hashtable)Client.ReadSecret(new[] { record }, "rec1");

            Assert.That(Client.ReadSecret(new[] { record }, "rec1.url"), Is.EqualTo("https://one.example"));
            Assert.That(whole["url"], Is.EqualTo("https://one.example"));
        }

        [Test]
        public void ReadSecret_LabelBeatsTypeName_BothViewsGiveTheLabeledFieldValue()
        {
            var record = RecordWith(
                new[] { Field("login", "", "standard"), Field("password", "Pwd", "secret") },
                new[] { Field("text", "login", "custom") });

            var whole = (Hashtable)Client.ReadSecret(new[] { record }, "rec1");

            Assert.That(Client.ReadSecret(new[] { record }, "rec1.login"), Is.EqualTo("custom"));
            Assert.That(whole["login"], Is.EqualTo("custom"));
            // A type name is an alias only for a field with an empty label.
            Assert.That(Client.ReadSecret(new[] { record }, "rec1.Pwd"), Is.EqualTo("secret"));
            Assert.That(Client.ReadSecret(new[] { record }, "rec1.password"), Is.Null);
            Assert.That(whole.ContainsKey("password"), Is.False);
        }

        [Test]
        public void ReadSecret_NamesThatDifferOnlyInLetterCase_ReadAndWriteUseTheFieldWithTheSameCase()
        {
            var record = RecordWith(
                new[] { Field("login", "", "user1"), Field("password", "", "S3cret") },
                new[] { Field("text", "Password", "other") });

            var whole = (Hashtable)Client.ReadSecret(new[] { record }, "rec1");

            Assert.That(Client.ReadSecret(new[] { record }, "rec1.password"), Is.EqualTo("S3cret"));
            Assert.That(Client.ReadSecret(new[] { record }, "rec1.Password"), Is.EqualTo("other"));
            Assert.That(whole["password"], Is.EqualTo("S3cret"));
            Assert.That(whole["Password"], Is.EqualTo("other"));

            var result = Client.ApplySecret(new[] { record }, new[] { "rec1", "password" }, "new", out _);

            Assert.That(result.IsFailure, Is.False, result.ErrorMessage);
            Assert.That(record.Data.fields[1].value[0], Is.EqualTo("new"));
            Assert.That(record.Data.custom[0].value[0].ToString(), Is.EqualTo("other"));
        }

        [Test]
        public void ReadSecret_NameThatMatchesOnlyInOtherLetterCase_StillFindsTheFieldWithAValue()
        {
            var record = RecordWith(new[] { NoValueField("password", "") }, new[] { Field("text", "Password", "other") });

            Assert.That(Client.ReadSecret(new[] { record }, "rec1.password"), Is.EqualTo("other"));
            Assert.That(Client.ReadSecret(new[] { record }, "rec1.PASSWORD"), Is.EqualTo("other"));
        }

        [Test]
        public void ReadSecret_WholeRecord_FieldWithEmptyLabelAndEmptyType_KeepsItsValueUnderTheEmptyKey()
        {
            var unnamed = new KeeperRecordField { type = "", label = "", value = new object[] { JsonSerializer.SerializeToElement("x") } };
            var record = RecordWith(new[] { unnamed, Field("password", "", "secret") }, new KeeperRecordField[0]);

            var result = (Hashtable)Client.ReadSecret(new[] { record }, "rec1");

            Assert.That(result[""], Is.EqualTo("x"));
            Assert.That(result["password"], Is.EqualTo("secret"));
        }

        [Test]
        public void ReadSecret_WholeRecord_SkipsFieldOfTypeFileRef()
        {
            var record = RecordWith(new[] { Field("password", "", "secret"), Field("fileRef", "", "file-uid-1") }, new KeeperRecordField[0]);

            var result = (Hashtable)Client.ReadSecret(new[] { record }, "rec1");

            Assert.That(result["password"], Is.EqualTo("secret"));
            Assert.That(result.ContainsKey("fileRef"), Is.False);
            Assert.That(result.Count, Is.EqualTo(1));
        }

        [Test]
        public void ApplySecret_Notes_UpdatesRecordNotesLikeReadAndKeepsCustomField()
        {
            var record = RecordWith(new[] { Field("password", "", "secret") }, new[] { Field("text", "Notes", "custom") });
            record.Data.notes = "old notes";

            var result = Client.ApplySecret(new[] { record }, new[] { "rec1", "Notes" }, "new notes", out _);

            Assert.That(result.IsFailure, Is.False, result.ErrorMessage);
            Assert.That(record.Data.notes, Is.EqualTo("new notes"));
            Assert.That(record.Data.custom[0].value[0].ToString(), Is.EqualTo("custom"));
            Assert.That(Client.ReadSecret(new[] { record }, "rec1.Notes"), Is.EqualTo("new notes"));
        }

        [Test]
        public void ApplySecret_Notes_OnlyTheExactNameMeansRecordNotes()
        {
            var record = RecordWith(new[] { Field("password", "", "secret") }, new[] { Field("text", "notes", "lower") });
            record.Data.notes = "record notes";

            Assert.That(Client.ReadSecret(new[] { record }, "rec1.notes"), Is.EqualTo("lower"));
            var result = Client.ApplySecret(new[] { record }, new[] { "rec1", "notes" }, "changed", out _);
            var notesResult = Client.ApplySecret(new[] { record }, new[] { "rec1", "Notes" }, "new notes", out _);

            Assert.That(result.IsFailure, Is.False, result.ErrorMessage);
            Assert.That(record.Data.custom[0].value[0], Is.EqualTo("changed"));
            Assert.That(notesResult.IsFailure, Is.False, notesResult.ErrorMessage);
            Assert.That(record.Data.notes, Is.EqualTo("new notes"));
            Assert.That(record.Data.custom[0].value[0], Is.EqualTo("changed"));
        }

        [Test]
        public void ApplySecret_Notes_SetsNotesOnRecordWithoutNotes()
        {
            var record = RecordWith(new[] { Field("password", "", "secret") }, new KeeperRecordField[0]);

            var result = Client.ApplySecret(new[] { record }, new[] { "rec1", "Notes" }, "first note", out _);

            Assert.That(result.IsFailure, Is.False, result.ErrorMessage);
            Assert.That(record.Data.notes, Is.EqualTo("first note"));
        }

        [Test]
        public void ApplySecret_Notes_RejectsValueThatIsNotAString()
        {
            var record = RecordWith(new[] { Field("password", "", "secret") }, new KeeperRecordField[0]);
            record.Data.notes = "old notes";

            var result = Client.ApplySecret(new[] { record }, new[] { "rec1", "Notes" }, 5, out _);

            Assert.That(result.IsFailure, Is.True);
            Assert.That(result.ErrorMessage, Does.Contain("does not match the existing type"));
            Assert.That(record.Data.notes, Is.EqualTo("old notes"));
        }

        [Test]
        public void ApplySecret_FieldWithNoValue_ErrorNamesTheFieldAndDoesNotSayItIsMissing()
        {
            var record = RecordWith(new[] { NoValueField("url", "") }, new KeeperRecordField[0]);

            var noValue = Client.ApplySecret(new[] { record }, new[] { "rec1", "url" }, "https://example.com", out _);
            var missing = Client.ApplySecret(new[] { record }, new[] { "rec1", "missing" }, "x", out _);

            Assert.That(noValue.IsFailure, Is.True);
            Assert.That(noValue.ErrorMessage, Does.Contain("url"));
            Assert.That(noValue.ErrorMessage, Does.Contain("no value"));
            Assert.That(noValue.ErrorMessage, Does.Not.Contain("existing Keeper secrets"));
            Assert.That(missing.IsFailure, Is.True);
            Assert.That(missing.ErrorMessage, Is.EqualTo("Set-Secret can only be used to update existing Keeper secrets"));
        }

        [Test]
        public void ApplySecret_FieldWithNullValue_ErrorNamesTheFieldAndDoesNotSayItIsMissing()
        {
            var nullValue = new KeeperRecordField { type = "url", label = "", value = null };
            var record = RecordWith(new[] { nullValue }, new KeeperRecordField[0]);

            var result = Client.ApplySecret(new[] { record }, new[] { "rec1", "url" }, "https://example.com", out _);

            Assert.That(result.IsFailure, Is.True);
            Assert.That(result.ErrorMessage, Does.Contain("no value"));
            Assert.That(result.ErrorMessage, Does.Not.Contain("existing Keeper secrets"));
        }
    }
}
