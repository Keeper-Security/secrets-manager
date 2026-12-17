using System.Text.Json.Nodes;
using NUnit.Framework;

namespace SecretsManager.Test
{
    public class PamSettingsShapeTests
    {
        private static JsonNode RoundTrip(string jsonIn)
        {
            var setting = JsonUtils.ParseJson<PamSetting>(CryptoUtils.StringToBytes(jsonIn));
            return JsonNode.Parse(CryptoUtils.BytesToString(JsonUtils.SerializeJson(setting)));
        }

        // The vault stores portForward and connection as single objects, as read from a pamDatabase record on QA.
        [Test]
        public void ObjectShape_ShouldSurviveTypedRoundTrip()
        {
            const string json = "{\"portForward\":{},\"connection\":{\"protocol\":\"postgresql\",\"allowKeeperDBProxy\":true},\"allowSupplyHost\":\"\"}";

            Assert.That(JsonNode.DeepEquals(RoundTrip(json), JsonNode.Parse(json)), Is.True);
        }

        // Commander writes the port forward port as an integer. The typed port is a string, so it is written back as a string.
        // The list shape isolates the port from the object shape, which fails earlier.
        [Test]
        public void IntegerPortForwardPort_ShouldBeReadAsString()
        {
            const string jsonIn = "{\"portForward\":[{\"port\":3306}]}";
            const string jsonOut = "{\"portForward\":{\"port\":\"3306\"}}";

            Assert.That(JsonNode.DeepEquals(RoundTrip(jsonIn), JsonNode.Parse(jsonOut)), Is.True);
        }

        // 17.x wrote these two fields as one-element arrays. The Web Vault and the Java model use one object.
        [Test]
        public void SingleElementList_ShouldBeWrittenAsObject()
        {
            const string jsonIn = "{\"portForward\":[{\"port\":\"5432\"}],\"connection\":[{\"protocol\":\"postgresql\"}]}";
            const string jsonOut = "{\"portForward\":{\"port\":\"5432\"},\"connection\":{\"protocol\":\"postgresql\"}}";

            Assert.That(JsonNode.DeepEquals(RoundTrip(jsonIn), JsonNode.Parse(jsonOut)), Is.True);
        }

        // Keys that the typed classes do not model, such as allowKeeperDBProxy and connection.port, must keep their value and type.
        [Test]
        public void UnmodeledKeys_ShouldSurviveInListShape()
        {
            const string jsonIn = "{\"connection\":[{\"protocol\":\"postgresql\",\"port\":3306,\"allowKeeperDBProxy\":true}],\"allowSupplyHost\":\"\"}";
            const string jsonOut = "{\"connection\":{\"protocol\":\"postgresql\",\"port\":3306,\"allowKeeperDBProxy\":true},\"allowSupplyHost\":\"\"}";

            Assert.That(JsonNode.DeepEquals(RoundTrip(jsonIn), JsonNode.Parse(jsonOut)), Is.True);
        }
    }
}
