using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using SecretsManager;

namespace NetFrameworkSmoke
{
    // This program runs the JSON code of the SDK on .NET Framework. A missing or wrong assembly
    // version of System.Text.Json, or of one of its packages, makes the program fail at run time.
    internal static class Program
    {
        private static int Main()
        {
            try
            {
                // The InMemoryStorage constructor reads the config with Utf8JsonReader.
                var storage = new InMemoryStorage("{\"hostname\":\"example.invalid\"}");
                Expect(storage.GetString("hostname") == "example.invalid", "InMemoryStorage did not read the config.");

                // JsonUtils uses JsonSerializer and the packages that it depends on.
                var json = JsonUtils.SerializeJson(new Dictionary<string, string> { ["key"] = "value" });
                var parsed = JsonUtils.ParseJson<Dictionary<string, string>>(json);
                Expect(parsed.Count == 1 && parsed["key"] == "value", "The JSON round trip returned a different value.");

                Console.WriteLine("Runtime: " + RuntimeInformation.FrameworkDescription);
                Console.WriteLine("System.Text.Json: " + typeof(System.Text.Json.JsonSerializer).Assembly.GetName().Version);
                Console.WriteLine("The net48 smoke test passed.");
                return 0;
            }
            catch (Exception e)
            {
                Console.Error.WriteLine("The net48 smoke test failed: " + e);
                return 1;
            }
        }

        private static void Expect(bool condition, string message)
        {
            if (!condition)
            {
                throw new InvalidOperationException(message);
            }
        }
    }
}
