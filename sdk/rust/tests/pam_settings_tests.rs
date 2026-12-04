// pamSettings types read and write the camelCase wire names and keep every
// connection field. Each test round-trips a JSON value through the typed struct and
// compares the result to the input, so a dropped field or a snake_case key shows as a diff.

// The full-connection json! literal below has about 90 keys and exceeds the default limit.
#![recursion_limit = "512"]

use keeper_secrets_manager_core::dto::{
    dtos::Record,
    field_structs::{PamSetting, PamSettingsConnection, PamSettingsPortForward},
};
use serde_json::{json, Value};

fn round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(input: &Value) -> Value {
    let parsed: T = serde_json::from_value(input.clone()).expect("input parses");
    serde_json::to_value(&parsed).expect("value serializes")
}

#[test]
fn connection_keeps_every_field_that_the_java_type_holds() {
    let input = json!({
        "protocol": "rdp",
        "userRecords": ["UID1", "UID2"],
        "port": "3389",
        "allowSupplyUser": true,
        "allowSupplyHost": false,
        "recordingIncludeKeys": true,
        "colorScheme": "gray-black",
        "resizeMethod": "display-update",
        "security": "nla",
        "ignoreCert": true,
        "disableCopy": true,
        "disablePaste": false,
        "database": "mydb",
        "dbConnectionMethod": "direct",
        "disableCsvExport": true,
        "disableCsvImport": false,
        "hostKey": "key",
        "command": "ls",
        "fontSize": "12",
        "fontName": "mono",
        "scrollback": 1000,
        "backspace": "127",
        "terminalType": "xterm",
        "clipboardEncoding": "UTF-8",
        "locale": "en_US",
        "timezone": "UTC",
        "serverAliveInterval": 30,
        "destHost": "host",
        "destPort": "5900",
        "enableAudio": true,
        "audioServername": "audio",
        "swapRedBlue": false,
        "cursor": "local",
        "forceLossless": true,
        "disableAuth": false,
        "loadBalanceInfo": "lb",
        "preconnectionId": "id",
        "preconnectionBlob": "blob",
        "disableAudio": false,
        "enableWallpaper": true,
        "enableFullWindowDrag": true,
        "sftp": {
            "enableSftp": true,
            "sftpRootDirectory": "/root",
            "sftpResourceUid": "RES1",
            "sftpUserUid": "USR1",
            "sftpDirectory": "/dir",
            "sftpServerAliveInterval": 10
        },
        "initialProgram": "prog",
        "normalizeClipboard": "linux",
        "clientName": "client",
        "serverLayout": "us",
        "enableTouch": true,
        "console": false,
        "width": 1024,
        "height": 768,
        "dpi": 96,
        "colorDepth": 24,
        "readOnly": false,
        "consoleAudio": true,
        "enableAudioInput": true,
        "enablePrinting": true,
        "enableTheming": true,
        "enableFontSmoothing": true,
        "enableDesktopComposition": true,
        "enableMenuAnimations": true,
        "disableBitmapCaching": false,
        "disableOffscreenCaching": false,
        "disableGlyphCaching": false,
        "remoteApp": "app",
        "remoteAppDir": "dir",
        "remoteAppArgs": "args",
        "redirectedPrinterName": "printer",
        "usernameRegex": "u",
        "passwordRegex": "p",
        "loginSuccessRegex": "ok",
        "loginFailureRegex": "fail",
        "caCert": "ca",
        "namespace": "ns",
        "pod": "pod",
        "container": "c",
        "clientCert": "cc",
        "clientKey": "ck",
        "useSSL": true
    });
    assert_eq!(round_trip::<PamSettingsConnection>(&input), input);
}

#[test]
fn port_forward_keeps_every_field_that_the_java_type_holds() {
    let input = json!({
        "reusePort": true,
        "port": "8080",
        "useSpecifiedLocalPort": true,
        "localPort": "9090"
    });
    assert_eq!(round_trip::<PamSettingsPortForward>(&input), input);
}

// The Web Vault and the Java model write `connection` and `portForward` as one object each.
// The outer and inner `allowSupplyHost` carry different values so a key that moves
// between levels shows as a diff.
#[test]
fn pam_setting_round_trips_the_object_form() {
    let input = json!({
        "portForward": {
            "reusePort": true,
            "port": "8080",
            "useSpecifiedLocalPort": false,
            "localPort": "9090"
        },
        "connection": {
            "protocol": "ssh",
            "userRecords": ["UID1"],
            "allowSupplyHost": false,
            "security": "any",
            "ignoreCert": false,
            "resizeMethod": "display-update",
            "colorScheme": "gray-black"
        },
        "allowSupplyHost": true
    });
    assert_eq!(round_trip::<PamSetting>(&input), input);
}

// Rust 17.4.0 and .NET wrote one-element arrays. Reads accept them, writes use the object.
#[test]
fn pam_setting_reads_the_array_form_and_writes_the_object_form() {
    let old = json!({
        "portForward": [{"reusePort": true, "port": "8080"}],
        "connection": [{"protocol": "ssh", "port": "22"}]
    });
    let expected = json!({
        "portForward": {"reusePort": true, "port": "8080"},
        "connection": {"protocol": "ssh", "port": "22"}
    });
    assert_eq!(round_trip::<PamSetting>(&old), expected);

    let empty = json!({"portForward": [], "connection": []});
    assert_eq!(round_trip::<PamSetting>(&empty), json!({}));
}

#[test]
fn pam_setting_rejects_an_array_with_more_than_one_element() {
    let two_connections = json!({"connection": [{"protocol": "ssh"}, {"protocol": "rdp"}]});
    let err = serde_json::from_value::<PamSetting>(two_connections).unwrap_err();
    assert!(err.to_string().contains("connection"), "error was: {err}");

    let two_forwards = json!({
        "portForward": [{"port": "1"}, {"port": "2"}],
        "port_forward": [{"port": "3"}]
    });
    let err = serde_json::from_value::<PamSetting>(two_forwards).unwrap_err();
    assert!(err.to_string().contains("portForward"), "error was: {err}");

    let two_legacy_forwards = json!({
        "portForward": [],
        "port_forward": [{"port": "1"}, {"port": "2"}]
    });
    let err = serde_json::from_value::<PamSetting>(two_legacy_forwards).unwrap_err();
    assert!(
        err.to_string()
            .contains("`port_forward` has 2 array elements"),
        "error was: {err}"
    );
}

// The Web Vault writes colorDepth as a string for VNC and as a number for RDP.
#[test]
fn color_depth_keeps_its_json_type() {
    let vnc = json!({"protocol": "vnc", "colorDepth": "24"});
    assert_eq!(round_trip::<PamSettingsConnection>(&vnc), vnc);
    let rdp = json!({"protocol": "rdp", "colorDepth": 24});
    assert_eq!(round_trip::<PamSettingsConnection>(&rdp), rdp);
}

// Rust 17.4.0 wrote snake_case names. Reads accept them, writes use camelCase only.
#[test]
fn connection_reads_the_17_4_0_snake_case_names() {
    let old = json!({
        "protocol": "ssh",
        "user_records": ["UID1"],
        "ignore_cert": true,
        "resize_method": "display-update",
        "color_scheme": "gray-black"
    });
    let expected = json!({
        "protocol": "ssh",
        "userRecords": ["UID1"],
        "ignoreCert": true,
        "resizeMethod": "display-update",
        "colorScheme": "gray-black"
    });
    assert_eq!(round_trip::<PamSettingsConnection>(&old), expected);
}

#[test]
fn port_forward_reads_the_17_4_0_snake_case_names() {
    let old = json!({"reuse_port": true, "port": "8080"});
    assert_eq!(
        round_trip::<PamSettingsPortForward>(&old),
        json!({"reusePort": true, "port": "8080"})
    );
    let old_setting = json!({"port_forward": [{"reuse_port": true, "port": "1"}]});
    assert_eq!(
        round_trip::<PamSetting>(&old_setting),
        json!({"portForward": {"reusePort": true, "port": "1"}})
    );
}

// Commander can add `portForward` and keep an unset `port_forward` key.
#[test]
fn port_forward_reads_a_commander_edit_of_legacy_settings() {
    let input = json!({
        "port_forward": [],
        "connection": {},
        "portForward": {"port": 3306},
        "allowSupplyHost": ""
    });
    assert_eq!(
        round_trip::<PamSetting>(&input),
        json!({"connection": {}, "portForward": {"port": "3306"}})
    );
}

#[test]
fn port_forward_ignores_unset_spellings() {
    for (input, expected) in [
        (
            r#"{"portForward":{"port":3306},"port_forward":[]}"#,
            json!({"portForward": {"port": "3306"}}),
        ),
        (
            r#"{"portForward":"","port_forward":[{"port":"5432"}]}"#,
            json!({"portForward": {"port": "5432"}}),
        ),
        (
            r#"{"port_forward":[{"port":"5432"}],"portForward":null}"#,
            json!({"portForward": {"port": "5432"}}),
        ),
        (
            r#"{"portForward":[],"port_forward":[{"port":"5432"}]}"#,
            json!({"portForward": {"port": "5432"}}),
        ),
        (
            r#"{"port_forward":[{}],"portForward":{"port":3306}}"#,
            json!({"portForward": {"port": "3306"}}),
        ),
        (r#"{"portForward":{}}"#, json!({"portForward": {}})),
        (r#"{"port_forward":[],"portForward":""}"#, json!({})),
    ] {
        let setting: PamSetting = serde_json::from_str(input).unwrap();
        assert_eq!(serde_json::to_value(setting).unwrap(), expected, "{input}");
    }
}

#[test]
fn port_forward_uses_the_canonical_object_in_either_key_order() {
    for input in [
        r#"{"portForward":{"port":"1"},"port_forward":[{"port":"2"}]}"#,
        r#"{"port_forward":[{"port":"2"}],"portForward":{"port":"1"}}"#,
    ] {
        let setting: PamSetting = serde_json::from_str(input).unwrap();
        assert_eq!(
            serde_json::to_value(setting).unwrap(),
            json!({"portForward": {"port": "1"}}),
            "{input}"
        );
    }
}

#[test]
fn port_forward_ignores_invalid_legacy_data_when_the_canonical_value_is_set() {
    for (input, expected) in [
        (
            json!({
                "portForward": {"port": "1"},
                "port_forward": [{"port": "2"}, {"port": "3"}]
            }),
            json!({"portForward": {"port": "1"}}),
        ),
        (
            json!({"portForward": [{}], "port_forward": false}),
            json!({"portForward": {}}),
        ),
    ] {
        assert_eq!(round_trip::<PamSetting>(&input), expected);
    }
}

#[test]
fn port_forward_rejects_repeated_keys() {
    for (input, key) in [
        (
            r#"{"portForward":null,"portForward":{"port":"1"}}"#,
            "portForward",
        ),
        (
            r#"{"portForward":{"port":"1"},"portForward":{}}"#,
            "portForward",
        ),
        (
            r#"{"port_forward":[],"port_forward":[{"port":"1"}]}"#,
            "port_forward",
        ),
        (
            r#"{"portForward":{},"port_forward":[{"port":"1"}],"port_forward":[]}"#,
            "port_forward",
        ),
    ] {
        let err = serde_json::from_str::<PamSetting>(input).unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("duplicate field `{key}`")),
            "error was: {err}"
        );
    }
}

fn edit_connection_port_after_commander_edit(port_forward: Value) -> Value {
    let mut record = Record::default();
    // Commander updates portForward but keeps the array that Rust 17.4.0 wrote.
    record.record_dict.insert(
        "fields".into(),
        json!([{
            "type": "pamSettings",
            "value": [{
                "port_forward": [{"reuse_port": false, "port": "5432"}],
                "connection": {},
                "portForward": port_forward,
                "allowSupplyHost": ""
            }]
        }]),
    );
    let value = record
        .get_standard_field_value("pamSettings", true)
        .unwrap();
    let mut setting: PamSetting = serde_json::from_value(value).unwrap();
    setting.connection.as_mut().unwrap().port = Some("3389".into());
    record
        .set_standard_field_value_mut("pamSettings", serde_json::to_value(&setting).unwrap())
        .unwrap();
    let saved: Value = serde_json::from_str(&record.raw_json).unwrap();
    saved["fields"][0]["value"][0].clone()
}

#[test]
fn port_forward_keeps_a_commander_override_during_a_typed_record_edit() {
    assert_eq!(
        edit_connection_port_after_commander_edit(json!({"port": 3306})),
        json!({"connection": {"port": "3389"}, "portForward": {"port": "3306"}})
    );
}

#[test]
fn port_forward_keeps_a_commander_clear_during_a_typed_record_edit() {
    assert_eq!(
        edit_connection_port_after_commander_edit(json!({})),
        json!({"connection": {"port": "3389"}, "portForward": {}})
    );
}

#[test]
fn connection_rejects_both_spellings_of_ignore_cert() {
    let both = json!({"ignoreCert": true, "ignore_cert": false});
    let err = serde_json::from_value::<PamSettingsConnection>(both).unwrap_err();
    assert!(
        err.to_string().contains("duplicate field"),
        "error was: {err}"
    );
}

// The Java model accepts null for these keys, so null reads and writes back as absent.
#[test]
fn null_user_records_ignore_cert_and_reuse_port_read_as_absent() {
    assert_eq!(
        round_trip::<PamSettingsConnection>(
            &json!({"protocol": "rdp", "userRecords": null, "ignoreCert": null})
        ),
        json!({"protocol": "rdp"})
    );
    assert_eq!(
        round_trip::<PamSettingsPortForward>(&json!({"port": "1", "reusePort": null})),
        json!({"port": "1"})
    );
}

// The Web Vault RDP editor treats an absent ignoreCert as true, so a typed edit must not add false.
#[test]
fn absent_ignore_cert_stays_absent_and_false_stays_false() {
    let absent = json!({"protocol": "rdp"});
    assert_eq!(round_trip::<PamSettingsConnection>(&absent), absent);
    let explicit = json!({"protocol": "rdp", "ignoreCert": false});
    assert_eq!(round_trip::<PamSettingsConnection>(&explicit), explicit);
}

#[test]
fn empty_user_records_stays_an_empty_array() {
    let input = json!({"protocol": "ssh", "userRecords": []});
    assert_eq!(round_trip::<PamSettingsConnection>(&input), input);
}

// Web Vault keys that the Java model and these types do not hold must survive a typed edit.
#[test]
fn unknown_connection_keys_survive_a_typed_edit() {
    let input = json!({
        "protocol": "rdp",
        "port": "3389",
        "driveRedirectionPath": "/mnt/share",
        "compressionLevel": "5",
        "displayQuality": "high",
        "displayEncodings": ["zrle", "tight"],
        "rbiSettings": {"sessionPersistence": true}
    });
    let mut parsed: PamSettingsConnection = serde_json::from_value(input.clone()).unwrap();
    parsed.port = Some("2222".to_string());
    let mut expected = input;
    expected["port"] = json!("2222");
    assert_eq!(serde_json::to_value(&parsed).unwrap(), expected);
}

#[test]
fn unknown_port_forward_keys_survive_a_typed_edit() {
    let input = json!({"port": "5432", "reusePort": false, "allowKeeperDBProxy": true});
    let mut parsed: PamSettingsPortForward = serde_json::from_value(input.clone()).unwrap();
    parsed.port = Some("5433".to_string());
    let mut expected = input;
    expected["port"] = json!("5433");
    assert_eq!(serde_json::to_value(&parsed).unwrap(), expected);
}

#[test]
fn unknown_setting_and_sftp_keys_survive_a_typed_record_edit() {
    let dummy_setting_value = "DUMMY-SETTING-VALUE";
    let dummy_sftp_value = "DUMMY-SFTP-VALUE";
    let input = json!({
        "recordExtension": {"value": dummy_setting_value},
        "connection": {
            "protocol": "rdp",
            "sftp": {"enableSftp": true, "sftpExtension": [dummy_sftp_value]}
        }
    });
    let mut record = Record::default();
    record.record_dict.insert(
        "fields".into(),
        json!([{"type": "pamSettings", "value": [input]}]),
    );
    let value = record
        .get_standard_field_value("pamSettings", true)
        .unwrap();
    let mut setting: PamSetting = serde_json::from_value(value).unwrap();
    setting.connection.as_mut().unwrap().port = Some("3389".into());

    record
        .set_standard_field_value_mut("pamSettings", serde_json::to_value(&setting).unwrap())
        .unwrap();
    let saved: Value = serde_json::from_str(&record.raw_json).unwrap();
    let mut expected = input;
    expected["connection"]["port"] = json!("3389");
    assert_eq!(saved["fields"][0]["value"][0], expected);

    for rendered in [format!("{setting:?}"), format!("{setting:#?}")] {
        assert!(rendered.contains("recordExtension"));
        assert!(rendered.contains("sftpExtension"));
        assert!(!rendered.contains(dummy_setting_value));
        assert!(!rendered.contains(dummy_sftp_value));
    }
}

// Debug output reaches logs when an application logs the struct, so the private
// key must not appear in it. The other fields stay visible so a blanket redaction
// of the whole struct would fail this test.
#[test]
fn connection_debug_output_hides_client_key() {
    let dummy_key = "DUMMY-PRIVATE-KEY-DO-NOT-LEAK";
    let connection: PamSettingsConnection = serde_json::from_value(json!({
        "protocol": "ssh",
        "clientCert": "public-cert",
        "clientKey": dummy_key
    }))
    .expect("input parses");

    for rendered in [format!("{:?}", connection), format!("{:#?}", connection)] {
        assert!(
            !rendered.contains(dummy_key),
            "client key leaked: {rendered}"
        );
        assert!(rendered.contains("protocol"), "Debug lost other fields");
        assert!(rendered.contains("public-cert"), "Debug lost other fields");
    }
}

// Web Vault discovery can omit the tunnel port. Writing "" back makes Keeper Desktop
// use port 0 instead of the host port, so an unset port must stay unset.
#[test]
fn port_forward_unset_port_stays_absent() {
    let absent = json!({ "reusePort": true });
    assert_eq!(round_trip::<PamSettingsPortForward>(&absent), absent);
    assert_eq!(
        round_trip::<PamSettingsPortForward>(&json!({ "port": null })),
        json!({})
    );
    assert_eq!(
        round_trip::<PamSettingsPortForward>(&json!({ "port": "" })),
        json!({})
    );
}

// Commander saves ports as integers. Reads take both forms and writes use the string.
#[test]
fn integer_ports_read_and_write_as_strings() {
    assert_eq!(
        round_trip::<PamSettingsPortForward>(&json!({ "port": 3306, "localPort": 9090 })),
        json!({ "port": "3306", "localPort": "9090" })
    );
    assert_eq!(
        round_trip::<PamSettingsConnection>(&json!({ "protocol": "mysql", "port": 3306 })),
        json!({ "protocol": "mysql", "port": "3306" })
    );
}

// Commander writes "" for keys it omits. Each of these reads as absent.
#[test]
fn empty_string_settings_read_as_absent() {
    assert_eq!(
        round_trip::<PamSetting>(&json!({
            "connection": "",
            "portForward": "",
            "allowSupplyHost": ""
        })),
        json!({})
    );
    assert_eq!(
        round_trip::<PamSettingsConnection>(&json!({ "protocol": "ssh", "allowSupplyHost": "" })),
        json!({ "protocol": "ssh" })
    );
}
