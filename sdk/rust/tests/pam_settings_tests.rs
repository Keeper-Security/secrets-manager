// pamSettings types read and write the camelCase wire names and keep every
// connection field. Each test round-trips a JSON value through the typed struct and
// compares the result to the input, so a dropped field or a snake_case key shows as a diff.

// The full-connection json! literal below has about 90 keys and exceeds the default limit.
#![recursion_limit = "512"]

use keeper_secrets_manager_core::dto::field_structs::{
    PamSetting, PamSettingsConnection, PamSettingsPortForward,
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

#[test]
fn pam_setting_parses_and_writes_camel_case_port_forward() {
    let input = json!({
        "portForward": [{
            "reusePort": true,
            "port": "8080",
            "useSpecifiedLocalPort": false,
            "localPort": "9090"
        }],
        "connection": [{
            "protocol": "ssh",
            "userRecords": ["UID1"],
            "security": "any",
            "ignoreCert": false,
            "resizeMethod": "display-update",
            "colorScheme": "gray-black"
        }]
    });
    assert_eq!(round_trip::<PamSetting>(&input), input);
}
