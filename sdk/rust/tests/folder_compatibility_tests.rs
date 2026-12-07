use keeper_secrets_manager_core::dto::dtos::{Folder, KeeperFolder, Record};
use keeper_secrets_manager_core::dto::payload::CreatePayload;
use serde_json::{from_str, from_value, json, to_value, Value};
use std::collections::HashMap;

fn classic_keeper_folder_json() -> Value {
    json!({
        "folder_key": [1, 2, 3],
        "folder_uid": "child",
        "parent_uid": "root",
        "name": "Classic child"
    })
}

#[test]
fn release_base_record_literal_still_compiles() {
    let record = Record {
        record_key_bytes: vec![1, 2, 3].into(),
        uid: "record".to_string(),
        title: "Test record".to_string(),
        record_type: "login".to_string(),
        files: vec![],
        raw_json: "{}".to_string(),
        record_dict: HashMap::new(),
        password: None,
        revision: Some(1),
        is_editable: true,
        folder_uid: "root".to_string(),
        folder_key_bytes: Some(vec![4, 5, 6].into()),
        inner_folder_uid: Some("child".to_string()),
        links: vec![],
    };
    assert_eq!(record.uid, "record");
}

#[test]
fn release_base_keeper_folder_literal_keeps_json_shape() {
    let folder = KeeperFolder {
        folder_key: vec![1, 2, 3].into(),
        folder_uid: "child".to_string(),
        parent_uid: "root".to_string(),
        name: "Classic child".to_string(),
        use_gcm: false,
    };
    let mut expected = classic_keeper_folder_json();
    expected["use_gcm"] = json!(false);
    assert_eq!(to_value(folder).unwrap(), expected);
}

#[test]
fn classic_keeper_folder_json_without_use_gcm_loads() {
    let mut expected = classic_keeper_folder_json();
    let folder: KeeperFolder = from_value(expected.clone()).unwrap();
    assert!(!folder.use_gcm);
    expected["use_gcm"] = json!(false);
    assert_eq!(to_value(folder).unwrap(), expected);
}

#[test]
fn keeper_folder_json_keeps_explicit_gcm() {
    let mut expected = classic_keeper_folder_json();
    expected["use_gcm"] = json!(true);
    let folder: KeeperFolder = from_value(expected.clone()).unwrap();
    assert!(folder.use_gcm);
    assert_eq!(to_value(folder).unwrap(), expected);
}

#[test]
fn classic_folder_json_loads_without_a_new_field() {
    let expected = json!({
        "key": [1, 2, 3],
        "uid": "root",
        "parent_uid": "",
        "name": "",
        "data": {"folderUid": "root", "records": []},
        "folder_records": []
    });
    let folder: Folder = from_value(expected.clone()).unwrap();
    assert!(!folder.is_drive());
    assert_eq!(to_value(folder).unwrap(), expected);
}

#[test]
fn classic_create_payload_keeps_required_folder_key() {
    let payload = CreatePayload::new(
        "test-version".to_string(),
        "client".to_string(),
        "record".to_string(),
        "record-key".to_string(),
        "folder".to_string(),
        String::new(),
        "data".to_string(),
        None,
    );
    let wire_json = payload.to_json().unwrap();
    let mut value: Value = from_str(&wire_json).unwrap();
    assert_eq!(value["folderKey"], "");
    assert_eq!(CreatePayload::from_json(&wire_json).unwrap(), payload);

    value.as_object_mut().unwrap().remove("folderKey");
    assert!(CreatePayload::from_json(&value.to_string()).is_err());
}
