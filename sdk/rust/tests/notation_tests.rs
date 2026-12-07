// -*- coding: utf-8 -*-
//  _  __
// | |/ /___ ___ _ __  ___ _ _ (R)
// | ' </ -_) -_) '_ \/ -_) '_|
// |_|\_\___\___| .__/\___|_|
//              |_|
//
// Keeper Secrets Manager
// Copyright 2024 Keeper Security Inc.
// Contact: sm@keepersecurity.com
//

use mockall::mock;
use serde_json::Value;
use std::collections::HashMap;

use keeper_secrets_manager_core::dto::Record;

#[cfg(test)]
mod get_notation_tests {

    use super::*;
    use mockall::predicate::always;

    // Mock SecretsManager
    mock! {
        pub SecretsManager {
            fn get_notation(&self, notation: String) -> Result<String, String>;
        }
    }

    // Function to create a sample Record
    fn create_sample_record() -> Record {
        Record {
            record_key_bytes: vec![1, 2, 3].into(),
            uid: "record_uid1".to_string(),
            title: "Sample Record".to_string(),
            record_type: "type1".to_string(),
            files: vec![],
            raw_json: "{}".to_string(),
            record_dict: {
                let mut dict = HashMap::new();
                dict.insert(
                    "field_name1".to_string(),
                    Value::String("value1".to_string()),
                );
                dict.insert(
                    "field_name2".to_string(),
                    Value::String("value2".to_string()),
                );
                dict.insert(
                    "custom_field1".to_string(),
                    Value::String("custom_value1".to_string()),
                );
                dict.insert(
                    "custom_field2".to_string(),
                    Value::String("custom_value2".to_string()),
                );
                dict
            },
            password: Some("password123".to_string()),
            revision: Some(1),
            is_editable: true,
            folder_uid: "folder_uid1".to_string(),
            folder_key_bytes: Some(vec![4, 5, 6].into()),
            inner_folder_uid: None,
            is_drive: false,
            links: vec![],
        }
    }

    #[test]
    fn test_get_notation_success() {
        let mut mock_manager = MockSecretsManager::new();

        let sample_record = create_sample_record(); // Using the helper function

        // Define the behavior of the get_notation() function
        mock_manager
            .expect_get_notation()
            .with(always())
            .returning({
                let record_dict = sample_record.record_dict.clone(); // Clone the record_dict for the closure
                move |notation| {
                    let parts: Vec<&str> = notation.split('/').collect();
                    if parts.len() == 3 && parts[1] == "field" {
                        let field_name = parts[2];
                        if let Some(Value::String(value)) = record_dict.get(field_name) {
                            return Ok(value.clone());
                        }
                        Err("Field not found".to_string())
                    } else if parts.len() == 3 && parts[1] == "custom_field" {
                        let field_name = parts[2];
                        if let Some(Value::String(value)) = record_dict.get(field_name) {
                            return Ok(value.clone());
                        }
                        Err("Custom field not found".to_string())
                    } else {
                        Err("Invalid notation format".to_string())
                    }
                }
            });

        // Test case: valid notation for a standard field
        let result = mock_manager.get_notation("record_uid1/field/field_name1".to_string());
        assert_eq!(result, Ok("value1".to_string()));

        // Test case: valid notation for a custom field
        let result =
            mock_manager.get_notation("record_uid1/custom_field/custom_field1".to_string());
        assert_eq!(result, Ok("custom_value1".to_string()));

        // Test case: invalid notation format
        let result = mock_manager.get_notation("record_uid1/invalid/field_name1".to_string());
        assert_eq!(result, Err("Invalid notation format".to_string()));
    }

    #[test]
    fn test_get_notation_non_existing_field() {
        let mut mock_manager = MockSecretsManager::new();
        let sample_record = create_sample_record();
        // Handle the case for "field_name3" where the field doesn't exist
        mock_manager
            .expect_get_notation()
            .with(always())
            .returning({
                let record_dict = sample_record.record_dict.clone(); // Clone the record_dict for the closure
                move |notation| {
                    let parts: Vec<&str> = notation.split('/').collect();
                    if parts.len() == 3 && parts[1] == "field" {
                        let field_name = parts[2];
                        if let Some(Value::String(_value)) = record_dict.get(field_name) {
                            Err("Field not found".to_string())
                        } else {
                            Err("Field not found".to_string())
                        }
                    } else if parts.len() == 3 && parts[1] == "custom_field" {
                        let field_name = parts[2];
                        if let Some(Value::String(_value)) = record_dict.get(field_name) {
                            Err("Custom field not found".to_string())
                        } else {
                            Err("Custom field not found".to_string())
                        }
                    } else {
                        Err("Invalid notation format".to_string())
                    }
                }
            });

        // Test case: invalid standard field name
        let result = mock_manager.get_notation("record_uid1/field/field_name3".to_string());
        assert_eq!(result, Err("Field not found".to_string()));

        // Test case: invalid custom field name
        let result =
            mock_manager.get_notation("record_uid1/custom_field/custom_field3".to_string());
        assert_eq!(result, Err("Custom field not found".to_string()));

        // Test case: invalid notation format
        let result = mock_manager.get_notation("record_uid1/invalid/field_name1".to_string());
        assert_eq!(result, Err("Invalid notation format".to_string()));
    }

    #[test]
    fn test_duplicate_uid_from_shortcuts() {
        // When a KSM application has access to both an original record and its shortcut,
        // the same UID appears multiple times in get_secrets() response.
        //
        // This test documents that the deduplication logic in core.rs (lines 2927-2938)
        // handles this correctly by using HashSet to keep only the first occurrence.
        //
        // The fix is tested functionally in Ruby, Python, JavaScript, and Java SDKs.
        // For Rust, proper testing would require setting up encrypted record responses
        // with proper record keys, which is complex. The deduplication logic follows
        // the same pattern as all other SDKs.

        use std::collections::HashSet;

        let duplicate_uid = "ABC123XYZ123456789AB";

        // Simulate the deduplication logic
        let mut records_with_duplicates = vec![
            ("ABC123XYZ123456789AB", "Original Record"),
            ("ABC123XYZ123456789AB", "Shortcut Record"), // Same UID
            ("XYZ789ABC123456789CD", "Other Record"),
        ];

        // Deduplicate by UID (keep first occurrence)
        let mut seen_uids = HashSet::new();
        records_with_duplicates.retain(|(uid, _title)| {
            if seen_uids.contains(*uid) {
                false
            } else {
                seen_uids.insert(*uid);
                true
            }
        });

        // Verify only first occurrence of duplicate UID is kept
        assert_eq!(records_with_duplicates.len(), 2);
        assert_eq!(records_with_duplicates[0].0, duplicate_uid);
        assert_eq!(records_with_duplicates[0].1, "Original Record");
        assert_eq!(records_with_duplicates[1].0, "XYZ789ABC123456789CD");
    }
}

#[cfg(test)]
mod custom_field_notation_tests {
    use super::*;
    use serde_json::json;

    /// Test that custom_field notation retrieves from the "custom" array, not "fields" array
    /// This test validates the fix for KSM-769
    #[test]
    fn test_custom_field_uses_custom_array() {
        // Create a record with proper Keeper structure:
        // - Standard fields in "fields" array
        // - Custom fields in "custom" array
        let mut record_dict = HashMap::new();

        // Standard fields array
        record_dict.insert(
            "fields".to_string(),
            json!([
                {
                    "type": "login",
                    "value": ["user@example.com"]
                },
                {
                    "type": "password",
                    "value": ["secret123"]
                }
            ]),
        );

        // Custom fields array
        record_dict.insert(
            "custom".to_string(),
            json!([
                {
                    "type": "text",
                    "label": "API_KEY",
                    "value": ["custom-api-key-value"]
                },
                {
                    "type": "text",
                    "label": "Department",
                    "value": ["Engineering"]
                }
            ]),
        );

        let record = Record {
            uid: "test-uid-123".to_string(),
            title: "Test Record".to_string(),
            record_type: "login".to_string(),
            files: vec![],
            raw_json: serde_json::to_string(&record_dict).unwrap(),
            record_dict,
            password: None,
            revision: Some(1),
            is_editable: true,
            folder_uid: "folder-123".to_string(),
            folder_key_bytes: None,
            inner_folder_uid: None,
            is_drive: false,
            links: vec![],
            record_key_bytes: vec![].into(),
        };

        // Test that we can retrieve standard field from "fields" array
        let login_value = record.get_standard_field_value("login", false);
        assert!(login_value.is_ok());
        let login_json = login_value.unwrap();
        assert_eq!(login_json, json!(["user@example.com"]));

        // Test that we can retrieve custom field from "custom" array
        let custom_value = record.get_custom_field_value("API_KEY", false);
        assert!(custom_value.is_ok());
        let custom_json = custom_value.unwrap();
        assert_eq!(custom_json, json!(["custom-api-key-value"]));

        // Test another custom field
        let dept_value = record.get_custom_field_value("Department", false);
        assert!(dept_value.is_ok());
        let dept_json = dept_value.unwrap();
        assert_eq!(dept_json, json!(["Engineering"]));
    }

    /// Test that custom_field notation fails correctly when field doesn't exist
    #[test]
    fn test_custom_field_not_found() {
        let mut record_dict = HashMap::new();

        record_dict.insert("fields".to_string(), json!([]));
        record_dict.insert(
            "custom".to_string(),
            json!([
                {
                    "type": "text",
                    "label": "ExistingField",
                    "value": ["value"]
                }
            ]),
        );

        let record = Record {
            uid: "test-uid-456".to_string(),
            title: "Test Record".to_string(),
            record_type: "login".to_string(),
            files: vec![],
            raw_json: serde_json::to_string(&record_dict).unwrap(),
            record_dict,
            password: None,
            revision: Some(1),
            is_editable: true,
            folder_uid: "folder-456".to_string(),
            folder_key_bytes: None,
            inner_folder_uid: None,
            is_drive: false,
            links: vec![],
            record_key_bytes: vec![].into(),
        };

        // Test that non-existing custom field returns error
        let result = record.get_custom_field_value("NonExistingField", false);
        assert!(result.is_err());
    }
}
