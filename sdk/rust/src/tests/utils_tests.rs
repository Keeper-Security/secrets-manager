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

#[cfg(test)]
mod str_to_bool_tests {
    use crate::utils::str_to_bool;

    #[test]
    fn test_str_to_bool_true_values() {
        // Test all inputs that should return `Ok(true)`
        let true_values = vec!["y", "yes", "t", "true", "on", "1"];

        for val in true_values {
            assert_eq!(
                str_to_bool(val),
                Ok(true),
                "Expected true for input: {}",
                val
            );
        }
    }

    #[test]
    fn test_str_to_bool_false_values() {
        // Test all inputs that should return `Ok(false)`
        let false_values = vec!["n", "no", "f", "false", "off", "0"];

        for val in false_values {
            assert_eq!(
                str_to_bool(val),
                Ok(false),
                "Expected false for input: {}",
                val
            );
        }
    }

    #[test]
    fn test_str_to_bool_case_insensitivity() {
        // Test case-insensitive handling
        let mixed_case_true = vec!["Y", "Yes", "T", "True", "ON", "1"];
        let mixed_case_false = vec!["N", "NO", "F", "False", "OFF", "0"];

        for val in mixed_case_true {
            assert_eq!(
                str_to_bool(val),
                Ok(true),
                "Expected true for input: {}",
                val
            );
        }

        for val in mixed_case_false {
            assert_eq!(
                str_to_bool(val),
                Ok(false),
                "Expected false for input: {}",
                val
            );
        }
    }

    #[test]
    fn test_str_to_bool_invalid_values() {
        // Test invalid inputs that should return an Err
        let invalid_values = vec!["maybe", "onoff", "2", "tru", "yesno", ""];

        for val in invalid_values {
            assert!(
                str_to_bool(val).is_err(),
                "Expected error for input: {}",
                val
            );
        }
    }

    #[test]
    fn test_str_to_bool_error_message() {
        // Test the exact error message for an invalid value
        let invalid_input = "invalid";
        let expected_error = format!("invalid truth value {:?}", invalid_input.to_lowercase());
        assert_eq!(str_to_bool(invalid_input), Err(expected_error));
    }
}

#[cfg(test)]
mod get_os_tests {
    #[cfg(test)]
    use crate::utils::determine_os;

    #[test]
    fn test_get_os_linux() {
        let os = determine_os("linux");
        assert_eq!(os, "linux");
    }

    #[test]
    fn test_get_os_macos() {
        let os = determine_os("macos");
        assert_eq!(os, "macOS");
    }

    #[test]
    fn test_get_os_windows_win32() {
        // Simulate 32-bit Windows
        if cfg!(target_os = "windows") {
            let os = determine_os("windows");
            let windows_32 = os == "win32";
            let windows_64 = os == "win64";
            assert_eq!(true, windows_32 || windows_64);
        }
    }

    #[test]
    fn test_get_os_windows_win64() {
        // Simulate 64-bit Windows
        if cfg!(target_arch = "x86_64") {
            let os = determine_os("windows");
            let windows_32 = os == "win32";
            let windows_64 = os == "win64";
            assert_eq!(true, windows_32 || windows_64);
        }
    }

    #[test]
    fn test_get_os_other_os() {
        let os = determine_os("freebsd");
        assert_eq!(os, "freebsd");

        let os = determine_os("solaris");
        assert_eq!(os, "solaris");

        let os = determine_os("unknown");
        assert_eq!(os, "unknown");
    }
}

#[cfg(test)]
mod bytes_to_string_tests {
    use crate::utils::bytes_to_string;

    #[test]
    fn test_bytes_to_string_valid_utf8() {
        let bytes = b"hello";
        let result = bytes_to_string(bytes);
        assert_eq!(result, Ok("hello".to_string()));

        let bytes = b"world";
        let result = bytes_to_string(bytes);
        assert_eq!(result, Ok("world".to_string()));

        let bytes = b"rust programming";
        let result = bytes_to_string(bytes);
        assert_eq!(result, Ok("rust programming".to_string()));
    }

    #[test]
    fn test_bytes_to_string_invalid_utf8() {
        let bytes: &[u8] = &[0, 159, 146, 150]; // Invalid UTF-8 sequence
        let result = bytes_to_string(bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_bytes_to_string_empty_bytes() {
        let bytes: &[u8] = b"";
        let result = bytes_to_string(bytes);
        assert_eq!(result, Ok("".to_string())); // Empty string from empty byte slice
    }

    #[test]
    fn test_bytes_to_string_mixed_bytes() {
        let bytes: &[u8] = b"valid\xFFinvalid"; // Mixed valid and invalid bytes
        let result = bytes_to_string(bytes);
        assert!(result.is_err());
    }
}

#[cfg(test)]
mod bytes_to_int_tests {
    use num_bigint::BigUint;

    use crate::utils::bytes_to_int;

    #[test]
    fn test_bytes_to_int_valid() {
        let bytes = &[0x01, 0x02, 0x03, 0x04]; // 16909060 in decimal
        let result = bytes_to_int(bytes).unwrap();
        assert_eq!(result, BigUint::from(16909060u64));

        let bytes = &[0xFF, 0xFF, 0xFF, 0xFF]; // 4294967295 in decimal
        let result = bytes_to_int(bytes).unwrap();
        assert_eq!(result, BigUint::from(4294967295u64));

        let bytes = &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]; // 1 in decimal
        let result = bytes_to_int(bytes).unwrap();
        assert_eq!(result, BigUint::from(1u64));

        let bytes = &[0x7F, 0xFF, 0xFF, 0xFF, 0xFF]; // 4294967295 in decimal
        let result = bytes_to_int(bytes).unwrap();
        assert_eq!(result, BigUint::from(549755813887u64));
    }

    #[test]
    fn test_bytes_to_int_empty() {
        let bytes: &[u8] = &[];
        let result = bytes_to_int(bytes).unwrap();
        assert_eq!(result, BigUint::from(0u32)); // Should return None for empty byte slice
    }

    #[test]
    fn test_bytes_to_int_single_byte() {
        let bytes = &[0x01]; // Should return 1
        let result = bytes_to_int(bytes).unwrap();
        assert_eq!(result, BigUint::from(1u32));

        let bytes = &[0xFF]; // Should return 255
        let result = bytes_to_int(bytes).unwrap();
        assert_eq!(result, BigUint::from(255u32));
    }
}

#[cfg(test)]
mod bytes_to_base64_tests {
    use crate::utils::bytes_to_base64;

    #[test]
    fn test_bytes_to_base64_basic() {
        let bytes = b"hello";
        let expected = "aGVsbG8="; // Base64 encoded "hello"
        assert_eq!(bytes_to_base64(bytes), expected);
    }

    #[test]
    fn test_bytes_to_base64_empty() {
        let bytes: &[u8] = b""; // Empty input
        let expected = ""; // Base64 encoding of empty input is also empty
        assert_eq!(bytes_to_base64(bytes), expected);
    }

    #[test]
    fn test_bytes_to_base64_non_ascii() {
        let bytes = [0xF0, 0x9F, 0x98, 0x80]; // Unicode smiley face "😀"
        let expected = "8J+YgA==";
        assert_eq!(bytes_to_base64(&bytes), expected);
    }

    #[test]
    fn test_bytes_to_base64_binary_data() {
        let bytes = [0xFF, 0xD8, 0xFF, 0xE0]; // Start of JPEG header
        let expected = "/9j/4A==";
        assert_eq!(bytes_to_base64(&bytes), expected);
    }
}

#[cfg(test)]
mod base64_to_string_tests {
    use crate::utils::base64_to_string;
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine as _,
    };
    #[test]
    fn test_base64_to_string_valid() {
        let base64_input = STANDARD.encode("hello");
        let expected = "hello";
        assert_eq!(base64_to_string(&base64_input).unwrap(), expected);
    }

    #[test]
    fn test_base64_to_string_empty() {
        let base64_input = URL_SAFE_NO_PAD.encode("");
        let expected = "";
        assert_eq!(base64_to_string(&base64_input).unwrap(), expected);
    }

    #[test]
    fn test_base64_to_string_invalid_base64() {
        let base64_input = "!!not_base64!!";
        let result = base64_to_string(base64_input);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Failed to decode Base64 string"));
    }

    #[test]
    fn test_base64_to_string_invalid_utf8() {
        let invalid_utf8_bytes = vec![0xF0, 0x28, 0x8C, 0x28]; // Invalid UTF-8 byte sequence
        let base64_input = URL_SAFE_NO_PAD.encode(&invalid_utf8_bytes);
        let result = base64_to_string(&base64_input);
        assert!(result.is_err());
        assert_eq!(
            result,
            Err(crate::custom_error::KSMRError::DecodeError(
                "Failed to decode Base64 string".to_string()
            ))
        );
    }
}

#[cfg(test)]
mod url_safe_str_to_bytes_tests {
    use crate::{custom_error::KSMRError, utils::url_safe_str_to_bytes};

    #[test]
    fn test_url_safe_str_to_bytes_valid() {
        let input = "dGVzdGxlbjgq"; // This is base64 for "testlen8"
        let result = url_safe_str_to_bytes(input);
        assert_eq!(result, Ok(vec![116, 101, 115, 116, 108, 101, 110, 56, 42]));
        // Valid input
    }

    #[test]
    fn test_url_safe_str_to_bytes_invalid() {
        let input = "invalid_base64_string";
        let result = url_safe_str_to_bytes(input);
        assert_eq!(
            result,
            Err(KSMRError::DecodeError(
                "Invalid input length: 21".to_string()
            ))
        ); // Expect an invalid base64 error
    }

    #[test]
    fn test_url_safe_str_to_bytes_empty() {
        let input = "";
        let result = url_safe_str_to_bytes(input);
        assert_eq!(result, Ok(Vec::new())); // Expect decoded bytes too short error when we are checking for minimum length
                                            // assert_eq!(result, Ok(vec![]));
    }

    #[test]
    fn test_url_safe_str_to_bytes_special_characters() {
        let input = "dGVzdGxlbjgq"; // This is base64 for "star"
        let result = url_safe_str_to_bytes(input);
        // Assuming that this special character results in fewer than 8 bytes
        assert_eq!(result, Ok(vec![116, 101, 115, 116, 108, 101, 110, 56, 42]));
    }
}

#[cfg(test)]
mod url_safe_str_to_int_tests {
    use num_bigint::BigUint;
    use std::str::FromStr;

    use crate::{custom_error::KSMRError, utils::url_safe_str_to_int};

    #[test]
    fn test_url_safe_str_to_int_invalid_base64() {
        let input = "invalid_base64_string!";
        let result = url_safe_str_to_int(input);
        assert_eq!(
            result,
            Err(KSMRError::DecodeError(
                "Invalid symbol 33, offset 21.".to_string()
            ))
        );
    }

    #[test]
    fn test_url_safe_str_to_int_decoded_bytes_too_short() {
        let input = "aA=="; // Base64 for "a" (1 byte)
        let result = url_safe_str_to_int(input);
        assert_eq!(
            result,
            Err(KSMRError::DecodeError("Invalid padding".to_string()))
        ); // Expecting InsufficientBytes error
    }

    #[test]
    fn test_url_safe_str_to_int_empty_string() {
        let input = "";
        let result = url_safe_str_to_int(input);
        assert_ne!(
            result,
            Err(KSMRError::InsufficientBytes(
                "Input string is empty".to_string()
            ))
        );
    }

    #[test]
    fn test_url_safe_str_to_int_special_characters() {
        let input = "4oCU";
        let _expected = BigUint::from_str("14844052").unwrap(); // this is expected if decoder bytes should be of at least 8 bytes long condition is not present.
        let result = url_safe_str_to_int(input);
        assert_eq!(result, Ok(_expected));
    }
}

#[cfg(test)]
mod generate_uid_bytes_tests {
    use crate::utils::generate_uid_bytes;
    use std::collections::HashSet;
    #[test]
    fn test_generate_uid_bytes_with_valid_dash() {
        let uid_bytes = generate_uid_bytes();

        assert!(uid_bytes.len() == 16); // Ensure the length of uid_bytes is 16

        let mut bytes_hashset: HashSet<_> = HashSet::new();
        for _ in 1..=100 {
            bytes_hashset.insert(generate_uid_bytes());
        }

        assert_eq!(bytes_hashset.len(), 100);
    }
}

#[cfg(all(test, feature = "totp"))]
mod temp_otp_codes_tests {
    use crate::utils::TotpCode;

    #[test]
    fn test_totp_code_creation() {
        let cases = vec![
            ("123456".to_string(), 30, 60),
            ("654321".to_string(), 10, 30),
            ("111111".to_string(), 0, 60),
            ("999999".to_string(), 5, 45),
        ];

        for (code, time_left, period) in cases {
            let totp = TotpCode::new(code.clone(), time_left, period);
            assert_eq!(totp.get_code(), code);
            assert_eq!(totp.get_time_left(), time_left);
            assert_eq!(totp.get_period(), period);
        }
    }

    #[test]
    fn test_get_code() {
        let cases = vec![
            ("123456".to_string(), 30, 60, "123456"),
            ("654321".to_string(), 10, 30, "654321"),
            ("000000".to_string(), 20, 60, "000000"),
        ];

        for (code, time_left, period, expected_code) in cases {
            let totp = TotpCode::new(code, time_left, period);
            assert_eq!(totp.get_code(), expected_code);
        }
    }

    #[test]
    fn test_get_time_left() {
        let cases = vec![
            ("123456".to_string(), 30, 60, 30),
            ("654321".to_string(), 10, 30, 10),
            ("000000".to_string(), 45, 60, 45),
        ];

        for (code, time_left, period, expected_time_left) in cases {
            let totp = TotpCode::new(code, time_left, period);
            assert_eq!(totp.get_time_left(), expected_time_left);
        }
    }

    #[test]
    fn test_get_period() {
        let cases = vec![
            ("123456".to_string(), 30, 60, 60),
            ("654321".to_string(), 10, 30, 30),
            ("000000".to_string(), 45, 45, 45),
        ];

        for (code, time_left, period, expected_period) in cases {
            let totp = TotpCode::new(code, time_left, period);
            assert_eq!(totp.get_period(), expected_period);
        }
    }
}

#[cfg(all(test, feature = "totp"))]
mod get_totp_code_tests {
    use crate::utils::get_totp_code;
    use crate::utils::TotpCode;

    #[test]
    fn test_valid_totp_code_sha1() {
        let url: &str =
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30";
        let totp: TotpCode = get_totp_code(url).expect("Expected a valid TOTP code");
        assert_eq!(totp.get_code().len(), 6);
        assert_eq!(totp.get_period(), 30);
    }

    #[test]
    fn test_valid_totp_code_sha256() {
        let url: &str =
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60";
        let totp: TotpCode = get_totp_code(url).expect("Expected a valid TOTP code");
        assert_eq!(totp.get_code().len(), 8);
        assert_eq!(totp.get_period(), 60);
    }

    #[test]
    fn test_valid_totp_code_sha512() {
        let url: &str =
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=8&period=60";
        let totp: TotpCode = get_totp_code(url).expect("Expected a valid TOTP code");
        assert_eq!(totp.get_code().len(), 8);
        assert_eq!(totp.get_period(), 60);
    }

    // #[test]
    // fn test_invalid_scheme() {
    //     let url: &str = "http://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1";
    //     let err: String = get_totp_code(url).expect_err("Expected error due to invalid scheme");
    //     assert_eq!(err, "Not an otpauth URI");
    // }

    // #[test]
    // fn test_missing_secret() {
    //     let url: &str = "otpauth://totp/Test?algorithm=SHA1";
    //     let err: String = get_totp_code(url).expect_err("Expected error due to missing secret");
    //     assert_eq!(err, "TOTP secret not found in URI");
    // }

    // #[test]
    // fn test_invalid_secret_format() {
    //     let url: &str = "otpauth://totp/Test?secret=INVALIDSECRET&algorithm=SHA1";
    //     let err: String =
    //         get_totp_code(url).expect_err("Expected error due to invalid secret format");
    //     assert_eq!(err, "Invalid secret format");
    // }

    // #[test]
    // fn test_invalid_algorithm() {
    //     let url: &str = "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=MD5";
    //     let err: String = get_totp_code(url).expect_err("Expected error due to invalid algorithm");
    //     assert_eq!(err, "Invalid algorithm: MD5");
    // }

    #[test]
    fn test_custom_digits_and_period() {
        let url: &str =
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=8&period=45";
        let totp: TotpCode = get_totp_code(url).expect("Expected a valid TOTP code");
        assert_eq!(totp.get_code().len(), 8);
        assert_eq!(totp.get_period(), 45);
    }
}

#[cfg(test)]
mod random_sample_tests {
    use crate::utils::random_sample;

    #[test]
    fn test_sample_length_zero() {
        // Case: sample_length is zero, should return an empty string
        let result = random_sample(0, "abc").expect("Expected Ok result");
        assert_eq!(result, "");
    }

    #[test]
    fn test_sample_string_empty() {
        // Case: sample_string is empty, should return an error
        let result = random_sample(5, "");
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "sample_string must not be empty"
        );
    }

    #[test]
    fn test_sample_length_with_valid_string() {
        // Case: Generate a sample of specified length with a non-empty string
        let sample_length = 5;
        let result = random_sample(sample_length, "abcdef").expect("Expected Ok result");
        assert_eq!(result.len(), sample_length);

        // Check that all characters in result are from sample_string
        for char in result.chars() {
            assert!("abcdef".contains(char));
        }
    }

    #[test]
    fn test_sample_length_exceeds_string_length() {
        // Case: Generate a sample longer than sample_string length
        let sample_length = 10;
        let result = random_sample(sample_length, "abc").expect("Expected Ok result");
        assert_eq!(result.len(), sample_length);

        // Check that all characters in result are from sample_string
        for char in result.chars() {
            assert!("abc".contains(char));
        }
    }

    #[test]
    fn test_single_character_string() {
        // Case: sample_string has only one character
        let result = random_sample(5, "a").expect("Expected Ok result");
        assert_eq!(result, "aaaaa");
    }
}

#[cfg(test)]
#[cfg(target_os = "windows")]
mod get_windows_user_sid_and_name_tests {
    use crate::utils::get_windows_user_sid_and_name;
    use std::os::windows::process::ExitStatusExt;
    use std::process::Output;

    #[test]
    fn test_get_windows_user_sid_and_name_with_mock() {
        let mock_command = || Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: b"Domain\\Username S-1-5-21-3623811015-3361044348-30300820-1013".to_vec(),
            stderr: Vec::new(),
        };

        let (sid, username) = get_windows_user_sid_and_name(Some(mock_command));
        assert_eq!(
            sid,
            Some("S-1-5-21-3623811015-3361044348-30300820-1013".to_string())
        );
        assert_eq!(username, Some("Username".to_string()));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_get_windows_user_sid_and_name_real_command() {
        let (sid, username) = get_windows_user_sid_and_name::<fn() -> Output>(None);
        assert!(sid.is_some());
        assert!(username.is_some());
    }
}

#[cfg(test)]
mod set_config_mode_tests {
    use crate::utils::set_config_mode;
    use serial_test::serial;
    use std::env;
    use std::fs;
    #[cfg(not(target_os = "windows"))]
    use std::fs::File;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[serial]
    #[cfg(target_os = "windows")]
    #[test]
    fn test_set_config_mode_windows_skip_mode() {
        env::set_var("KSM_CONFIG_SKIP_MODE", "true");

        // Mock file path
        let file_path = "C:\\path\\to\\config_file.txt";

        // If `KSM_CONFIG_SKIP_MODE` is true, function should return Ok without setting mode.
        assert!(set_config_mode(file_path).is_ok());

        env::remove_var("KSM_CONFIG_SKIP_MODE");
    }

    #[serial]
    #[cfg(target_os = "windows")]
    #[test]
    fn test_set_config_mode_windows_with_icacls() {
        let temp_dir = tempfile::tempdir().expect("Cannot create a temporary directory");
        let file_path = temp_dir.path().join("config_file.txt");
        fs::write(&file_path, b"").expect("Cannot create the test file");

        set_config_mode(file_path.to_str().expect("The test path is not UTF-8"))
            .expect("Cannot set the test file permissions");
    }

    #[serial]
    #[cfg(target_family = "unix")]
    #[test]
    fn test_set_config_mode_unix() {
        // Create a temporary file to test Unix permissions
        let file_path = "/tmp/test_config_file.txt";
        File::create(file_path).expect("Failed to create test file");

        // Execute the function to set Unix permissions
        let result = set_config_mode(file_path);

        // Assert that the function completed successfully
        assert!(result.is_ok());

        // Check file permissions
        let metadata = fs::metadata(file_path).expect("Failed to read metadata");
        let permissions = metadata.permissions();

        // Ensure the file permissions are set to 0o600
        assert_eq!(permissions.mode() & 0o777, 0o600);

        // Clean up
        fs::remove_file(file_path).expect("Failed to delete test file");
    }

    #[serial]
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_set_config_mode_env_skip() {
        // Set environment variable to skip setting the mode
        env::set_var("KSM_CONFIG_SKIP_MODE", "true");

        // Create a dummy file for testing
        let file_path = "/tmp/test_config_file_skip.txt";
        File::create(file_path).expect("Failed to create test file");

        // Call the function and expect it to return Ok immediately
        let result = set_config_mode(file_path);
        assert!(result.is_ok());

        // Clean up
        fs::remove_file(file_path).expect("Failed to delete test file");

        // Clear environment variable
        env::remove_var("KSM_CONFIG_SKIP_MODE");
    }
}

#[cfg(test)]
mod check_config_mode_tests {
    use crate::utils::check_config_mode;
    use crate::utils::ConfigError;
    use serial_test::serial;
    use std::env;
    use std::fs;
    // #[cfg(target_os = "windows")]
    // use std::io::{self, Write};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    // #[cfg(target_os = "windows")]
    // use std::process::Command;
    // #[cfg(target_os = "windows")]
    // use tempfile::NamedTempFile;

    // Helper function to create a temporary file for testing
    fn create_temp_file_with_permissions(content: &str, _mode: u32) -> String {
        // let temp_file = tempfile::NamedTempFile::new().unwrap();
        // let path = temp_file.path().to_str().unwrap().to_string();

        let path = Path::new("./test_temp_file.txt");
        if path.exists() {
            fs::remove_file(path).unwrap();
        }
        fs::write(&path, content).unwrap();

        // Set the file permissions
        #[cfg(unix)]
        {
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(_mode);
            fs::set_permissions(path, permissions).expect("Unable to set permissions");

            // // Adjust ownership (Unix only)
            // Command::new("chown")
            //     .arg("$(whoami)")
            //     .arg(path.to_str().unwrap())
            //     .status()
            //     .expect("Failed to change file ownership");
        }

        return path.to_str().unwrap().to_string();
    }

    #[test]
    #[serial]
    #[cfg(target_os = "windows")]
    fn test_check_config_mode_windows_no_file() {
        // Test for a non-existent file on Windows
        let path = "C:\\path\\to\\nonexistent_file.txt";
        let result = check_config_mode(path);
        assert!(result.is_err());
        if let Err(ConfigError::FileNotFound(ref path)) = result {
            assert_eq!(path, path);
        }
        if Path::new(path).exists() {
            fs::remove_file(path).unwrap();
        }
    }

    #[serial]
    #[cfg(target_os = "windows")]
    #[test]
    fn test_check_config_mode_windows_permission_denied() {
        // Test for a file that exists but is permission denied
        let path = create_temp_file_with_permissions("content", 0o000); // No permissions
        let result = check_config_mode(&path);
        assert!(result.is_err());
        if let Err(ConfigError::PermissionDenied(ref denied_path)) = result {
            assert_eq!(denied_path, &path);
        }
        if Path::new("./test_temp_file.txt").exists() {
            fs::remove_file(Path::new("./test_temp_file.txt")).unwrap();
        }
    }

    #[serial]
    #[cfg(target_os = "windows")]
    #[test]
    fn test_check_config_mode_windows_too_open_permissions() {
        // Create a temporary file and set too open permissions
        let path = create_temp_file_with_permissions("content", 0o777); // World writable
        let result = check_config_mode(&path);
        assert!(result.is_err());
        if let Err(ConfigError::PermissionDenied(ref denied_path)) = result {
            assert_eq!(
                denied_path.as_str(),
                format!("File permissions too open for {}", &path)
            );
        }
        if Path::new("./test_temp_file.txt").exists() {
            fs::remove_file(Path::new("./test_temp_file.txt")).unwrap();
        }
    }

    #[serial]
    #[cfg(target_os = "windows")]
    #[test]
    fn test_check_config_mode_windows_proper_permissions() {
        // Test with a file that has proper permissions
        let path = create_temp_file_with_permissions("content", 0o600); // Owner only
        let result = check_config_mode(&path);
        assert!(result.is_ok());
        assert!(result.unwrap());
        if Path::new("./test_temp_file.txt").exists() {
            fs::remove_file(Path::new("./test_temp_file.txt")).unwrap();
        }
    }

    #[serial]
    #[test]
    fn test_check_config_mode_unix_no_file() {
        // Test for a non-existent file on Unix
        let result = check_config_mode("/path/to/nonexistent_file.txt");
        assert!(result.is_err());
        if let Err(ConfigError::FileNotFound(ref path)) = result {
            assert_eq!(path, "/path/to/nonexistent_file.txt");
        }
        if Path::new("./test_temp_file.txt").exists() {
            fs::remove_file(Path::new("./test_temp_file.txt")).unwrap();
        }
    }

    #[serial]
    #[test]
    fn test_check_config_mode_unix_permission_denied() {
        // Test for a file that exists but is permission denied
        let path = create_temp_file_with_permissions("content", 0o000); // No permissions
        let result = check_config_mode(&path);
        assert!(result.is_err());
        if let Err(ConfigError::PermissionDenied(ref denied_path)) = result {
            assert_eq!(denied_path, &path);
        }
        if Path::new("./test_temp_file.txt").exists() {
            fs::remove_file(Path::new("./test_temp_file.txt")).unwrap();
        }
    }

    #[serial]
    #[test]
    fn test_check_config_mode_unix_too_open_permissions() {
        // Create a temporary file and set too open permissions
        let path = create_temp_file_with_permissions("content", 0o777); // World writable
        let result = check_config_mode(&path);
        assert!(result.is_err());
        if let Err(ConfigError::PermissionDenied(ref denied_path)) = result {
            assert_eq!(
                denied_path.as_str(),
                format!("File permissions too open for {}", &path)
            );
        }
        if Path::new("./test_temp_file.txt").exists() {
            fs::remove_file(Path::new("./test_temp_file.txt")).unwrap();
        }
    }

    #[serial]
    #[test]
    fn test_check_config_mode_unix_proper_permissions() {
        // Test with a file that has proper permissions
        let path = create_temp_file_with_permissions("content", 0o600); // Owner only
        let result = check_config_mode(&path);
        assert!(result.is_ok());
        assert!(result.unwrap());
        if Path::new("./test_temp_file.txt").exists() {
            fs::remove_file(Path::new("./test_temp_file.txt")).unwrap();
        }
    }

    #[test]
    #[serial]
    fn test_check_config_mode_skip_mode_check() {
        // Test to skip mode check via environment variable
        env::set_var("KSM_CONFIG_SKIP_MODE", "TRUE");
        let path = create_temp_file_with_permissions("content", 0o600);
        let result = check_config_mode(&path);
        assert!(result.is_ok());
        assert!(result.unwrap());
        env::remove_var("KSM_CONFIG_SKIP_MODE"); // Clean up
        if Path::new("./test_temp_file.txt").exists() {
            fs::remove_file(Path::new("./test_temp_file.txt")).unwrap();
        }
    }

    #[test]
    #[serial]
    fn test_check_config_mode_skip_warning() {
        // Test skipping warning
        let path = create_temp_file_with_permissions("content", 0o600);
        env::set_var("KSM_CONFIG_SKIP_MODE_WARNING", "TRUE");
        let result = check_config_mode(&path);
        assert!(result.is_ok());
        assert!(result.unwrap());
        env::remove_var("KSM_CONFIG_SKIP_MODE_WARNING"); // Clean up
        if Path::new("./test_temp_file.txt").exists() {
            fs::remove_file(Path::new("./test_temp_file.txt")).unwrap();
        }
    }
}

#[cfg(all(test, feature = "password-gen"))]
mod generate_password_tests {
    use crate::{
        custom_error::KSMRError,
        utils::{
            generate_password, generate_password_with_options, PasswordOptions, SPECIAL_CHARACTERS,
        },
    };

    #[test]
    fn test_generate_password_default_options() {
        let options = PasswordOptions::new().length(32);
        let password = generate_password_with_options(options).unwrap();
        assert_eq!(password.len(), 32);
    }

    #[test]
    fn test_generate_password_with_lowercase() {
        let options = PasswordOptions::new().length(32).lowercase(4);
        let password = generate_password_with_options(options).unwrap();
        assert_eq!(password.len(), 32);
        assert!(password.chars().filter(|c| c.is_lowercase()).count() >= 4);
    }

    #[test]
    fn test_generate_password_with_uppercase() {
        let options = PasswordOptions::new().length(32).uppercase(4);
        let password = generate_password_with_options(options).unwrap();
        assert_eq!(password.len(), 32);
        assert!(password.chars().filter(|c| c.is_uppercase()).count() >= 4);
    }

    #[test]
    fn test_generate_password_with_digits() {
        let options = PasswordOptions::new().length(32).digits(4);
        let password = generate_password_with_options(options).unwrap();
        assert_eq!(password.len(), 32);
        assert!(password.chars().filter(|c| c.is_ascii_digit()).count() >= 4);
    }

    #[test]
    fn test_generate_password_with_special_characters() {
        let options = PasswordOptions::new().length(32).special_characters(4);
        let password = generate_password_with_options(options).unwrap();
        assert_eq!(password.len(), 32);
        assert!(
            password
                .chars()
                .filter(|c| SPECIAL_CHARACTERS.contains(*c))
                .count()
                >= 4
        );
    }

    #[test]
    fn test_generate_password_with_all_character_types() {
        let options = PasswordOptions::new()
            .length(32)
            .lowercase(4)
            .uppercase(4)
            .digits(4)
            .special_characters(4);
        let password = generate_password_with_options(options).unwrap();
        assert_eq!(password.len(), 32);
        assert!(password.chars().filter(|c| c.is_lowercase()).count() >= 4);
        assert!(password.chars().filter(|c| c.is_uppercase()).count() >= 4);
        assert!(password.chars().filter(|c| c.is_ascii_digit()).count() >= 4);
        assert!(
            password
                .chars()
                .filter(|c| SPECIAL_CHARACTERS.contains(*c))
                .count()
                >= 4
        );
    }

    #[test]
    fn test_generate_password_with_exceeding_character_count() {
        let options = PasswordOptions::new()
            .length(20)
            .lowercase(15)
            .uppercase(10)
            .digits(10);
        assert_invalid_policy(options);
        let options = PasswordOptions::new().length(6).lowercase(-5).uppercase(2);
        assert_invalid_policy(options);
    }

    #[test]
    fn test_generate_password_with_zero_length() {
        let options = PasswordOptions::new().length(0);
        let result = generate_password_with_options(options);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().len(), 32);
    }

    #[test]
    fn test_generate_password_with_only_special_characters() {
        let options = PasswordOptions::new()
            .length(32)
            .special_characters(32)
            .special_characterset("!@#$%^&*()".to_string());
        let password = generate_password_with_options(options).unwrap();
        assert_eq!(password.len(), 32);
        assert!(password.chars().all(|c| "!@#$%^&*()".contains(c)));
    }

    #[test]
    fn test_generate_password_with_no_constraints() {
        let options = PasswordOptions::new().length(32);
        let password = generate_password_with_options(options).unwrap();
        assert_eq!(password.len(), 32);
        assert!(password
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || SPECIAL_CHARACTERS.contains(c)));
    }

    #[test]
    fn test_generate_password_with_exact_counts() {
        // Test exact character counts with negative values (KSM-782)
        let options = PasswordOptions::new()
            .lowercase(-8)
            .uppercase(-8)
            .digits(-6)
            .special_characters(-4);
        let password = generate_password_with_options(options).unwrap();

        // Should be exactly 26 characters (8+8+6+4)
        assert_eq!(password.len(), 26);

        // Should have EXACTLY the specified counts
        assert_eq!(password.chars().filter(|c| c.is_lowercase()).count(), 8);
        assert_eq!(password.chars().filter(|c| c.is_uppercase()).count(), 8);
        assert_eq!(password.chars().filter(|c| c.is_ascii_digit()).count(), 6);

        let special_count = password
            .chars()
            .filter(|c| !c.is_lowercase() && !c.is_uppercase() && !c.is_ascii_digit())
            .count();
        assert_eq!(special_count, 4);
    }

    #[test]
    fn test_generate_password_with_zero_exact_count() {
        // Test zero value (also treated as exact count)
        let options = PasswordOptions::new()
            .lowercase(-10)
            .uppercase(-10)
            .digits(0) // Zero should be treated as exact 0
            .special_characters(-6);
        let password = generate_password_with_options(options).unwrap();

        assert_eq!(password.len(), 26); // 10+10+0+6
        assert_eq!(password.chars().filter(|c| c.is_ascii_digit()).count(), 0);
    }

    #[test]
    fn test_generate_password_mixed_exact_and_minimum() {
        // Test mixing negative (exact) and positive (minimum) values
        let options = PasswordOptions::new()
            .length(30)
            .lowercase(-10) // EXACTLY 10
            .uppercase(5) // AT LEAST 5
            .digits(0); // NO digits
        let password = generate_password_with_options(options).unwrap();

        assert_eq!(password.len(), 30);
        assert_eq!(
            password.chars().filter(char::is_ascii_lowercase).count(),
            10
        );
        assert!(password.chars().filter(char::is_ascii_uppercase).count() >= 5);
        assert!(password
            .chars()
            .all(|c| c.is_ascii_alphabetic() || SPECIAL_CHARACTERS.contains(c)));
    }

    #[test]
    fn test_generate_password_all_exact_counts() {
        // Test when all counts are exact (all negative)
        let options = PasswordOptions::new()
            .lowercase(-12)
            .uppercase(-8)
            .digits(-5)
            .special_characters(-7);
        let password = generate_password_with_options(options).unwrap();

        // Total should be sum of absolute values: 32
        assert_eq!(password.len(), 32);
        assert_eq!(password.chars().filter(|c| c.is_lowercase()).count(), 12);
        assert_eq!(password.chars().filter(|c| c.is_uppercase()).count(), 8);
        assert_eq!(password.chars().filter(|c| c.is_ascii_digit()).count(), 5);

        let special_count = password
            .chars()
            .filter(|c| !c.is_lowercase() && !c.is_uppercase() && !c.is_ascii_digit())
            .count();
        assert_eq!(special_count, 7);
    }

    #[test]
    fn test_generate_password_single_exact_count() {
        // Test single exact count with others minimum
        let options = PasswordOptions::new().length(25).lowercase(-10); // EXACTLY 10, others fill remaining 15
        let password = generate_password_with_options(options).unwrap();

        assert_eq!(password.len(), 25);
        assert_eq!(password.chars().filter(|c| c.is_lowercase()).count(), 10);
    }

    #[test]
    fn test_generate_password_extends_length_for_exact_counts_without_minimums() {
        let options = PasswordOptions::new().length(10).lowercase(-20);
        let password = generate_password_with_options(options).unwrap();

        assert_eq!(password.len(), 20);
        assert!(password.chars().all(|c| c.is_ascii_lowercase()));
    }

    const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
    const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const DIGITS: &str = "0123456789";

    fn assert_invalid_policy(options: PasswordOptions) {
        assert!(matches!(
            generate_password_with_options(options),
            Err(KSMRError::PasswordCreationError(_))
        ));
    }

    fn special_only_options(length: usize, alphabet: &str) -> PasswordOptions {
        PasswordOptions::new()
            .length(length)
            .lowercase(0)
            .uppercase(0)
            .digits(0)
            .special_characterset(alphabet.to_string())
    }

    fn assert_two_draws_can_repeat(options: impl Fn() -> PasswordOptions) {
        let mut saw_repeat = false;
        for _ in 0..64 {
            let password = generate_password_with_options(options()).unwrap();
            assert_eq!(password.len(), 2);
            assert!(password.chars().all(|c| "!?".contains(c)));
            saw_repeat |= password == "!!" || password == "??";
        }
        // Each pair can contain two copies of the same character.
        assert!(saw_repeat, "no sample contained a repeated character");
    }

    #[test]
    fn test_generate_password_required_draws_can_repeat() {
        assert_two_draws_can_repeat(|| special_only_options(2, "!?").special_characters(2));
    }

    #[test]
    fn test_generate_password_extra_draws_can_repeat() {
        assert_two_draws_can_repeat(|| special_only_options(2, "!?"));
    }

    #[test]
    fn test_generate_password_ignores_duplicate_custom_characters() {
        // Repeated entries must not increase the chance of a character.
        // A wide interval around half of the draws keeps the test stable.
        let length = 4096;
        let alphabet = "!!!!!?";
        for (source, options) in [
            (
                "required",
                special_only_options(length, alphabet).special_characters(4096),
            ),
            ("extra", special_only_options(length, alphabet)),
        ] {
            let password = generate_password_with_options(options).unwrap();
            assert_eq!(password.len(), length);
            assert!(password.chars().all(|c| alphabet.contains(c)));
            let question_marks = password.chars().filter(|&c| c == '?').count();
            assert!(
                (length / 4..=3 * length / 4).contains(&question_marks),
                "unexpected character distribution for {source} draws"
            );
        }
    }

    #[test]
    fn test_generate_password_rejects_empty_required_alphabet() {
        for count in [2, -2] {
            assert_invalid_policy(
                PasswordOptions::new()
                    .length(8)
                    .special_characters(count)
                    .special_characterset(String::new()),
            );
        }
    }

    #[test]
    fn test_generate_password_rejects_missing_extra_alphabet() {
        assert_invalid_policy(special_only_options(8, "").lowercase(-2));
    }

    #[test]
    fn test_generate_password_rejects_empty_result() {
        for length in [8, usize::MAX] {
            assert_invalid_policy(special_only_options(length, "!?").special_characters(0));
        }
    }

    #[test]
    fn test_generate_password_rejects_overlapping_custom_alphabet() {
        for alphabet in ["a!", "A!", "0!"] {
            assert_invalid_policy(special_only_options(2, alphabet).special_characters(2));
            assert_invalid_policy(special_only_options(2, alphabet));
        }
    }

    #[test]
    fn test_generate_password_rejects_disallowed_custom_characters() {
        // Control characters and whitespace other than the ASCII space come first.
        // Then come the first and last character of each default ignorable range.
        // The last line adds some characters inside those ranges.
        let rejected = concat!(
            "\0\t\n\r\u{7F}\u{85}\u{A0}\u{1680}\u{2000}\u{200A}\u{2028}\u{2029}",
            "\u{202F}\u{205F}\u{3000}",
            "\u{AD}\u{34F}\u{61C}\u{115F}\u{1160}\u{17B4}\u{17B5}\u{180B}\u{180F}",
            "\u{200B}\u{200F}\u{202A}\u{202E}\u{2060}\u{206F}\u{3164}\u{FE00}\u{FE0F}",
            "\u{FEFF}\u{FFA0}\u{FFF0}\u{FFF8}\u{1BCA0}\u{1BCA3}\u{1D173}\u{1D17A}",
            "\u{E0000}\u{E0FFF}\u{180E}\u{200D}\u{2066}\u{E0001}",
        );
        assert_eq!(rejected.chars().count(), 47);
        for character in rejected.chars() {
            let alphabet = format!("!{character}");
            let code_point = format!("U+{:04X}", u32::from(character));
            for options in [
                special_only_options(2, &alphabet).special_characters(2),
                special_only_options(2, &alphabet),
            ] {
                match generate_password_with_options(options) {
                    Err(KSMRError::PasswordCreationError(message)) => {
                        assert!(message.contains(&code_point), "{message}");
                    }
                    _ => panic!("the set check accepted {code_point}"),
                }
            }
        }
    }

    #[test]
    fn test_generate_password_accepts_ascii_symbols_and_space() {
        let alphabet = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
        assert_eq!(alphabet.chars().count(), 33);
        let options = special_only_options(64, alphabet).special_characters(8);
        let password = generate_password_with_options(options).unwrap();
        assert_eq!(password.chars().count(), 64);
        assert!(password.chars().all(|c| alphabet.contains(c)));
    }

    #[test]
    fn test_generate_password_accepts_visible_unicode_characters() {
        // Visible characters, including characters next to rejected ranges.
        for character in [
            '\u{AC}', '\u{AE}', '\u{2010}', '\u{2030}', '\u{2070}', '\u{3165}', '\u{FFA1}',
            '\u{FFFD}', 'é', '🙂',
        ] {
            let alphabet = format!("!{character}");
            let options = special_only_options(8, &alphabet).special_characters(2);
            let password = generate_password_with_options(options).unwrap();
            assert_eq!(password.chars().count(), 8);
            assert!(password.chars().all(|c| alphabet.contains(c)));
        }
    }

    #[test]
    fn test_generate_password_ignores_inactive_custom_alphabet() {
        let alphabet = "aA0!";
        for options in [
            special_only_options(8, alphabet)
                .lowercase(3)
                .special_characters(0),
            special_only_options(8, alphabet).lowercase(8),
        ] {
            let password = generate_password_with_options(options).unwrap();
            assert_eq!(password.len(), 8);
            assert!(password.chars().all(|c| c.is_ascii_lowercase()));
        }
    }

    #[test]
    fn test_generate_password_accepts_empty_optional_custom_alphabet() {
        let password = generate_password_with_options(
            PasswordOptions::new()
                .length(8)
                .special_characterset(String::new()),
        )
        .unwrap();
        assert_eq!(password.len(), 8);
        assert!(password.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn test_generate_password_counts_unicode_scalars() {
        let alphabet = "é🙂";
        let options = special_only_options(8, alphabet).special_characters(2);
        let password = generate_password_with_options(options).unwrap();
        assert_eq!(password.chars().count(), 8);
        assert!(password.chars().all(|c| alphabet.contains(c)));
    }

    #[test]
    fn test_generate_password_checks_length_limit() {
        assert_eq!(
            generate_password_with_options(PasswordOptions::new().length(4096))
                .unwrap()
                .len(),
            4096
        );
        for length in [4097, usize::MAX] {
            assert_invalid_policy(PasswordOptions::new().length(length));
        }
        assert_invalid_policy(PasswordOptions::new().length(4097).lowercase(-2));
        assert_invalid_policy(special_only_options(4097, "!?").special_characters(2));
    }

    #[test]
    fn test_generate_password_ignores_requested_length_for_exact_counts() {
        for length in [4097, usize::MAX] {
            let options = special_only_options(length, "!?").special_characters(-2);
            let password = generate_password_with_options(options).unwrap();
            assert_eq!(password.len(), 2);
            assert!(password.chars().all(|c| "!?".contains(c)));
        }
    }

    #[test]
    fn test_generate_password_checks_exact_count_limits() {
        let exact_counts_at_limit = || {
            PasswordOptions::new()
                .length(usize::MAX)
                .lowercase(-2048)
                .uppercase(-2048)
                .digits(0)
                .special_characters(0)
        };
        let password = generate_password_with_options(exact_counts_at_limit()).unwrap();
        assert_eq!(password.len(), 4096);
        assert_eq!(
            password.chars().filter(char::is_ascii_lowercase).count(),
            2048
        );
        assert_eq!(
            password.chars().filter(char::is_ascii_uppercase).count(),
            2048
        );
        assert_invalid_policy(exact_counts_at_limit().digits(-1));
    }

    #[test]
    fn test_generate_password_checks_count_limits() {
        let options = PasswordOptions::new()
            .length(1)
            .lowercase(-2048)
            .uppercase(-2048);
        let password = generate_password_with_options(options).unwrap();
        assert_eq!(password.len(), 4096);
        assert_eq!(
            password.chars().filter(char::is_ascii_lowercase).count(),
            2048
        );
        assert_eq!(
            password.chars().filter(char::is_ascii_uppercase).count(),
            2048
        );
        for count in [4097, -4097, i32::MAX, i32::MIN] {
            assert_invalid_policy(PasswordOptions::new().lowercase(count));
        }
        assert_invalid_policy(PasswordOptions::new().lowercase(-2048).uppercase(-2049));
    }

    #[test]
    fn test_generate_password_character_set_varies_between_calls() {
        let mut distinct_sorted = std::collections::HashSet::new();
        for _ in 0..50 {
            let options = PasswordOptions::new()
                .length(16)
                .lowercase(4)
                .uppercase(4)
                .digits(4)
                .special_characters(4);
            let mut chars: Vec<char> = generate_password_with_options(options)
                .unwrap()
                .chars()
                .collect();
            chars.sort_unstable();
            distinct_sorted.insert(chars.into_iter().collect::<String>());
        }
        assert!(
            distinct_sorted.len() > 1,
            "the password characters did not vary between calls"
        );
    }

    #[test]
    fn test_generate_password_draws_every_character_of_each_class() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..2000 {
            let options = PasswordOptions::new()
                .length(16)
                .lowercase(4)
                .uppercase(4)
                .digits(4)
                .special_characters(4);
            seen.extend(generate_password_with_options(options).unwrap().chars());
        }
        for (name, class) in [
            ("lowercase", LOWER),
            ("uppercase", UPPER),
            ("digits", DIGITS),
            ("special", SPECIAL_CHARACTERS),
        ] {
            let missing: String = class.chars().filter(|c| !seen.contains(c)).collect();
            assert!(
                missing.is_empty(),
                "{name} characters never drawn: {missing}"
            );
        }
    }

    #[test]
    fn test_generate_password_default_draws_from_all_classes() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..20 {
            let password = generate_password().unwrap();
            assert_eq!(password.len(), 32);
            assert!(password
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || SPECIAL_CHARACTERS.contains(c)));
            seen.extend(password.chars());
        }
        assert!(seen.iter().any(|c| LOWER.contains(*c)), "no lowercase");
        assert!(seen.iter().any(|c| UPPER.contains(*c)), "no uppercase");
        assert!(seen.iter().any(|c| DIGITS.contains(*c)), "no digits");
        assert!(
            seen.iter().any(|c| SPECIAL_CHARACTERS.contains(*c)),
            "no special"
        );
    }

    #[test]
    fn test_generate_password_calls_are_distinct() {
        let mut passwords = std::collections::HashSet::new();
        for _ in 0..10_000 {
            assert!(
                passwords.insert(generate_password().unwrap()),
                "two calls returned the same password"
            );
        }
    }

    #[test]
    fn test_generate_password_class_positions_vary() {
        // Each call has 24 possible class orders. In 2000 calls, the chance that
        // one order never appears is below 1e-35.
        let mut orders = std::collections::HashSet::new();
        for _ in 0..2000 {
            let options = PasswordOptions::new()
                .length(4)
                .lowercase(-1)
                .uppercase(-1)
                .digits(-1)
                .special_characters(-1);
            let order: String = generate_password_with_options(options)
                .unwrap()
                .chars()
                .map(|c| match c {
                    'a'..='z' => 'l',
                    'A'..='Z' => 'u',
                    '0'..='9' => 'd',
                    _ => 's',
                })
                .collect();
            orders.insert(order);
        }
        assert_eq!(orders.len(), 24, "some class orders never appeared");
    }

    #[test]
    fn test_special_characters_matches_other_sdks() {
        assert_eq!(SPECIAL_CHARACTERS, "\"!@#$%()+;<>=?[]{}^.,");
        assert_eq!(SPECIAL_CHARACTERS.chars().count(), 21);
    }
}
