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

use serde::{de::IgnoredAny, Deserialize};
use std::ops::Range;

pub(crate) struct FolderData {
    json: String,
    name_ranges: Vec<Range<usize>>,
    object_end: usize,
    has_fields: bool,
}

impl FolderData {
    pub(super) fn from_bytes(plain: Vec<u8>) -> Option<Self> {
        let json = String::from_utf8(plain).ok()?;
        let mut rest = skip_whitespace(skip_whitespace(&json).strip_prefix('{')?);
        let has_fields = !rest.starts_with('}');
        let mut name_ranges = Vec::new();
        if has_fields {
            loop {
                let key = read_value::<String>(&mut rest)?;
                rest = skip_whitespace(skip_whitespace(rest).strip_prefix(':')?);
                let start = json.len() - rest.len();
                // Check the JSON syntax without converting unknown values.
                read_value::<IgnoredAny>(&mut rest)?;
                if key == "name" {
                    name_ranges.push(start..json.len() - rest.len());
                }
                rest = skip_whitespace(rest);
                match rest.strip_prefix(',') {
                    Some(next) => rest = next,
                    None => break,
                }
            }
        }
        let object_end = json.len() - rest.len();
        if !skip_whitespace(rest.strip_prefix('}')?).is_empty() {
            return None;
        }
        Some(Self {
            json,
            name_ranges,
            object_end,
            has_fields,
        })
    }

    pub(super) fn name(&self) -> Option<String> {
        let range = self.name_ranges.last()?;
        serde_json::from_str(&self.json[range.clone()]).ok()
    }

    pub(crate) fn into_renamed_json(mut self, name: &str) -> serde_json::Result<String> {
        let name = serde_json::to_string(name)?;
        if self.name_ranges.is_empty() {
            let comma = if self.has_fields { "," } else { "" };
            self.json
                .insert_str(self.object_end, &format!("{comma}\"name\":{name}"));
        } else {
            // Start at the end so each change keeps the earlier offsets valid.
            for range in self.name_ranges.into_iter().rev() {
                self.json.replace_range(range, &name);
            }
        }
        Ok(self.json)
    }
}

fn skip_whitespace(input: &str) -> &str {
    input.trim_start_matches([' ', '\t', '\n', '\r'])
}

fn read_value<'a, T: Deserialize<'a>>(rest: &mut &'a str) -> Option<T> {
    let mut values = serde_json::Deserializer::from_str(rest).into_iter();
    let value = values.next()?.ok()?;
    *rest = &rest[values.byte_offset()..];
    Some(value)
}
