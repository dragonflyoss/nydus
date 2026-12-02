// Copyright 2024 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const KEY_TYPE: &str = "type";
pub const VAL_EXTERNAL: &str = "external";

#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct Item {
    pub pattern: PathBuf,
    pub attributes: HashMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct Attributes {
    pub items: HashMap<PathBuf, HashMap<String, String>>,
    pub crcs: HashMap<PathBuf, Vec<u32>>,
}

impl Attributes {
    fn check_external(&self, attributes: &HashMap<String, String>) -> bool {
        attributes.get(KEY_TYPE) == Some(&VAL_EXTERNAL.to_string())
    }

    pub fn is_external<P: AsRef<Path>>(&self, path: P) -> bool {
        if let Some(attributes) = self.items.get(path.as_ref()) {
            return self.check_external(attributes);
        }
        false
    }

    pub fn is_prefix_external<P: AsRef<Path>>(&self, target: P) -> bool {
        self.items
            .iter()
            .any(|item| item.0.starts_with(&target) && self.check_external(item.1))
    }

    pub fn get_value<P: AsRef<Path>, K: AsRef<str>>(&self, path: P, key: K) -> Option<String> {
        if let Some(attributes) = self.items.get(path.as_ref()) {
            return attributes.get(key.as_ref()).map(|s| s.to_string());
        }
        None
    }

    pub fn get_values<P: AsRef<Path>>(&self, path: P) -> Option<&HashMap<String, String>> {
        self.items.get(path.as_ref())
    }

    pub fn get_crcs<P: AsRef<Path>>(&self, path: P) -> Option<&Vec<u32>> {
        self.crcs.get(path.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use super::{Attributes, Item};

    #[test]
    fn test_check_external() {
        let attributes = Attributes::default();
        let mut external = HashMap::new();
        external.insert("type".to_string(), "external".to_string());
        assert!(attributes.check_external(&external));

        let mut non_external = HashMap::new();
        non_external.insert("type".to_string(), "internal".to_string());
        assert!(!attributes.check_external(&non_external));
    }

    #[test]
    fn test_default_item() {
        let item = Item::default();
        assert_eq!(item.pattern, PathBuf::new());
        assert!(item.attributes.is_empty());
    }

    #[test]
    fn test_default_attributes() {
        let attributes = Attributes::default();
        assert!(attributes.items.is_empty());
        assert!(attributes.crcs.is_empty());
    }
}
