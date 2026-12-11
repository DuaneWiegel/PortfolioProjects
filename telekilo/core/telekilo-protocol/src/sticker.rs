use serde::{Deserialize, Serialize};

use crate::envelope::ProtocolError;

pub const MAX_STICKERS_PER_PACK: usize = 64;
pub const MAX_STICKER_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Sticker {
    pub id: String,
    pub name: String,
    pub file: String,
    #[serde(default)]
    pub animated: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub alt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StickerPack {
    pub schema: u8,
    pub id: String,
    pub name: String,
    pub author: String,
    pub license: String,
    pub version: u32,
    pub cover: String,
    pub stickers: Vec<Sticker>,
}

fn valid_id(id: &str, max: usize) -> bool {
    let len = id.len();
    (2..=max).contains(&len)
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

impl StickerPack {
    pub fn validate(&self, file_exists: impl Fn(&str) -> bool) -> Result<(), ProtocolError> {
        if self.schema != 1 {
            return Err(ProtocolError::Sticker(format!(
                "unsupported schema {}",
                self.schema
            )));
        }
        if !valid_id(&self.id, 32) {
            return Err(ProtocolError::Sticker("invalid pack id".into()));
        }
        if self.name.trim().is_empty() || self.author.trim().is_empty() {
            return Err(ProtocolError::Sticker("missing pack metadata".into()));
        }
        if self.license.trim().is_empty() {
            return Err(ProtocolError::Sticker("missing license".into()));
        }
        if self.stickers.is_empty() || self.stickers.len() > MAX_STICKERS_PER_PACK {
            return Err(ProtocolError::Sticker("pack size out of range".into()));
        }
        if !file_exists(&self.cover) {
            return Err(ProtocolError::Sticker(format!(
                "missing cover {}",
                self.cover
            )));
        }
        let cover_ok = self
            .cover
            .ends_with(".svg")
            || self.cover.ends_with(".png")
            || self.cover.ends_with(".webp");
        if !cover_ok {
            return Err(ProtocolError::Sticker("unsupported cover format".into()));
        }
        let mut seen = std::collections::HashSet::new();
        for sticker in &self.stickers {
            if !valid_id(&sticker.id, 40) {
                return Err(ProtocolError::Sticker(format!("bad id {}", sticker.id)));
            }
            if !seen.insert(sticker.id.clone()) {
                return Err(ProtocolError::Sticker(format!(
                    "duplicate id {}",
                    sticker.id
                )));
            }
            if sticker.name.trim().is_empty() {
                return Err(ProtocolError::Sticker(format!(
                    "unnamed sticker {}",
                    sticker.id
                )));
            }
            let ok = sticker.file.ends_with(".svg")
                || sticker.file.ends_with(".png")
                || sticker.file.ends_with(".webp");
            if !ok {
                return Err(ProtocolError::Sticker(format!(
                    "unsupported file {}",
                    sticker.file
                )));
            }
            if !file_exists(&sticker.file) {
                return Err(ProtocolError::Sticker(format!(
                    "missing file {}",
                    sticker.file
                )));
            }
            if sticker.tags.len() > 16 {
                return Err(ProtocolError::Sticker("too many tags".into()));
            }
        }
        Ok(())
    }

    pub fn sticker(&self, id: &str) -> Option<&Sticker> {
        self.stickers
            .iter()
            .find(|s| s.id == id || format!("{}/{}", self.id, s.id) == id)
    }

    pub fn parse(json: &str) -> Result<Self, ProtocolError> {
        let pack: Self =
            serde_json::from_str(json).map_err(|e| ProtocolError::Sticker(e.to_string()))?;
        pack.validate(|_| true)?;
        Ok(pack)
    }
}
