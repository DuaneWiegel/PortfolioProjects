use telekilo_crypto::{aead, hkdf_sha256};

use crate::{ClientError, Result};

pub const DEFAULT_CHUNK: usize = 32 * 1024;
pub const MAX_CHUNKS: u32 = 4096;

fn chunk_key(master: &[u8; 32], index: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    hkdf_sha256(b"telekilo-attachment-v1", master, &index.to_le_bytes(), &mut key);
    key
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentManifest {
    pub id: [u8; 16],
    pub name: String,
    pub mime: String,
    pub total_len: u32,
    pub chunk_count: u32,
    pub chunk_size: u32,
    pub key: [u8; 32],
}

impl AttachmentManifest {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(1u8);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.total_len.to_le_bytes());
        out.extend_from_slice(&self.chunk_count.to_le_bytes());
        out.extend_from_slice(&(self.chunk_size as u32).to_le_bytes());
        out.extend_from_slice(&self.key);
        for field in [self.name.as_bytes(), self.mime.as_bytes()] {
            out.extend_from_slice(&(field.len() as u16).to_le_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 1 + 16 + 4 + 4 + 4 + 32 + 4 {
            return Err(ClientError::Malformed("attachment manifest"));
        }
        if bytes[0] != 1 {
            return Err(ClientError::Malformed("attachment version"));
        }
        let mut off = 1usize;
        let mut id = [0u8; 16];
        id.copy_from_slice(&bytes[off..off + 16]);
        off += 16;
        let total_len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        off += 4;
        let chunk_count = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        off += 4;
        let chunk_size = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        off += 4;
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes[off..off + 32]);
        off += 32;
        let mut read_field = |off: &mut usize| -> Result<String> {
            if bytes.len() < *off + 2 {
                return Err(ClientError::Malformed("attachment field"));
            }
            let len = u16::from_le_bytes(bytes[*off..*off + 2].try_into().unwrap()) as usize;
            *off += 2;
            if bytes.len() < *off + len {
                return Err(ClientError::Malformed("attachment field"));
            }
            let s = std::str::from_utf8(&bytes[*off..*off + len])
                .map_err(|_| ClientError::Malformed("attachment utf8"))?
                .to_string();
            *off += len;
            Ok(s)
        };
        let name = read_field(&mut off)?;
        let mime = read_field(&mut off)?;
        if chunk_count == 0 || chunk_count > MAX_CHUNKS {
            return Err(ClientError::Malformed("attachment chunk count"));
        }
        Ok(Self {
            id,
            name,
            mime,
            total_len,
            chunk_count,
            chunk_size,
            key,
        })
    }
}

pub struct SealedAttachment {
    pub manifest: AttachmentManifest,
    pub chunks: Vec<Vec<u8>>,
}

pub fn seal_bytes(name: &str, mime: &str, data: &[u8], chunk_size: usize) -> Result<SealedAttachment> {
    if chunk_size == 0 || chunk_size > 256 * 1024 {
        return Err(ClientError::Malformed("chunk size"));
    }
    let chunk_count = data.len().div_ceil(chunk_size).max(1);
    if chunk_count as u32 > MAX_CHUNKS {
        return Err(ClientError::Malformed("too many chunks"));
    }
    let key = telekilo_crypto::random_bytes::<32>();
    let id = telekilo_crypto::random_bytes::<16>();
    let mut chunks = Vec::with_capacity(chunk_count);
    for (index, chunk) in data.chunks(chunk_size).enumerate() {
        let key_i = chunk_key(&key, index as u32);
        let mut ad = Vec::with_capacity(20);
        ad.extend_from_slice(&id);
        ad.extend_from_slice(&(index as u32).to_le_bytes());
        chunks.push(aead::seal(&key_i, &ad, chunk)?);
    }
    Ok(SealedAttachment {
        manifest: AttachmentManifest {
            id,
            name: name.to_string(),
            mime: mime.to_string(),
            total_len: data.len() as u32,
            chunk_count: chunk_count as u32,
            chunk_size: chunk_size as u32,
            key,
        },
        chunks,
    })
}

pub fn open_chunk(manifest: &AttachmentManifest, index: u32, blob: &[u8]) -> Result<Vec<u8>> {
    if index >= manifest.chunk_count {
        return Err(ClientError::Malformed("chunk index"));
    }
    let key = chunk_key(&manifest.key, index);
    let mut ad = Vec::with_capacity(20);
    ad.extend_from_slice(&manifest.id);
    ad.extend_from_slice(&index.to_le_bytes());
    aead::open(&key, &ad, blob).map_err(ClientError::from)
}

pub fn reassemble(manifest: &AttachmentManifest, chunks: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(manifest.total_len as usize);
    for (index, chunk) in chunks.iter().enumerate() {
        out.extend_from_slice(&open_chunk(manifest, index as u32, chunk)?);
    }
    if out.len() != manifest.total_len as usize {
        return Err(ClientError::Malformed("attachment length"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_round_trip() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let sealed = seal_bytes("note.txt", "text/plain", &data, 1024).unwrap();
        assert_eq!(sealed.manifest.chunk_count, 5);
        assert_eq!(sealed.chunks.len(), 5);
        let opened = reassemble(&sealed.manifest, &sealed.chunks).unwrap();
        assert_eq!(opened, data);
    }

    #[test]
    fn chunk_reordering_is_detected() {
        let data = vec![7u8; 4096];
        let sealed = seal_bytes("a.bin", "application/octet-stream", &data, 1024).unwrap();
        let mut chunks = sealed.chunks.clone();
        chunks.swap(0, 1);
        assert!(reassemble(&sealed.manifest, &chunks).is_err());
    }

    #[test]
    fn manifest_serialises() {
        let sealed = seal_bytes("voice.ogg", "audio/ogg", &[1, 2, 3], 1024).unwrap();
        let bytes = sealed.manifest.to_bytes();
        assert_eq!(AttachmentManifest::from_bytes(&bytes).unwrap(), sealed.manifest);
    }

    #[test]
    fn wrong_key_cannot_open() {
        let sealed = seal_bytes("x", "text/plain", b"secret", 1024).unwrap();
        let mut manifest = sealed.manifest.clone();
        manifest.key[0] ^= 0xff;
        assert!(reassemble(&manifest, &sealed.chunks).is_err());
    }
}
