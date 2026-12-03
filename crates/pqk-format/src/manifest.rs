//! Directory-tree manifest (architecture §4).

use crate::error::FormatError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    pub path: String,
    pub file_size: u64,
    pub content_hash: [u8; 32],
    pub member_header_fingerprint: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub entries: Vec<ManifestEntry>,
}

pub fn encode_manifest(m: &Manifest) -> Result<Vec<u8>, FormatError> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes()); // manifest_version
    out.extend_from_slice(&(m.entries.len() as u32).to_le_bytes());
    for e in &m.entries {
        let pb = e.path.as_bytes();
        out.extend_from_slice(&(pb.len() as u32).to_le_bytes());
        out.extend_from_slice(pb);
        out.extend_from_slice(&e.file_size.to_le_bytes());
        out.push(0x20); // content_hash_id = SHA-256
        out.extend_from_slice(&e.content_hash);
        out.extend_from_slice(&32u32.to_le_bytes()); // member_header_fingerprint_len
        out.extend_from_slice(&e.member_header_fingerprint);
    }
    Ok(out)
}

pub fn decode_manifest(data: &[u8]) -> Result<Manifest, FormatError> {
    if data.len() < 6 {
        return Err(FormatError::Manifest("truncated".into()));
    }
    let version = u16::from_le_bytes(data[0..2].try_into().unwrap());
    if version != 0 {
        return Err(FormatError::Manifest(format!("version {version}")));
    }
    let count = u32::from_le_bytes(data[2..6].try_into().unwrap()) as usize;
    let mut offset = 6;
    // Minimum on-wire entry size with empty path (reject huge counts before allocating).
    const MIN_ENTRY_LEN: usize = 4 + 8 + 1 + 32 + 4 + 32;
    let remaining = data.len().saturating_sub(offset);
    if count
        .checked_mul(MIN_ENTRY_LEN)
        .map(|need| need > remaining)
        .unwrap_or(true)
    {
        return Err(FormatError::Manifest("entry_count exceeds input".into()));
    }
    let mut entries = Vec::new();
    for _ in 0..count {
        if data.len() < offset + 4 {
            return Err(FormatError::Manifest("truncated path len".into()));
        }
        let path_len = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        let entry_end = offset
            .checked_add(path_len)
            .and_then(|n| n.checked_add(8 + 1 + 32 + 4 + 32))
            .ok_or_else(|| FormatError::Manifest("entry length overflow".into()))?;
        if data.len() < entry_end {
            return Err(FormatError::Manifest("truncated entry".into()));
        }
        let path = std::str::from_utf8(&data[offset..offset + path_len])
            .map_err(|_| FormatError::Manifest("path utf-8".into()))?
            .to_string();
        offset += path_len;
        let file_size = u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
        offset += 8;
        let hash_id = data[offset];
        offset += 1;
        if hash_id != 0x20 {
            return Err(FormatError::Manifest("unsupported content_hash_id".into()));
        }
        let mut content_hash = [0u8; 32];
        content_hash.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;
        let fp_len = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
        offset += 4;
        if fp_len != 32 {
            return Err(FormatError::Manifest("fingerprint len".into()));
        }
        let mut member_header_fingerprint = [0u8; 32];
        member_header_fingerprint.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;
        entries.push(ManifestEntry {
            path,
            file_size,
            content_hash,
            member_header_fingerprint,
        });
    }
    if offset != data.len() {
        return Err(FormatError::Manifest("trailing bytes".into()));
    }
    Ok(Manifest { entries })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_roundtrip() {
        let m = Manifest {
            entries: vec![ManifestEntry {
                path: "a/b.txt".into(),
                file_size: 10,
                content_hash: [1u8; 32],
                member_header_fingerprint: [2u8; 32],
            }],
        };
        let enc = encode_manifest(&m).unwrap();
        let dec = decode_manifest(&enc).unwrap();
        assert_eq!(m, dec);
    }

    #[test]
    fn huge_entry_count_rejected_without_oom() {
        // Regression: untrusted entry_count must not drive a huge Vec::with_capacity.
        let mut data = vec![0u8, 0u8]; // version 0
        data.extend_from_slice(&167_772_160u32.to_le_bytes());
        assert!(decode_manifest(&data).is_err());
    }
}
