use crate::config::ConflictPolicy;
use crate::{CoreError, Result};
use bytes::{BufMut, BytesMut};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

pub const PROTOCOL_VERSION: u16 = 1;
pub const CHUNK_MAGIC: [u8; 2] = *b"LD";
pub const CHUNK_HEADER_LEN: usize = 71;
pub const FLAG_COMPRESSED_ZSTD: u8 = 0b0000_0001;
pub const FLAG_LAST_CHUNK: u8 = 0b0000_0010;
pub const FLAG_ENCRYPTED_AEAD: u8 = 0b0000_0100;
const MAX_CONTROL_MSG_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileManifest {
    pub file_id: u32,
    pub rel_path: String,
    pub size: u64,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub modified_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileResumeInfo {
    pub file_id: u32,
    pub skip: bool,
    pub completed_bitset: Vec<u8>,
}

impl FileResumeInfo {
    pub fn is_chunk_done(&self, chunk_index: u32) -> bool {
        let byte_idx = (chunk_index / 8) as usize;
        let bit_idx = (chunk_index % 8) as u8;
        self.completed_bitset
            .get(byte_idx)
            .map(|b| (b & (1 << bit_idx)) != 0)
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlAction {
    Pause,
    Resume,
    Cancel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlMessage {
    Hello {
        device_id: String,
        hostname: String,
        device_type: String,
        public_key: [u8; 32],
        ephemeral_x25519: [u8; 32],
        nonce: [u8; 16],
        signature: Vec<u8>,
        version: u16,
    },
    PairRequest {
        device_id: String,
        hostname: String,
        device_type: String,
        public_key: [u8; 32],
        client_nonce: [u8; 16],
    },
    PairChallenge {
        server_nonce: [u8; 16],
        sas: String,
    },
    PairResponse {
        pin_hmac: [u8; 32],
    },
    PairResult {
        accepted: bool,
        reason: Option<String>,
    },
    TransferOffer {
        transfer_id: Uuid,
        total_bytes: u64,
        files: Vec<FileManifest>,
    },
    TransferDecision {
        transfer_id: Uuid,
        accepted: bool,
        reason: Option<String>,
        conflict_policy: ConflictPolicy,
        resume_files: Vec<FileResumeInfo>,
    },
    TransferControl {
        transfer_id: Uuid,
        action: ControlAction,
    },
    TransferComplete {
        transfer_id: Uuid,
        ok: bool,
    },
    Unauthorized {
        reason: String,
    },
}

pub async fn write_control_msg<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &ControlMessage,
) -> Result<()> {
    let encoded = serde_json::to_vec(msg).map_err(|e| CoreError::Serialization(e.to_string()))?;
    if encoded.len() > MAX_CONTROL_MSG_BYTES {
        return Err(CoreError::Protocol("Control message exceeds max size".into()));
    }
    let len = encoded.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_control_msg<R: AsyncRead + Unpin>(reader: &mut R) -> Result<ControlMessage> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CONTROL_MSG_BYTES {
        return Err(CoreError::Protocol(format!(
            "Incoming control message too large: {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(|e| CoreError::Serialization(e.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkHeader {
    pub flags: u8,
    pub transfer_id: Uuid,
    pub file_id: u32,
    pub chunk_index: u32,
    pub offset: u64,
    pub payload_len: u32,
    pub sha256_hash: [u8; 32],
}

impl ChunkHeader {
    pub fn encode(&self, dst: &mut BytesMut) {
        dst.reserve(CHUNK_HEADER_LEN);
        dst.put_slice(&CHUNK_MAGIC);
        dst.put_u8(self.flags);
        dst.put_slice(self.transfer_id.as_bytes());
        dst.put_u32(self.file_id);
        dst.put_u32(self.chunk_index);
        dst.put_u64(self.offset);
        dst.put_u32(self.payload_len);
        dst.put_slice(&self.sha256_hash);
    }

    pub fn decode(src: &[u8; CHUNK_HEADER_LEN]) -> Result<Self> {
        if src[0..2] != CHUNK_MAGIC {
            return Err(CoreError::Protocol("Invalid chunk magic".into()));
        }
        let flags = src[2];
        let transfer_id = Uuid::from_slice(&src[3..19])
            .map_err(|e| CoreError::Protocol(format!("Invalid UUID: {e}")))?;
        let file_id = u32::from_be_bytes(src[19..23].try_into().unwrap());
        let chunk_index = u32::from_be_bytes(src[23..27].try_into().unwrap());
        let offset = u64::from_be_bytes(src[27..35].try_into().unwrap());
        let payload_len = u32::from_be_bytes(src[35..39].try_into().unwrap());
        let mut sha256_hash = [0u8; 32];
        sha256_hash.copy_from_slice(&src[39..71]);

        Ok(Self {
            flags,
            transfer_id,
            file_id,
            chunk_index,
            offset,
            payload_len,
            sha256_hash,
        })
    }

    pub fn aead_nonce(&self) -> Nonce {
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&self.file_id.to_be_bytes());
        n[4..8].copy_from_slice(&self.chunk_index.to_be_bytes());
        n[8..12].copy_from_slice(&self.transfer_id.as_bytes()[0..4]);
        Nonce::assume_unique_for_key(n)
    }
}

pub fn make_aead_key(key_bytes: &[u8; 32]) -> Result<LessSafeKey> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes)
        .map_err(|_| CoreError::Auth("Invalid AEAD key".into()))?;
    Ok(LessSafeKey::new(unbound))
}

pub fn encrypt_chunk_in_place(key: &LessSafeKey, header: &ChunkHeader, buf: &mut Vec<u8>) -> Result<()> {
    key.seal_in_place_append_tag(header.aead_nonce(), Aad::empty(), buf)
        .map_err(|_| CoreError::Auth("AEAD encryption failed".into()))
}

pub fn decrypt_chunk_in_place<'a>(
    key: &LessSafeKey,
    header: &ChunkHeader,
    buf: &'a mut [u8],
) -> Result<&'a [u8]> {
    key.open_in_place(header.aead_nonce(), Aad::empty(), buf)
        .map(|s| &*s)
        .map_err(|_| CoreError::Auth("AEAD decryption/authentication failed".into()))
}

pub async fn write_chunk_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &ChunkHeader,
    payload: &[u8],
) -> Result<()> {
    let mut hdr_buf = BytesMut::with_capacity(CHUNK_HEADER_LEN);
    header.encode(&mut hdr_buf);
    writer.write_all(&hdr_buf).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    Ok(())
}

pub async fn read_chunk_header<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<ChunkHeader>> {
    let mut hdr = [0u8; CHUNK_HEADER_LEN];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => Ok(Some(ChunkHeader::decode(&hdr)?)),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(CoreError::Io(e)),
    }
}
