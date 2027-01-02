//! Zero-dependency RFC 6455 WebSocket handshake & framing helpers.
//!
//! Includes a self-contained FIPS 180-4 SHA-1 implementation solely for computing
//! `Sec-WebSocket-Accept = base64(sha1(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use crate::stdlib_pure::b64_encode;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const DEFAULT_WS_MAX_PAYLOAD: usize = 1024 * 1024; // 1 MiB

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsReadError {
    pub close_code: u16,
    pub message: String,
}

impl WsReadError {
    fn new(close_code: u16, message: impl Into<String>) -> Self {
        Self { close_code, message: message.into() }
    }
}

impl std::fmt::Display for WsReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

fn b64_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Validates RFC 4648 base64 encoding of an exact 16-byte WebSocket nonce (including zeroed padding bits).
fn is_valid_ws_key_b64(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.len() != 24 || bytes[22] != b'=' || bytes[23] != b'=' {
        return false;
    }
    for &b in &bytes[..22] {
        if b64_sextet(b).is_none() {
            return false;
        }
    }
    // The final 22nd sextet carries 2 payload bits + 4 zero padding bits.
    let last = b64_sextet(bytes[21]).unwrap_or(1);
    (last & 0x0f) == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsOpcode {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
}

impl WsOpcode {
    pub fn from_u8(b: u8) -> Result<Self, String> {
        match b {
            0x0 => Ok(WsOpcode::Continuation),
            0x1 => Ok(WsOpcode::Text),
            0x2 => Ok(WsOpcode::Binary),
            0x8 => Ok(WsOpcode::Close),
            0x9 => Ok(WsOpcode::Ping),
            0xA => Ok(WsOpcode::Pong),
            other => Err(format!("Unsupported WebSocket opcode 0x{:x}", other)),
        }
    }

    pub fn is_control(self) -> bool {
        (self as u8) >= 0x8
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: WsOpcode,
    pub payload: Vec<u8>,
}

/// FIPS 180-4 SHA-1 (used strictly for RFC 6455 `Sec-WebSocket-Accept`).
pub fn sha1_bytes(input: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` header value from a client key.
pub fn compute_accept_key(client_key: &str) -> String {
    let combined = format!("{}{}", client_key.trim(), WS_GUID);
    b64_encode(&sha1_bytes(combined.as_bytes()))
}

/// Validates RFC 6455 client upgrade headers and returns the `Sec-WebSocket-Accept` token.
pub fn validate_ws_upgrade_headers(
    method: &str,
    headers: &BTreeMap<String, String>,
) -> Result<String, &'static str> {
    if method != "GET" {
        return Err("WebSocket upgrade requires GET method");
    }
    let upgrade = headers
        .get("upgrade")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if upgrade != "websocket" {
        return Err("Missing or invalid Upgrade: websocket header");
    }
    let conn = headers
        .get("connection")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !conn.split(',').any(|p| p.trim() == "upgrade") {
        return Err("Missing Connection: Upgrade header");
    }
    let ver = headers.get("sec-websocket-version").map(|s| s.trim()).unwrap_or("");
    if ver != "13" {
        return Err("Unsupported Sec-WebSocket-Version (expected 13)");
    }
    let key = headers
        .get("sec-websocket-key")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or("Missing Sec-WebSocket-Key header")?;
    // Verify key is strict RFC 4648 base64 encoding of 16 bytes (per RFC 6455 §4.2.1).
    if !is_valid_ws_key_b64(key) {
        return Err("Invalid Sec-WebSocket-Key (expected strict 16-byte base64)");
    }
    Ok(compute_accept_key(key))
}

/// Formats the HTTP/1.1 `101 Switching Protocols` upgrade response.
pub fn build_ws_upgrade_response(accept_key: &str, request_id: &str) -> String {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Accept: {}\r\n\
X-Request-Id: {}\r\n\r\n",
        accept_key, request_id
    )
}

/// Reads a single RFC 6455 frame from `reader`, returning an RFC 6455 close code on protocol errors.
/// When `require_mask` is true (server side), unmasked client frames are rejected per RFC 6455 §5.1.
pub fn read_ws_frame<R: Read>(
    reader: &mut R,
    max_payload: usize,
    require_mask: bool,
) -> Result<WsFrame, WsReadError> {
    let mut hdr = [0u8; 2];
    reader
        .read_exact(&mut hdr)
        .map_err(|e| WsReadError::new(1002, format!("WebSocket read header error: {}", e)))?;
    let fin = (hdr[0] & 0x80) != 0;
    let rsv = hdr[0] & 0x70;
    if rsv != 0 {
        return Err(WsReadError::new(1002, "WebSocket RSV bits must be 0 without negotiated extensions"));
    }
    let opcode = WsOpcode::from_u8(hdr[0] & 0x0F)
        .map_err(|m| WsReadError::new(1002, m))?;
    let masked = (hdr[1] & 0x80) != 0;
    if require_mask && !masked {
        return Err(WsReadError::new(1002, "RFC 6455 violation: client WebSocket frames must be masked"));
    }
    if opcode.is_control() && !fin {
        return Err(WsReadError::new(1002, "RFC 6455 violation: control frames must not be fragmented"));
    }
    let len7 = hdr[1] & 0x7F;
    let payload_len: usize = match len7 {
        0..=125 => len7 as usize,
        126 => {
            let mut ext = [0u8; 2];
            reader
                .read_exact(&mut ext)
                .map_err(|e| WsReadError::new(1002, format!("WebSocket read 16-bit length error: {}", e)))?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            reader
                .read_exact(&mut ext)
                .map_err(|e| WsReadError::new(1002, format!("WebSocket read 64-bit length error: {}", e)))?;
            let v = u64::from_be_bytes(ext);
            if (v >> 63) != 0 {
                return Err(WsReadError::new(1002, "Invalid 64-bit WebSocket payload length (MSB set)"));
            }
            usize::try_from(v).map_err(|_| WsReadError::new(1009, "WebSocket payload length exceeds platform usize"))?
        }
        _ => unreachable!(),
    };
    if opcode.is_control() && payload_len > 125 {
        return Err(WsReadError::new(1002, "RFC 6455 violation: control frame payload exceeds 125 bytes"));
    }
    if payload_len > max_payload {
        return Err(WsReadError::new(
            1009,
            format!("WebSocket payload ({} bytes) exceeds limit ({} bytes)", payload_len, max_payload),
        ));
    }
    let mask_key = if masked {
        let mut mk = [0u8; 4];
        reader
            .read_exact(&mut mk)
            .map_err(|e| WsReadError::new(1002, format!("WebSocket read mask key error: {}", e)))?;
        Some(mk)
    } else {
        None
    };
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader
            .read_exact(&mut payload)
            .map_err(|e| WsReadError::new(1002, format!("WebSocket read payload error: {}", e)))?;
    }
    if let Some(mk) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mk[i & 3];
        }
    }
    // Validate UTF-8 on complete single-frame text messages; fragmented messages validate on assembly.
    if opcode == WsOpcode::Text && fin {
        std::str::from_utf8(&payload)
            .map_err(|_| WsReadError::new(1007, "Invalid UTF-8 in WebSocket text frame"))?;
    }
    Ok(WsFrame { fin, opcode, payload })
}

/// Sends an RFC 6455 Close frame with a 2-byte big-endian status code and optional reason text.
pub fn write_ws_close<W: Write>(writer: &mut W, code: u16, reason: &str) -> Result<(), String> {
    let mut payload = Vec::with_capacity(2 + reason.len().min(123));
    payload.extend_from_slice(&code.to_be_bytes());
    let truncated = &reason.as_bytes()[..reason.len().min(123)];
    payload.extend_from_slice(truncated);
    write_ws_frame(writer, WsOpcode::Close, &payload, None)
}

/// Encodes and writes a single RFC 6455 frame to `writer`.
/// Servers pass `mask: None`; clients pass `mask: Some([..])`.
pub fn write_ws_frame<W: Write>(
    writer: &mut W,
    opcode: WsOpcode,
    payload: &[u8],
    mask: Option<[u8; 4]>,
) -> Result<(), String> {
    let mut header = Vec::with_capacity(14);
    header.push(0x80 | (opcode as u8));
    let mask_bit = if mask.is_some() { 0x80u8 } else { 0u8 };
    let len = payload.len();
    if len <= 125 {
        header.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        header.push(mask_bit | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(mask_bit | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if let Some(mk) = mask {
        header.extend_from_slice(&mk);
        writer
            .write_all(&header)
            .map_err(|e| format!("WebSocket write header error: {}", e))?;
        let masked_body: Vec<u8> = payload
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mk[i & 3])
            .collect();
        writer
            .write_all(&masked_body)
            .map_err(|e| format!("WebSocket write payload error: {}", e))?;
    } else {
        writer
            .write_all(&header)
            .map_err(|e| format!("WebSocket write header error: {}", e))?;
        if !payload.is_empty() {
            writer
                .write_all(payload)
                .map_err(|e| format!("WebSocket write payload error: {}", e))?;
        }
    }
    writer
        .flush()
        .map_err(|e| format!("WebSocket flush error: {}", e))
}
