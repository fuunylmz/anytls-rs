use bytes::{Buf, BufMut, Bytes, BytesMut};

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYN_ACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

pub const HEADER_SIZE: usize = 1 + 4 + 2; // cmd(1) + sid(4) + len(2)

#[derive(Debug, Clone)]
pub struct Frame {
    pub cmd: u8,
    pub sid: u32,
    pub data: Bytes,
}

impl Frame {
    pub fn new(cmd: u8, sid: u32, data: Bytes) -> Self {
        Self { cmd, sid, data }
    }

    /// Serializes the frame into a BytesMut buffer.
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.reserve(HEADER_SIZE + self.data.len());
        buf.put_u8(self.cmd);
        buf.put_u32(self.sid);
        buf.put_u16(self.data.len() as u16);
        buf.put_slice(&self.data);
    }
}

/// Helper to decode a frame header.
/// Returns (cmd, sid, data_len) if successful.
pub fn decode_header(buf: &[u8]) -> Option<(u8, u32, u16)> {
    if buf.len() < HEADER_SIZE {
        return None;
    }
    let mut b = buf;
    let cmd = b.get_u8();
    let sid = b.get_u32();
    let len = b.get_u16();
    Some((cmd, sid, len))
}
