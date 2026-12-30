// SPDX-License-Identifier: MIT OR Apache-2.0
//! Extended zero-copy hardened protocol & file-header parsers for wimp-runtime.
//! Zero `unsafe`, strict bounds checks, mandatory budgets, explicit endianness.

use crate::StreamStatus;

// ---- ARP (RFC 826) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpPacket<'a> {
    pub htype: u16,
    pub ptype: u16,
    pub hlen: u8,
    pub plen: u8,
    pub oper: u16,
    pub sha: &'a [u8],
    pub spa: &'a [u8],
    pub tha: &'a [u8],
    pub tpa: &'a [u8],
}

impl<'a> ArpPacket<'a> {
    pub fn parse(d: &'a [u8], reject_trailing: bool) -> Result<Self, &'static str> {
        if d.len() < 28 {
            return Err("ARP packet truncated");
        }
        if reject_trailing && d.len() != 28 {
            return Err("ARP trailing bytes rejected");
        }
        Ok(Self {
            htype: u16::from_be_bytes([d[0], d[1]]),
            ptype: u16::from_be_bytes([d[2], d[3]]),
            hlen: d[4],
            plen: d[5],
            oper: u16::from_be_bytes([d[6], d[7]]),
            sha: &d[8..14],
            spa: &d[14..18],
            tha: &d[18..24],
            tpa: &d[24..28],
        })
    }
}

// ---- IPv6 (RFC 8200) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IPv6Header<'a> {
    pub version: u8,
    pub traffic_class: u8,
    pub flow_label: u32,
    pub payload_len: u16,
    pub next_header: u8,
    pub hop_limit: u8,
    pub src: &'a [u8],
    pub dst: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> IPv6Header<'a> {
    pub fn parse(d: &'a [u8], reject_trailing: bool) -> Result<Self, &'static str> {
        if d.len() < 40 {
            return Err("IPv6 header truncated");
        }
        let version = d[0] >> 4;
        if version != 6 {
            return Err("invalid IPv6 version");
        }
        let traffic_class = ((d[0] & 0x0F) << 4) | (d[1] >> 4);
        let flow_label = (((d[1] & 0x0F) as u32) << 16) | ((d[2] as u32) << 8) | (d[3] as u32);
        let payload_len = u16::from_be_bytes([d[4], d[5]]);
        let end = 40usize.checked_add(payload_len as usize).ok_or("IPv6 length overflow")?;
        if end > d.len() {
            return Err("IPv6 payload truncated");
        }
        if reject_trailing && end != d.len() {
            return Err("IPv6 trailing bytes rejected");
        }
        Ok(Self {
            version,
            traffic_class,
            flow_label,
            payload_len,
            next_header: d[6],
            hop_limit: d[7],
            src: &d[8..24],
            dst: &d[24..40],
            payload: &d[40..end],
        })
    }
}

// ---- ICMP / ICMPv6 ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpHeader<'a> {
    pub icmp_type: u8,
    pub code: u8,
    pub checksum: u16,
    pub rest: u32,
    pub payload: &'a [u8],
}

impl<'a> IcmpHeader<'a> {
    pub fn parse(d: &'a [u8]) -> Result<Self, &'static str> {
        if d.len() < 8 {
            return Err("ICMP header truncated");
        }
        Ok(Self {
            icmp_type: d[0],
            code: d[1],
            checksum: u16::from_be_bytes([d[2], d[3]]),
            rest: u32::from_be_bytes([d[4], d[5], d[6], d[7]]),
            payload: &d[8..],
        })
    }
}

// ---- UDP ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpHeader<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
    pub payload: &'a [u8],
}

impl<'a> UdpHeader<'a> {
    pub fn parse(d: &'a [u8], reject_trailing: bool) -> Result<Self, &'static str> {
        if d.len() < 8 {
            return Err("UDP header truncated");
        }
        let length = u16::from_be_bytes([d[4], d[5]]) as usize;
        if length < 8 || length > d.len() {
            return Err("UDP length out of bounds");
        }
        if reject_trailing && length != d.len() {
            return Err("UDP trailing bytes rejected");
        }
        Ok(Self {
            src_port: u16::from_be_bytes([d[0], d[1]]),
            dst_port: u16::from_be_bytes([d[2], d[3]]),
            length: length as u16,
            checksum: u16::from_be_bytes([d[6], d[7]]),
            payload: &d[8..length],
        })
    }
}

// ---- DHCP (RFC 2131) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpHeader<'a> {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub xid: u32,
    pub magic_cookie: u32,
    pub options: &'a [u8],
}

impl<'a> DhcpHeader<'a> {
    pub fn parse(d: &'a [u8]) -> Result<Self, &'static str> {
        if d.len() < 240 {
            return Err("DHCP header truncated");
        }
        let magic = u32::from_be_bytes([d[236], d[237], d[238], d[239]]);
        if magic != 0x6382_5363 {
            return Err("DHCP magic cookie mismatch");
        }
        Ok(Self {
            op: d[0],
            htype: d[1],
            hlen: d[2],
            xid: u32::from_be_bytes([d[4], d[5], d[6], d[7]]),
            magic_cookie: magic,
            options: &d[240..],
        })
    }
}

// ---- NTP v4 (RFC 5905) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtpHeader {
    pub li: u8,
    pub version: u8,
    pub mode: u8,
    pub stratum: u8,
    pub tx_ts: u64,
}

impl NtpHeader {
    pub fn parse(d: &[u8]) -> Result<Self, &'static str> {
        if d.len() < 48 {
            return Err("NTP packet truncated");
        }
        Ok(Self {
            li: d[0] >> 6,
            version: (d[0] >> 3) & 0x07,
            mode: d[0] & 0x07,
            stratum: d[1],
            tx_ts: u64::from_be_bytes([d[40], d[41], d[42], d[43], d[44], d[45], d[46], d[47]]),
        })
    }
}

// ---- BGP-4 (RFC 4271) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgpHeader<'a> {
    pub length: u16,
    pub msg_type: u8,
    pub body: &'a [u8],
}

impl<'a> BgpHeader<'a> {
    pub fn parse(d: &'a [u8]) -> Result<StreamStatus<Self>, &'static str> {
        if d.len() < 19 {
            return Ok(StreamStatus::NeedMore(Some(19 - d.len())));
        }
        if !d[..16].iter().all(|&b| b == 0xFF) {
            return Err("BGP marker invalid");
        }
        let length = u16::from_be_bytes([d[16], d[17]]) as usize;
        if !(19..=4096).contains(&length) {
            return Err("BGP length out of RFC range 19..=4096");
        }
        if d.len() < length {
            return Ok(StreamStatus::NeedMore(Some(length - d.len())));
        }
        Ok(StreamStatus::Complete(
            Self { length: length as u16, msg_type: d[18], body: &d[19..length] },
            length,
        ))
    }
}

// ---- SSH Binary Packet (RFC 4253 §6, streaming) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPacket<'a> {
    pub packet_length: u32,
    pub padding_length: u8,
    pub payload: &'a [u8],
}

impl<'a> SshPacket<'a> {
    pub fn parse_stream(d: &'a [u8], max_packet: usize) -> Result<StreamStatus<Self>, &'static str> {
        if d.len() < 5 {
            return Ok(StreamStatus::NeedMore(Some(5 - d.len())));
        }
        let plen = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as usize;
        if plen < 2 || plen > max_packet {
            return Err("SSH packet_length out of bounds");
        }
        let total = 4usize.checked_add(plen).ok_or("SSH length overflow")?;
        if d.len() < total {
            return Ok(StreamStatus::NeedMore(Some(total - d.len())));
        }
        let pad = d[4] as usize;
        if pad + 1 > plen {
            return Err("SSH padding_length exceeds packet_length");
        }
        Ok(StreamStatus::Complete(
            Self { packet_length: plen as u32, padding_length: pad as u8, payload: &d[5..total - pad] },
            total,
        ))
    }
}

// ---- SMB2/3 Header (MS-SMB2) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Smb2Header {
    pub structure_size: u16,
    pub command: u16,
    pub status: u32,
    pub message_id: u64,
    pub session_id: u64,
}

impl Smb2Header {
    pub fn parse(d: &[u8]) -> Result<Self, &'static str> {
        if d.len() < 64 {
            return Err("SMB2 header truncated");
        }
        if &d[0..4] != b"\xfeSMB" {
            return Err("SMB2 magic mismatch");
        }
        let structure_size = u16::from_le_bytes([d[4], d[5]]);
        if structure_size != 64 {
            return Err("SMB2 structure_size != 64");
        }
        Ok(Self {
            structure_size,
            status: u32::from_le_bytes([d[8], d[9], d[10], d[11]]),
            command: u16::from_le_bytes([d[12], d[13]]),
            message_id: u64::from_le_bytes([d[24], d[25], d[26], d[27], d[28], d[29], d[30], d[31]]),
            session_id: u64::from_le_bytes([d[40], d[41], d[42], d[43], d[44], d[45], d[46], d[47]]),
        })
    }
}

// ---- QUIC v1 Long Header Prefix (RFC 9000 §17.2) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicLongHeader<'a> {
    pub packet_type: u8,
    pub version: u32,
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    pub rest: &'a [u8],
}

impl<'a> QuicLongHeader<'a> {
    pub fn parse(d: &'a [u8]) -> Result<Self, &'static str> {
        if d.len() < 7 {
            return Err("QUIC long header truncated");
        }
        if (d[0] & 0x80) == 0 {
            return Err("not a QUIC long header");
        }
        let version = u32::from_be_bytes([d[1], d[2], d[3], d[4]]);
        let dcid_len = d[5] as usize;
        if dcid_len > 20 || 6 + dcid_len >= d.len() {
            return Err("QUIC DCID out of bounds (max 20)");
        }
        let dcid = &d[6..6 + dcid_len];
        let p = 6 + dcid_len;
        let scid_len = d[p] as usize;
        if scid_len > 20 || p + 1 + scid_len > d.len() {
            return Err("QUIC SCID out of bounds (max 20)");
        }
        let scid = &d[p + 1..p + 1 + scid_len];
        Ok(Self {
            packet_type: (d[0] >> 4) & 0x03,
            version,
            dcid,
            scid,
            rest: &d[p + 1 + scid_len..],
        })
    }
}

// ---- HTTP/2 Frame Header (RFC 9113 §4.1, streaming) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2Frame<'a> {
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload: &'a [u8],
}

impl<'a> Http2Frame<'a> {
    pub fn parse_stream(d: &'a [u8], max_frame: usize) -> Result<StreamStatus<Self>, &'static str> {
        if d.len() < 9 {
            return Ok(StreamStatus::NeedMore(Some(9 - d.len())));
        }
        let len = ((d[0] as usize) << 16) | ((d[1] as usize) << 8) | (d[2] as usize);
        if len > max_frame {
            return Err("HTTP/2 frame exceeds max_frame budget");
        }
        let total = 9usize.checked_add(len).ok_or("HTTP/2 length overflow")?;
        if d.len() < total {
            return Ok(StreamStatus::NeedMore(Some(total - d.len())));
        }
        let stream_id = u32::from_be_bytes([d[5] & 0x7F, d[6], d[7], d[8]]);
        Ok(StreamStatus::Complete(
            Self { frame_type: d[3], flags: d[4], stream_id, payload: &d[9..total] },
            total,
        ))
    }
}

// ---- Modbus TCP MBAP (OT/ICS) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModbusTcp<'a> {
    pub tx_id: u16,
    pub protocol_id: u16,
    pub unit_id: u8,
    pub function_code: u8,
    pub data: &'a [u8],
}

impl<'a> ModbusTcp<'a> {
    pub fn parse(d: &'a [u8]) -> Result<Self, &'static str> {
        if d.len() < 8 {
            return Err("Modbus TCP frame truncated");
        }
        let proto = u16::from_be_bytes([d[2], d[3]]);
        if proto != 0 {
            return Err("Modbus protocol_id != 0");
        }
        let len = u16::from_be_bytes([d[4], d[5]]) as usize;
        if !(2..=254).contains(&len) || 6 + len > d.len() {
            return Err("Modbus length out of bounds");
        }
        Ok(Self {
            tx_id: u16::from_be_bytes([d[0], d[1]]),
            protocol_id: proto,
            unit_id: d[6],
            function_code: d[7],
            data: &d[8..6 + len],
        })
    }
}

// ---- DNP3 Data Link Header (IEEE 1815) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dnp3LinkHeader {
    pub length: u8,
    pub control: u8,
    pub dst: u16,
    pub src: u16,
    pub crc: u16,
}

impl Dnp3LinkHeader {
    pub fn parse(d: &[u8]) -> Result<Self, &'static str> {
        if d.len() < 10 {
            return Err("DNP3 header truncated");
        }
        if d[0] != 0x05 || d[1] != 0x64 {
            return Err("DNP3 start bytes mismatch");
        }
        if d[2] < 5 {
            return Err("DNP3 length < 5");
        }
        Ok(Self {
            length: d[2],
            control: d[3],
            dst: u16::from_le_bytes([d[4], d[5]]),
            src: u16::from_le_bytes([d[6], d[7]]),
            crc: u16::from_le_bytes([d[8], d[9]]),
        })
    }
}

// ---- MQTT Fixed Header (v3.1.1 / v5.0) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttPacket<'a> {
    pub packet_type: u8,
    pub flags: u8,
    pub remaining_len: usize,
    pub payload: &'a [u8],
}

impl<'a> MqttPacket<'a> {
    pub fn parse(d: &'a [u8], max_remaining: usize) -> Result<StreamStatus<Self>, &'static str> {
        if d.len() < 2 {
            return Ok(StreamStatus::NeedMore(Some(2 - d.len())));
        }
        let mut mul = 1usize;
        let mut val = 0usize;
        let mut idx = 1usize;
        loop {
            if idx >= d.len() {
                return Ok(StreamStatus::NeedMore(Some(1)));
            }
            let b = d[idx];
            val = val.checked_add(((b & 0x7F) as usize) * mul).ok_or("MQTT varint overflow")?;
            idx += 1;
            if (b & 0x80) == 0 {
                break;
            }
            if idx >= 5 {
                return Err("MQTT remaining_length > 4 bytes");
            }
            mul *= 128;
        }
        if val > max_remaining {
            return Err("MQTT remaining_length exceeds budget");
        }
        let total = idx.checked_add(val).ok_or("MQTT length overflow")?;
        if d.len() < total {
            return Ok(StreamStatus::NeedMore(Some(total - d.len())));
        }
        Ok(StreamStatus::Complete(
            Self { packet_type: d[0] >> 4, flags: d[0] & 0x0F, remaining_len: val, payload: &d[idx..total] },
            total,
        ))
    }
}

// ---- ELF64 Header ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elf64Header {
    pub is_le: bool,
    pub e_type: u16,
    pub e_machine: u16,
    pub e_entry: u64,
}

impl Elf64Header {
    pub fn parse(d: &[u8]) -> Result<Self, &'static str> {
        if d.len() < 64 {
            return Err("ELF64 header truncated");
        }
        if &d[0..4] != b"\x7fELF" || d[4] != 2 {
            return Err("not an ELF64 binary");
        }
        let is_le = match d[5] {
            1 => true,
            2 => false,
            _ => return Err("invalid ELF ei_data"),
        };
        let u16_at = |o: usize| if is_le { u16::from_le_bytes([d[o], d[o + 1]]) } else { u16::from_be_bytes([d[o], d[o + 1]]) };
        let u64_at = |o: usize| {
            let b = [d[o], d[o + 1], d[o + 2], d[o + 3], d[o + 4], d[o + 5], d[o + 6], d[o + 7]];
            if is_le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) }
        };
        Ok(Self { is_le, e_type: u16_at(16), e_machine: u16_at(18), e_entry: u64_at(24) })
    }
}

// ---- PE/COFF Header ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeCoffHeader {
    pub machine: u16,
    pub num_sections: u16,
    pub opt_header_size: u16,
}

impl PeCoffHeader {
    /// Parses either a DOS `MZ` image (following `e_lfanew` at offset `0x3C` to `PE\0\0`)
    /// or a standalone COFF header starting directly with `PE\0\0`.
    pub fn parse(d: &[u8]) -> Result<Self, &'static str> {
        let pe_off = if d.len() >= 2 && &d[0..2] == b"MZ" {
            if d.len() < 64 {
                return Err("PE DOS header truncated");
            }
            let e_lfanew = u32::from_le_bytes([d[60], d[61], d[62], d[63]]) as usize;
            let end = e_lfanew.checked_add(24).ok_or("PE e_lfanew overflow")?;
            if e_lfanew < 64 || end > d.len() {
                return Err("PE e_lfanew out of bounds");
            }
            e_lfanew
        } else {
            0
        };
        if d.len().saturating_sub(pe_off) < 24 {
            return Err("PE/COFF header truncated");
        }
        if &d[pe_off..pe_off + 4] != b"PE\0\0" {
            return Err("PE signature mismatch");
        }
        Ok(Self {
            machine: u16::from_le_bytes([d[pe_off + 4], d[pe_off + 5]]),
            num_sections: u16::from_le_bytes([d[pe_off + 6], d[pe_off + 7]]),
            opt_header_size: u16::from_le_bytes([d[pe_off + 20], d[pe_off + 21]]),
        })
    }
}

// ---- ZIP Local File Header ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipLocalHeader<'a> {
    pub compression: u16,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub filename: &'a [u8],
    pub extra: &'a [u8],
}

impl<'a> ZipLocalHeader<'a> {
    pub fn parse(d: &'a [u8], max_name: usize) -> Result<Self, &'static str> {
        if d.len() < 30 {
            return Err("ZIP local header truncated");
        }
        if &d[0..4] != b"PK\x03\x04" {
            return Err("ZIP magic mismatch");
        }
        let fnlen = u16::from_le_bytes([d[26], d[27]]) as usize;
        let exlen = u16::from_le_bytes([d[28], d[29]]) as usize;
        if fnlen > max_name || 30usize.checked_add(fnlen).and_then(|x| x.checked_add(exlen)).map(|t| t > d.len()).unwrap_or(true) {
            return Err("ZIP filename/extra out of bounds");
        }
        Ok(Self {
            compression: u16::from_le_bytes([d[8], d[9]]),
            compressed_size: u32::from_le_bytes([d[18], d[19], d[20], d[21]]),
            uncompressed_size: u32::from_le_bytes([d[22], d[23], d[24], d[25]]),
            filename: &d[30..30 + fnlen],
            extra: &d[30 + fnlen..30 + fnlen + exlen],
        })
    }
}

// ---- ASN.1 DER strict canonical TLV ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asn1DerTlv<'a> {
    pub tag_class: u8,
    pub constructed: bool,
    pub tag_number: u8,
    pub value: &'a [u8],
    pub consumed: usize,
}

impl<'a> Asn1DerTlv<'a> {
    pub fn parse(d: &'a [u8], max_len: usize) -> Result<Self, &'static str> {
        if d.len() < 2 {
            return Err("DER TLV truncated");
        }
        let tag = d[0];
        let tag_number = tag & 0x1F;
        if tag_number == 0x1F {
            return Err("high-tag-number form not in v0.2 subset");
        }
        let b1 = d[1];
        let (hdr_len, len) = if (b1 & 0x80) == 0 {
            (2usize, b1 as usize)
        } else {
            let nbytes = (b1 & 0x7F) as usize;
            if nbytes == 0 || nbytes > 4 {
                return Err("DER indefinite or >4-byte length rejected");
            }
            if 2 + nbytes > d.len() {
                return Err("DER length truncated");
            }
            if d[2] == 0 {
                return Err("DER non-minimal length encoding rejected");
            }
            let mut v = 0usize;
            for &x in &d[2..2 + nbytes] {
                v = (v << 8) | (x as usize);
            }
            if v < 128 {
                return Err("DER non-canonical long form for length < 128");
            }
            (2 + nbytes, v)
        };
        if len > max_len {
            return Err("DER value exceeds budget");
        }
        let total = hdr_len.checked_add(len).ok_or("DER length overflow")?;
        if total > d.len() {
            return Err("DER value truncated");
        }
        Ok(Self {
            tag_class: tag >> 6,
            constructed: (tag & 0x20) != 0,
            tag_number,
            value: &d[hdr_len..total],
            consumed: total,
        })
    }
}

// ---- PCAP & PCAPNG (pure Rust, no libpcap C code) ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcapRecord<'a> {
    pub ts_sec: u32,
    pub ts_subsec: u32,
    pub orig_len: u32,
    pub data: &'a [u8],
}

pub fn parse_pcap(d: &[u8], max_packets: usize, max_snaplen: u32) -> Result<(u32, Vec<PcapRecord<'_>>), &'static str> {
    if d.len() < 24 {
        return Err("PCAP header truncated");
    }
    let is_le = match &d[0..4] {
        b"\xd4\xc3\xb2\xa1" | b"\x4d\x3c\xb2\xa1" => true,
        b"\xa1\xb2\xc3\xd4" | b"\xa1\xb2\x3c\x4d" => false,
        _ => return Err("invalid PCAP magic"),
    };
    let u32_at = |o: usize| {
        let b = [d[o], d[o + 1], d[o + 2], d[o + 3]];
        if is_le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }
    };
    let snaplen = u32_at(16);
    if snaplen > max_snaplen {
        return Err("PCAP snaplen exceeds budget");
    }
    let network = u32_at(20);
    let mut pos = 24usize;
    let mut out = Vec::new();
    while pos < d.len() {
        if out.len() >= max_packets {
            return Err("PCAP packet count exceeds budget");
        }
        if pos + 16 > d.len() {
            return Err("PCAP record header truncated");
        }
        let ts_sec = u32_at(pos);
        let ts_subsec = u32_at(pos + 4);
        let incl_len = u32_at(pos + 8);
        let orig_len = u32_at(pos + 12);
        pos += 16;
        if incl_len > max_snaplen || (snaplen > 0 && incl_len > snaplen) {
            return Err("PCAP incl_len exceeds snaplen");
        }
        let end = pos.checked_add(incl_len as usize).ok_or("PCAP overflow")?;
        if end > d.len() {
            return Err("PCAP packet data truncated");
        }
        out.push(PcapRecord { ts_sec, ts_subsec, orig_len, data: &d[pos..end] });
        pos = end;
    }
    Ok((network, out))
}

pub fn parse_pcapng(d: &[u8], max_blocks: usize, max_block_len: usize) -> Result<Vec<(u32, &[u8])>, &'static str> {
    let mut pos = 0usize;
    let mut is_le = true;
    let mut out = Vec::new();
    while pos < d.len() {
        if out.len() >= max_blocks {
            return Err("PCAPNG block count exceeds budget");
        }
        if pos + 12 > d.len() {
            return Err("PCAPNG block header truncated");
        }
        if &d[pos..pos + 4] == b"\x0a\x0d\x0d\x0a" {
            is_le = match &d[pos + 8..pos + 12] {
                b"\x4d\x3c\x2b\x1a" => true,
                b"\x1a\x2b\x3c\x4d" => false,
                _ => return Err("PCAPNG invalid BOM"),
            };
        }
        let u32_at = |o: usize| {
            let b = [d[o], d[o + 1], d[o + 2], d[o + 3]];
            if is_le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }
        };
        let btype = u32_at(pos);
        let blen = u32_at(pos + 4) as usize;
        if blen < 12 || blen > max_block_len || !blen.is_multiple_of(4) {
            return Err("PCAPNG invalid block length");
        }
        let end = pos.checked_add(blen).ok_or("PCAPNG overflow")?;
        if end > d.len() {
            return Err("PCAPNG block truncated");
        }
        if u32_at(end - 4) as usize != blen {
            return Err("PCAPNG trailer mismatch");
        }
        out.push((btype, &d[pos + 8..end - 4]));
        pos = end;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_protocols_valid_and_reject() {
        // ARP
        let mut arp = [0u8; 28];
        arp[0..2].copy_from_slice(&1u16.to_be_bytes());
        assert!(ArpPacket::parse(&arp, true).is_ok());
        assert!(ArpPacket::parse(&arp[..27], true).is_err());

        // IPv6
        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        assert!(IPv6Header::parse(&v6, true).is_ok());
        v6[0] = 0x40;
        assert!(IPv6Header::parse(&v6, true).is_err());

        // ICMP & UDP
        assert!(IcmpHeader::parse(&[8, 0, 0, 0, 0, 0, 0, 0]).is_ok());
        assert!(UdpHeader::parse(&[0, 53, 0, 53, 0, 8, 0, 0], true).is_ok());
        assert!(UdpHeader::parse(&[0, 53, 0, 53, 0, 7, 0, 0], true).is_err());

        // DHCP
        let mut dhcp = [0u8; 240];
        dhcp[236..240].copy_from_slice(&0x6382_5363u32.to_be_bytes());
        assert!(DhcpHeader::parse(&dhcp).is_ok());
        dhcp[239] = 0;
        assert!(DhcpHeader::parse(&dhcp).is_err());

        // NTP
        assert!(NtpHeader::parse(&[0u8; 48]).is_ok());
        assert!(NtpHeader::parse(&[0u8; 47]).is_err());

        // BGP (streaming)
        let mut bgp = [0xFFu8; 19];
        bgp[16..18].copy_from_slice(&19u16.to_be_bytes());
        bgp[18] = 4; // KEEPALIVE
        assert!(matches!(BgpHeader::parse(&bgp[..10]).unwrap(), StreamStatus::NeedMore(_)));
        assert!(matches!(BgpHeader::parse(&bgp).unwrap(), StreamStatus::Complete(_, 19)));
        bgp[0] = 0;
        assert!(BgpHeader::parse(&bgp).is_err());

        // SSH (streaming)
        let ssh = [0, 0, 0, 6, 2, 0x14, 1, 2, 0, 0];
        assert!(matches!(SshPacket::parse_stream(&ssh[..4], 35_000).unwrap(), StreamStatus::NeedMore(_)));
        assert!(matches!(SshPacket::parse_stream(&ssh, 35_000).unwrap(), StreamStatus::Complete(_, 10)));

        // SMB2
        let mut smb = [0u8; 64];
        smb[0..4].copy_from_slice(b"\xfeSMB");
        smb[4..6].copy_from_slice(&64u16.to_le_bytes());
        assert!(Smb2Header::parse(&smb).is_ok());
        smb[4] = 63;
        assert!(Smb2Header::parse(&smb).is_err());

        // QUIC long header
        let quic = [0xC0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 2, 5, 6];
        let q = QuicLongHeader::parse(&quic).unwrap();
        assert_eq!(q.dcid.len(), 4);
        assert_eq!(q.scid.len(), 2);

        // HTTP/2 frame (streaming)
        let h2 = [0, 0, 3, 0, 1, 0, 0, 0, 1, b'a', b'b', b'c'];
        assert!(matches!(Http2Frame::parse_stream(&h2[..8], 16_384).unwrap(), StreamStatus::NeedMore(_)));
        assert!(matches!(Http2Frame::parse_stream(&h2, 16_384).unwrap(), StreamStatus::Complete(_, 12)));

        // Modbus TCP & DNP3
        assert!(ModbusTcp::parse(&[0, 1, 0, 0, 0, 2, 1, 3]).is_ok());
        assert!(ModbusTcp::parse(&[0, 1, 0, 1, 0, 2, 1, 3]).is_err());
        assert!(Dnp3LinkHeader::parse(&[0x05, 0x64, 5, 0xC4, 1, 0, 2, 0, 0, 0]).is_ok());
        assert!(Dnp3LinkHeader::parse(&[0x05, 0x65, 5, 0, 0, 0, 0, 0, 0, 0]).is_err());

        // MQTT
        assert!(matches!(MqttPacket::parse(&[0x10, 0x02, 0xAA, 0xBB], 1024).unwrap(), StreamStatus::Complete(_, 4)));
        assert!(MqttPacket::parse(&[0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x01], 1024).is_err());

        // ELF64 & PE/COFF & ZIP
        let mut elf = [0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        assert!(Elf64Header::parse(&elf).is_ok());
        let mut pe = [0u8; 24];
        pe[0..4].copy_from_slice(b"PE\0\0");
        assert!(PeCoffHeader::parse(&pe).is_ok());
        // DOS MZ stub -> e_lfanew = 64 -> PE\0\0
        let mut mz = vec![0u8; 88];
        mz[0..2].copy_from_slice(b"MZ");
        mz[60..64].copy_from_slice(&64u32.to_le_bytes());
        mz[64..68].copy_from_slice(b"PE\0\0");
        mz[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        mz[70..72].copy_from_slice(&3u16.to_le_bytes());
        mz[84..86].copy_from_slice(&240u16.to_le_bytes());
        let parsed_mz = PeCoffHeader::parse(&mz).unwrap();
        assert_eq!(parsed_mz.machine, 0x8664);
        assert_eq!(parsed_mz.num_sections, 3);
        assert_eq!(parsed_mz.opt_header_size, 240);
        assert!(PeCoffHeader::parse(&mz[..40]).is_err()); // truncated DOS header
        let mut mz_oob = mz.clone();
        mz_oob[60..64].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        assert!(PeCoffHeader::parse(&mz_oob).is_err()); // overflow/OOB e_lfanew
        let mut mz_low = mz.clone();
        mz_low[60..64].copy_from_slice(&4u32.to_le_bytes());
        assert!(PeCoffHeader::parse(&mz_low).is_err()); // e_lfanew overlapping DOS header
        let mut mz_bad_sig = mz;
        mz_bad_sig[64] = b'X';
        assert!(PeCoffHeader::parse(&mz_bad_sig).is_err()); // bad signature after MZ
        let mut zip = vec![0u8; 30];
        zip[0..4].copy_from_slice(b"PK\x03\x04");
        zip[26..28].copy_from_slice(&3u16.to_le_bytes());
        zip.extend_from_slice(b"a.c");
        assert_eq!(ZipLocalHeader::parse(&zip, 64).unwrap().filename, b"a.c");

        // ASN.1 DER strict canonical
        assert_eq!(Asn1DerTlv::parse(&[0x04, 0x02, b'h', b'i'], 64).unwrap().value, b"hi");
        assert!(Asn1DerTlv::parse(&[0x04, 0x81, 0x02, b'h', b'i'], 64).is_err()); // non-canonical long form!
        assert!(Asn1DerTlv::parse(&[0x04, 0x80], 64).is_err()); // indefinite rejected!

        // PCAP & PCAPNG
        let mut pcap = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0];
        pcap.extend_from_slice(&[1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 3, 0, 0, 0, 0xAA, 0xBB, 0xCC]);
        assert_eq!(parse_pcap(&pcap, 10, 65_535).unwrap().1.len(), 1);
        let mut ng = vec![0x0a, 0x0d, 0x0d, 0x0a, 16, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 16, 0, 0, 0];
        assert_eq!(parse_pcapng(&ng, 10, 65_535).unwrap().len(), 1);
        ng[15] = 1;
        assert!(parse_pcapng(&ng, 10, 65_535).is_err());
    }
}
