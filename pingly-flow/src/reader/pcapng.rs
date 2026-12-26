//! [PCAPNG block layout and packet formats](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcapng-06#section-4).

use super::{check_length, Invalid, Limit, Reader, Result, SECTION_HEADER};
use crate::{Direction, Packet, Timestamp};

const INTERFACE_DESCRIPTION: u32 = 1;
const LEGACY_PACKET: u32 = 2;
const SIMPLE_PACKET: u32 = 3;
const ENHANCED_PACKET: u32 = 6;
const MAX_BLOCK_LEN: u32 = 4 * 1024 * 1024;
const MAX_INTERFACES: usize = 65_536;

#[derive(Default)]
struct Section {
    number: u32,
    end: Option<u64>,
    supported: bool,
    interfaces: Vec<Interface>,
}

struct Interface {
    link_type: u16,
    snaplen: u32,
    resolution: u8,
    offset_seconds: i64,
}

impl Reader<'_> {
    pub(super) fn pcapng(&mut self, skipped_sections: &mut u32) -> Result<()> {
        let mut section = Section::default();
        // The first block type was consumed during format detection.
        let mut kind = SECTION_HEADER;
        loop {
            let raw_len = self.read()?;
            if kind == SECTION_HEADER {
                // The new byte order applies to the length preceding the magic number too.
                self.big_endian = match u32::from_be_bytes(self.read()?) {
                    0x1a2b_3c4d => true,
                    0x4d3c_2b1a => false,
                    _ => return Err(Invalid("invalid section byte order")),
                };
            }
            let len = self.word(raw_len);
            if len > MAX_BLOCK_LEN {
                return Err(Limit("PCAPNG block length"));
            }
            if len < 12 || !len.is_multiple_of(4) || u64::from(len) > self.len - self.record_start {
                return Err(Invalid("invalid or truncated PCAPNG block length"));
            }
            let next = self.record_start + u64::from(len);
            let end = next - 4; // Exclude the repeated block length.
            let mut packet = None;
            if kind == SECTION_HEADER {
                if len < 28 || section.end.is_some_and(|last| last != self.record_start) {
                    return Err(Invalid("invalid section boundary"));
                }
                if self.record_start != 0 {
                    section.number = section
                        .number
                        .checked_add(1)
                        .ok_or(Limit("section count"))?;
                    section.interfaces.clear();
                }
                section.supported = matches!((self.u16()?, self.u16()?), (1, 0 | 2));
                if section.supported {
                    section.end = match self.i64()? {
                        -1 => None,
                        n if n >= 0 && n % 4 == 0 => Some(
                            next.checked_add(n.cast_unsigned())
                                .ok_or(Invalid("section too long"))?,
                        ),
                        _ => return Err(Invalid("invalid section length")),
                    };
                } else {
                    section.end = None;
                    *skipped_sections = skipped_sections
                        .checked_add(1)
                        .ok_or(Limit("section count"))?;
                }
            } else if section.end.is_some_and(|last| next > last) {
                return Err(Invalid("block extends beyond section"));
            } else if section.supported {
                match kind {
                    INTERFACE_DESCRIPTION => {
                        if section.interfaces.len() == MAX_INTERFACES {
                            return Err(Limit("interface count"));
                        }
                        section.interfaces.push(self.interface(end)?);
                    }
                    ENHANCED_PACKET | SIMPLE_PACKET | LEGACY_PACKET => {
                        packet = Some(self.packet(&section, kind, end)?);
                    }
                    _ => {}
                }
            }
            self.skip(end - self.offset)?;
            if self.u32()? != len {
                return Err(Invalid("mismatched PCAPNG block lengths"));
            }
            if let Some(packet) = packet {
                self.push(packet)?;
            }
            self.record_start = self.offset;
            if self.offset == self.len {
                if section.end.is_some_and(|last| last != self.len) {
                    return Err(Invalid("truncated section"));
                }
                return Ok(());
            }
            kind = self.u32()?;
        }
    }

    fn interface(&mut self, end: u64) -> Result<Interface> {
        if end - self.offset < 8 {
            return Err(Invalid("short interface description"));
        }
        let link_type = self.u16()?;
        self.skip(2)?;
        let snaplen = self.u32()?;
        let mut resolution = None;
        let mut offset_seconds = None;
        while let Some((code, len)) = self.option(end)? {
            match (code, len) {
                (9, 1) if resolution.is_none() => {
                    resolution = Some(self.read::<1>()?[0]);
                    self.skip(3)?;
                }
                (14, 8) if offset_seconds.is_none() => offset_seconds = Some(self.i64()?),
                (9 | 14, _) => return Err(Invalid("invalid or duplicate interface clock option")),
                _ => self.skip(padded(len))?,
            }
        }
        Ok(Interface {
            link_type,
            snaplen,
            resolution: resolution.unwrap_or(6),
            offset_seconds: offset_seconds.unwrap_or(0),
        })
    }

    fn packet(&mut self, section: &Section, kind: u32, end: u64) -> Result<Packet> {
        let simple = kind == SIMPLE_PACKET;
        let header_len = if simple { 4 } else { 20 };
        if end - self.offset < header_len {
            return Err(Invalid("short packet block"));
        }
        let interface = match kind {
            SIMPLE_PACKET => 0,
            // Appendix A splits the EPB's interface word into two 16-bit fields.
            LEGACY_PACKET => {
                let id = self.u16()?;
                self.skip(2)?; // Drop count.
                u32::from(id)
            }
            _ => self.u32()?,
        };
        let source = section
            .interfaces
            .get(interface as usize)
            .ok_or(Invalid("unknown packet interface"))?;
        let (timestamp, captured_len, original_len) = if simple {
            let original = self.u32()?;
            let captured = match source.snaplen {
                0 => original,
                n => n.min(original),
            };
            (None, captured, original)
        } else {
            let high = self.u32()?;
            let low = self.u32()?;
            let timestamp = Timestamp {
                ticks: (u64::from(high) << 32) | u64::from(low),
                resolution: source.resolution,
                offset_seconds: source.offset_seconds,
            };
            (Some(timestamp), self.u32()?, self.u32()?)
        };
        check_length(captured_len, source.snaplen)?;
        let data_offset = self.offset;
        let available = end - data_offset;
        if padded(captured_len) > available || (simple && padded(captured_len) != available) {
            return Err(Invalid("packet length does not match block"));
        }
        self.skip(padded(captured_len))?;
        let mut flags = None;
        while let Some((code, len)) = self.option(end)? {
            match (code, len) {
                (2, 4) if flags.is_none() => flags = Some(self.u32()?),
                (2, _) => return Err(Invalid("invalid or duplicate packet flags")),
                _ => self.skip(padded(len))?,
            }
        }
        let direction = match flags.unwrap_or(0) & 3 {
            1 => Some(Direction::Inbound),
            2 => Some(Direction::Outbound),
            _ => None,
        };
        Ok(Packet {
            number: self.packets.len() + 1,
            section: section.number,
            interface,
            link_type: source.link_type,
            timestamp,
            direction,
            data_offset,
            captured_len,
            original_len,
        })
    }

    // The option list may end at the block boundary without an explicit end marker.
    fn option(&mut self, end: u64) -> Result<Option<(u16, u32)>> {
        if self.offset == end {
            return Ok(None);
        }
        if end - self.offset < 4 {
            return Err(Invalid("short option header"));
        }
        let code = self.u16()?;
        let len = u32::from(self.u16()?);
        if padded(len) > end - self.offset {
            return Err(Invalid("option extends beyond block"));
        }
        match (code, len) {
            (0, 0) => Ok(None),
            (0, _) => Err(Invalid("invalid end of options")),
            _ => Ok(Some((code, len))),
        }
    }
}

fn padded(len: u32) -> u64 {
    u64::from(len).next_multiple_of(4)
}
