//! Bounded file traversal shared by both capture formats.

mod pcapng;

use std::{
    fs::File,
    io::{BufReader, Read},
};

use crate::{
    Capture, Error, ErrorKind,
    ErrorKind::{Invalid, Limit},
    Format, Packet, Timestamp,
};

type Result<T> = std::result::Result<T, ErrorKind>;

const MAX_PACKETS: usize = 1_000_000;
const MAX_CAPTURED_LEN: u32 = 256 * 1024;
const SECTION_HEADER: u32 = 0x0a0d_0d0a;

struct Reader<'a> {
    file: BufReader<&'a File>,
    len: u64,
    offset: u64,
    record_start: u64,
    big_endian: bool,
    packets: &'a mut Vec<Packet>,
}

pub(super) fn index(capture: &mut Capture) -> std::result::Result<(), Error> {
    let mut reader = Reader {
        file: BufReader::new(&capture.file),
        len: capture.metadata.len(),
        offset: 0,
        record_start: 0,
        big_endian: true,
        packets: &mut capture.packets,
    };
    let scan = match reader.u32() {
        Ok(SECTION_HEADER) => {
            capture.format = Format::PcapNg;
            reader.pcapng(&mut capture.skipped_sections)
        }
        Ok(magic) => reader.pcap(magic),
        Err(error) => Err(error),
    };
    scan.map_err(|kind| Error {
        offset: reader.record_start,
        kind,
    })
}

impl Reader<'_> {
    // [PCAP file header and records](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcap-09#section-4).
    fn pcap(&mut self, magic: u32) -> Result<()> {
        let (big_endian, resolution) = match magic {
            0xa1b2_c3d4 => (true, 6),
            0xd4c3_b2a1 => (false, 6),
            0xa1b2_3c4d => (true, 9),
            0x4d3c_b2a1 => (false, 9),
            _ => return Err(Invalid("unknown capture format")),
        };
        self.big_endian = big_endian;
        if (self.u16()?, self.u16()?) != (2, 4) {
            return Err(Invalid("unsupported PCAP version"));
        }
        self.skip(8)?; // Reserved fields.
        let snaplen = self.u32()?;
        if snaplen == 0 {
            return Err(Invalid("zero PCAP snapshot length"));
        }
        let network = self.u32()?;
        if network & 0x0bff_0000 != 0 {
            return Err(Invalid("reserved PCAP link type bits set"));
        }
        // Only the low 16 bits encode LINKTYPE. The upper bits can describe an FCS.
        let link_type = (network & 0xffff) as u16;
        let units = 10u32.pow(u32::from(resolution));
        while self.offset < self.len {
            self.record_start = self.offset;
            let seconds = self.u32()?;
            let fraction = self.u32()?;
            if fraction >= units {
                return Err(Invalid("invalid PCAP timestamp fraction"));
            }
            let captured_len = self.u32()?;
            let original_len = self.u32()?;
            check_length(captured_len, snaplen)?;
            let data_offset = self.offset;
            self.skip(u64::from(captured_len))?;
            self.push(Packet {
                number: self.packets.len() + 1,
                section: 0,
                interface: 0,
                link_type,
                timestamp: Some(Timestamp {
                    ticks: u64::from(seconds) * u64::from(units) + u64::from(fraction),
                    resolution,
                    offset_seconds: 0,
                }),
                direction: None,
                data_offset,
                captured_len,
                original_len,
            })?;
        }
        Ok(())
    }

    fn push(&mut self, packet: Packet) -> Result<()> {
        if self.packets.len() == MAX_PACKETS {
            return Err(Limit("packet count"));
        }
        self.packets
            .try_reserve(1)
            .map_err(|_| Limit("packet index memory"))?;
        self.packets.push(packet);
        Ok(())
    }

    fn read<const N: usize>(&mut self) -> Result<[u8; N]> {
        if N as u64 > self.len - self.offset {
            return Err(Invalid("truncated capture"));
        }
        let mut bytes = [0; N];
        self.file.read_exact(&mut bytes)?;
        self.offset += N as u64;
        Ok(bytes)
    }

    // Seeking past EOF succeeds on regular files. Check the extent before skipping data.
    fn skip(&mut self, len: u64) -> Result<()> {
        if len > self.len - self.offset {
            return Err(Invalid("truncated capture"));
        }
        self.file
            .seek_relative(i64::try_from(len).map_err(|_| Limit("seek distance"))?)?;
        self.offset += len;
        Ok(())
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes = self.read()?;
        Ok(if self.big_endian {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        })
    }

    fn word(&self, bytes: [u8; 4]) -> u32 {
        if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes = self.read()?;
        Ok(self.word(bytes))
    }

    fn i64(&mut self) -> Result<i64> {
        let bytes = self.read()?;
        Ok(if self.big_endian {
            i64::from_be_bytes(bytes)
        } else {
            i64::from_le_bytes(bytes)
        })
    }
}

fn check_length(captured_len: u32, snaplen: u32) -> Result<()> {
    if captured_len > MAX_CAPTURED_LEN {
        return Err(Limit("captured packet length"));
    }
    if snaplen != 0 && captured_len > snaplen {
        return Err(Invalid("packet exceeds interface snapshot length"));
    }
    Ok(())
}
