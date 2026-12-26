//! An offline packet index for PCAP 2.4 and PCAPNG (enhanced, simple and legacy packet blocks).
//!
//! [`Capture::open`] scans one file in capture order. It keeps packet metadata in memory
//! and reads bytes from the same file handle on demand. Inspect [`Capture::issue`] before
//! treating a partial index as complete. Check [`Capture::skipped_sections`] for unsupported
//! PCAPNG versions. No capture driver or server is required.
//!
//! ```no_run
//! use pingly_flow::Capture;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut capture = Capture::open("sample.pcapng")?;
//! if let Some(error) = capture.issue() {
//!     eprintln!("Indexed {} packets before {error}", capture.packets().len());
//! }
//! if let Some(packet) = capture.packet(1) {
//!     let length = packet.captured_len;
//!     let bytes = capture.read_packet(1)?;
//!     assert_eq!(bytes.len(), length as usize);
//! }
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

mod reader;

use std::{
    fs::{File, Metadata},
    io::{self, Read, Seek, SeekFrom},
    ops::Range,
    path::Path,
};

use thiserror::Error;

/// File format detected from the header, regardless of the file extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Pcap,
    PcapNg,
}

/// Direction relative to the capturing interface, when recorded in PCAPNG packet flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// Original clock units and signed correction to the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamp {
    /// Count before applying the offset. PCAP seconds and fractions are combined.
    pub ticks: u64,
    /// PCAPNG `if_tsresol` encoding. Values 0..=127 mean 10⁻ⁿ seconds per tick.
    /// With the high bit set the low seven bits give the exponent of 2⁻ⁿ instead.
    pub resolution: u8,
    /// Seconds to add to the recorded time.
    pub offset_seconds: i64,
}

// ===== impl Timestamp =====

impl Timestamp {
    /// Nanoseconds since the Unix epoch, rounded down. Original ticks remain available.
    pub fn unix_nanos(self) -> i128 {
        let scaled = i128::from(self.ticks) * 1_000_000_000;
        let base = if self.resolution < 128 { 10_i128 } else { 2 };
        // If the divisor exceeds i128::MAX, even u64::MAX ticks span less than 1 ns.
        let nanos = base
            .checked_pow(u32::from(self.resolution & 0x7f))
            .map_or(0, |units| scaled / units);
        nanos + i128::from(self.offset_seconds) * 1_000_000_000
    }
}

/// One indexed frame. Packet numbers are local to the capture and follow file order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    /// One-based position in the index.
    pub number: usize,
    /// Zero-based section number, always zero for PCAP.
    pub section: u32,
    /// Zero-based interface ID within this section, always zero for PCAP.
    pub interface: u32,
    /// Numeric LINKTYPE, including unrecognized values.
    pub link_type: u16,
    /// Only set when packet flags indicate an explicit direction.
    pub direction: Option<Direction>,
    /// Simple packet blocks do not record a timestamp.
    pub timestamp: Option<Timestamp>,
    /// Absolute file position of the first captured byte, excluding record headers.
    pub data_offset: u64,
    /// Bytes available to read, excluding padding and options.
    pub captured_len: u32,
    /// Length reported by the capture source, preserved even if inconsistent.
    pub original_len: u32,
}

// ===== impl Packet =====

impl Packet {
    /// Whether the source reports more bytes than it captured.
    pub fn is_truncated(&self) -> bool {
        self.captured_len < self.original_len
    }
}

/// Failure at a file header, packet record or block boundary.
#[derive(Debug, Error)]
#[error("capture offset {offset}: {kind}")]
pub struct Error {
    /// Absolute file offset of the affected record, or zero for opening failures.
    pub offset: u64,
    #[source]
    pub kind: ErrorKind,
}

/// Why indexing stopped.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ErrorKind {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("{0}")]
    Invalid(&'static str),
    #[error("{0} limit exceeded")]
    Limit(&'static str),
}

// ===== impl Error =====

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self {
            offset: 0,
            kind: error.into(),
        }
    }
}

/// An open capture and its read-only packet index.
#[derive(Debug)]
pub struct Capture {
    file: File,
    metadata: Metadata,
    format: Format,
    packets: Vec<Packet>,
    issue: Option<Error>,
    skipped_sections: u32,
}

// ===== impl Capture =====

impl Capture {
    /// Index a local file. A valid empty capture is accepted.
    /// Limits are 1,000,000 packets, 256 KiB per captured frame, 4 MiB per PCAPNG
    /// block and 65,536 interfaces per section.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be opened, its metadata changes during indexing,
    /// or indexing fails before the first packet. Later parsing errors and limits leave the
    /// verified prefix available and are reported by [`Self::issue`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        let mut capture = Self {
            file,
            metadata,
            format: Format::Pcap,
            packets: Vec::new(),
            issue: None,
            skipped_sections: 0,
        };
        if let Err(error) = reader::index(&mut capture) {
            if capture.packets.is_empty() {
                return Err(error);
            }
            capture.issue = Some(error);
        }
        capture.check_file()?;
        Ok(capture)
    }

    pub fn format(&self) -> Format {
        self.format
    }

    /// The first failure after a nonempty prefix, if indexing stopped early.
    pub fn issue(&self) -> Option<&Error> {
        self.issue.as_ref()
    }

    /// PCAPNG sections skipped because their format version was unsupported.
    pub fn skipped_sections(&self) -> u32 {
        self.skipped_sections
    }

    /// All indexed packets in file order, including truncated frames.
    pub fn packets(&self) -> &[Packet] {
        &self.packets
    }

    /// Look up a one-based packet number in constant time.
    pub fn packet(&self, number: usize) -> Option<&Packet> {
        self.packets.get(number.checked_sub(1)?)
    }

    /// Read exactly the captured frame.
    ///
    /// # Errors
    ///
    /// Returns the same lookup and file errors as [`Self::read_range`].
    pub fn read_packet(&mut self, number: usize) -> io::Result<Vec<u8>> {
        let packet = self.lookup(number)?;
        self.read_at(packet.data_offset, packet.captured_len)
    }

    /// Read a packet-relative, half-open byte range. Keep the file unmodified while using it.
    ///
    /// # Errors
    ///
    /// Unknown numbers and out-of-bounds ranges return [`io::ErrorKind::InvalidInput`].
    /// A changed file length or modification time returns [`io::ErrorKind::InvalidData`].
    /// Reopen the capture to rebuild its index. Other I/O failures propagate directly.
    pub fn read_range(&mut self, number: usize, range: Range<u32>) -> io::Result<Vec<u8>> {
        let packet = self.lookup(number)?;
        if range.start > range.end || range.end > packet.captured_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid packet range",
            ));
        }
        self.read_at(
            packet.data_offset + u64::from(range.start),
            range.end - range.start,
        )
    }

    fn read_at(&mut self, offset: u64, len: u32) -> io::Result<Vec<u8>> {
        self.check_file()?;
        self.file.seek(SeekFrom::Start(offset))?;
        let mut bytes = vec![0; len as usize];
        self.file.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn lookup(&self, number: usize) -> io::Result<&Packet> {
        self.packet(number)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unknown packet number"))
    }

    fn check_file(&self) -> io::Result<()> {
        let current = self.file.metadata()?;
        if self.metadata.len() != current.len()
            || self.metadata.modified()? != current.modified()?
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "capture changed, reopen it",
            ));
        }
        Ok(())
    }
}
