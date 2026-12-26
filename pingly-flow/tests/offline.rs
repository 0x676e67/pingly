use std::io::{self, Write};

use pingly_flow::{Capture, Direction, ErrorKind, Format, Timestamp};
use tempfile::NamedTempFile;

fn capture_file(bytes: &[u8]) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(bytes).unwrap();
    file
}

fn words(values: &[u32], encode: fn(u32) -> [u8; 4]) -> impl Iterator<Item = u8> + '_ {
    values.iter().copied().flat_map(encode)
}

fn check_first_two_packets(capture: &mut Capture) {
    assert!(capture.issue().is_none());
    let first = capture.packet(1).unwrap();
    assert_eq!(first.number, 1);
    assert_eq!((first.section, first.interface, first.link_type), (0, 0, 1));
    assert_eq!((first.captured_len, first.original_len), (5, 5));
    assert!(!first.is_truncated());
    let second = capture.packet(2).unwrap();
    assert_eq!(second.number, 2);
    assert_eq!((second.captured_len, second.original_len), (3, 9));
    assert!(second.is_truncated());

    // Seek backwards and check that packet data excludes alignment padding.
    assert_eq!(capture.read_packet(2).unwrap(), b"xyz");
    assert_eq!(capture.read_packet(1).unwrap(), b"abcde");
}

#[test]
fn pcap_reads_both_byte_orders_and_timestamp_precisions_without_padding() {
    for little in [true, false] {
        let encode = if little {
            u32::to_le_bytes
        } else {
            u32::to_be_bytes
        };
        let version = if little { 0x0004_0002 } else { 0x0002_0004 };
        for (magic, fraction, nanos) in [
            (0xa1b2_c3d4, 123_456, 3_123_456_000),
            (0xa1b2_3c4d, 123_456_789, 3_123_456_789),
        ] {
            let mut bytes = Vec::new();
            bytes.extend(words(&[magic, version, 0, 0, 65535, 1], encode));
            bytes.extend(words(&[3, fraction, 5, 5], encode));
            bytes.extend_from_slice(b"abcde");
            bytes.extend(words(&[4, 0, 3, 9], encode));
            bytes.extend_from_slice(b"xyz");

            let file = capture_file(&bytes);
            let mut capture = Capture::open(file.path()).unwrap();
            assert_eq!(capture.format(), Format::Pcap);
            check_first_two_packets(&mut capture);
            let packets = capture.packets();
            assert_eq!(packets.len(), 2);
            assert_eq!(packets[0].data_offset, 40);
            assert_eq!(packets[1].data_offset, 61);
            assert_eq!(packets[0].timestamp.unwrap().unix_nanos(), nanos);
        }
    }
}

#[test]
fn pcapng_tracks_each_interface_clock_and_resets_interfaces_at_section_boundaries() {
    let le = u32::to_le_bytes;
    let be = u32::to_be_bytes;
    let mut bytes = Vec::new();
    bytes.extend(words(
        &[0x0a0d_0d0a, 28, 0x1a2b_3c4d, 1, u32::MAX, u32::MAX, 28],
        le,
    ));
    bytes.extend(words(&[1, 20, 1, 65535, 20], le));
    bytes.extend(words(&[1, 44, 101, 3], le));
    // Interface 1 uses 2^-10 second ticks and a signed offset of -2 seconds.
    bytes.extend(words(&[0x0001_0009, 0x8a, 0x0008_000e], le));
    bytes.extend_from_slice(&(-2_i64).to_le_bytes());
    bytes.extend(words(&[0, 44], le));

    bytes.extend(words(&[6, 40, 0, 0, 3_123_456, 5, 5], le));
    bytes.extend_from_slice(b"abcde\0\0\0");
    bytes.extend(words(&[40], le));
    bytes.extend(words(&[0x1234_5678, 16, 42, 16], le)); // Unknown block.
    bytes.extend(words(&[6, 36, 1, 0, 513, 3, 9], le));
    bytes.extend_from_slice(b"xyz\0");
    bytes.extend(words(&[36], le));

    // A big-endian section redefines interface 0 with a three-byte snapshot length.
    bytes.extend(words(
        &[
            0x0a0d_0d0a,
            28,
            0x1a2b_3c4d,
            0x0001_0000,
            u32::MAX,
            u32::MAX,
            28,
        ],
        be,
    ));
    bytes.extend(words(&[1, 20, 228 << 16, 3, 20], be));
    bytes.extend(words(&[3, 20, 9], be));
    bytes.extend_from_slice(b"spb\0");
    bytes.extend(words(&[20], be));
    bytes.extend(words(&[6, 36, 0, 1, 7, 3, 3], be));
    bytes.extend_from_slice(b"epb\0");
    bytes.extend(words(&[36], be));

    let file = capture_file(&bytes);
    let mut capture = Capture::open(file.path()).unwrap();
    assert_eq!(capture.format(), Format::PcapNg);
    check_first_two_packets(&mut capture);
    let packets = capture.packets();
    assert_eq!(packets.len(), 4);
    assert_eq!(packets[0].data_offset, 120);
    assert_eq!(packets[0].timestamp.unwrap().unix_nanos(), 3_123_456_000);
    let second = &packets[1];
    assert_eq!(
        (second.section, second.interface, second.link_type),
        (0, 1, 101)
    );
    assert_eq!(second.data_offset, 176);
    assert_eq!(second.timestamp.unwrap().unix_nanos(), -1_499_023_438);
    let simple = &packets[2];
    assert_eq!(
        (simple.section, simple.interface, simple.link_type),
        (1, 0, 228)
    );
    assert_eq!(simple.data_offset, 244);
    assert_eq!((simple.captured_len, simple.original_len), (3, 9));
    assert!(simple.is_truncated());
    assert!(simple.timestamp.is_none());
    assert_eq!(packets[3].data_offset, 280);
    assert_eq!(
        packets[3].timestamp.unwrap().unix_nanos(),
        4_294_967_303_000
    );
    assert_eq!(capture.read_packet(3).unwrap(), b"spb");
    assert_eq!(capture.read_packet(4).unwrap(), b"epb");
}

const PCAP: [u32; 6] = [0xa1b2_c3d4, 0x0004_0002, 0, 0, u32::MAX, 0x2400_0001];
const SECTION: [u32; 7] = [0x0a0d_0d0a, 28, 0x1a2b_3c4d, 1, u32::MAX, u32::MAX, 28];
const INTERFACE: [u32; 5] = [1, 20, 1, 0, 20];
const SIMPLE: [u32; 5] = [3, 20, 3, 0x0063_6261, 20];

fn little_endian(blocks: &[&[u32]]) -> Vec<u8> {
    blocks
        .iter()
        .flat_map(|block| words(block, u32::to_le_bytes))
        .collect()
}

#[test]
fn legacy_and_enhanced_blocks_preserve_order_and_direction() {
    // Legacy Packet Block packs a nonzero drop count above the 16-bit interface ID.
    let legacy = [2, 44, 0xffff_0000, 1, 0, 1, 1, 42, 0x0004_0002, 1, 44];
    let enhanced = [6, 48, 0, 0, 17, 1, 1, 7, 0x0004_0002, 2, 0, 48];
    let file = capture_file(&little_endian(&[&SECTION, &INTERFACE, &legacy, &enhanced]));
    let mut capture = Capture::open(file.path()).unwrap();
    assert!(capture.issue().is_none());
    assert_eq!(capture.packets().len(), 2);
    let first = capture.packet(1).unwrap();
    assert_eq!(first.direction, Some(Direction::Inbound));
    assert_eq!(first.timestamp.unwrap().ticks, 1 << 32);
    assert_eq!(
        capture.packet(2).unwrap().direction,
        Some(Direction::Outbound)
    );
    assert_eq!(capture.read_packet(1).unwrap(), [42]);
    assert_eq!(capture.read_packet(2).unwrap(), [7]);
}

#[test]
fn skips_unknown_sections_and_accepts_version_1_2_with_a_known_length() {
    let mut unknown = SECTION;
    unknown[3] = 2;
    let mut known = SECTION;
    known[3..6].copy_from_slice(&[0x0002_0001, 40, 0]);
    let file = capture_file(&little_endian(&[
        &unknown, &SIMPLE, &known, &INTERFACE, &SIMPLE,
    ]));
    let capture = Capture::open(file.path()).unwrap();
    assert_eq!(capture.skipped_sections(), 1);
    assert!(capture.issue().is_none());
    assert_eq!(capture.packets().len(), 1);
    assert_eq!(capture.packet(1).unwrap().section, 1);
}

#[test]
fn read_ranges_are_bounded_by_the_capture_and_detect_file_changes() {
    let file = capture_file(&little_endian(&[&PCAP, &[0, 0, 4, 90, 0x6463_6261]]));
    let mut capture = Capture::open(file.path()).unwrap();
    assert_eq!(capture.packet(1).unwrap().link_type, 1);
    assert_eq!(capture.read_range(1, 1..3).unwrap(), b"bc");
    assert!(capture.read_range(1, 4..4).unwrap().is_empty());
    for number in [0, 2, usize::MAX] {
        assert!(capture.packet(number).is_none());
        assert_eq!(
            capture.read_packet(number).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        capture.read_range(1, 3..5).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    file.as_file().set_len(41).unwrap();
    assert_eq!(
        capture.read_packet(1).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn malformed_first_record_fails_but_valid_empty_files_open() {
    for header in [&PCAP[..], &SECTION[..]] {
        let file = capture_file(&little_endian(&[header]));
        assert!(Capture::open(file.path()).unwrap().packets().is_empty());
    }
    for (bytes, offset) in [
        (vec![], 0),
        (b"????".to_vec(), 0),
        (little_endian(&[&PCAP, &[1, 1_000_000, 0, 0]]), 24),
        (little_endian(&[&SECTION, &SIMPLE]), 28),
        (
            little_endian(&[&SECTION, &[1, 28, 1, 0, 0x0008_000e, 9, 28]]),
            28,
        ),
    ] {
        let file = capture_file(&bytes);
        let error = Capture::open(file.path()).unwrap_err();
        assert_eq!(error.offset, offset);
        assert!(matches!(error.kind, ErrorKind::Invalid(_)));
    }
}

#[test]
fn malformed_blocks_never_enter_the_index_or_hide_the_verified_prefix() {
    let prefix = little_endian(&[&SECTION, &INTERFACE, &SIMPLE]);
    for block in [
        &[3, 20, 4, 1, 24][..],                   // Bad trailer.
        &[3, 20, 5, 1, 20],                       // Short payload.
        &[6, 32, 1, 0, 0, 0, 0, 32],              // Interface 1 is undefined.
        &[6, 36, 0, 0, 0, 0, 0, 0x0004_0002, 36], // Short option.
        &[7, 13, 13],                             // Misaligned unknown block.
        &[7, 12, 16],                             // Mismatched unknown block.
        &[1, 20, 1],                              // Incomplete block.
    ] {
        let mut bytes = prefix.clone();
        bytes.extend(words(block, u32::to_le_bytes));
        let file = capture_file(&bytes);
        let mut capture = Capture::open(file.path()).unwrap();
        let issue = capture.issue().unwrap();
        assert_eq!(issue.offset, 68);
        assert!(matches!(issue.kind, ErrorKind::Invalid(_)));
        assert_eq!(capture.packets().len(), 1);
        assert_eq!(capture.read_packet(1).unwrap(), b"abc");
    }
}

#[test]
fn pcap_does_not_seek_past_a_truncated_final_record() {
    let mut bytes = little_endian(&[&PCAP, &[0, 0, 4, 4, 42], &[1, 0, 4, 4]]);
    bytes.extend_from_slice(b"abc");
    let file = capture_file(&bytes);
    let capture = Capture::open(file.path()).unwrap();
    assert_eq!(capture.issue().unwrap().offset, 44);
    assert_eq!(capture.packets().len(), 1);
}

#[test]
fn accepts_the_frame_limit_and_rejects_larger_declarations() {
    let max = 256 * 1024;
    let mut bytes = little_endian(&[&PCAP, &[0, 0, max, max]]);
    bytes.resize(40 + max as usize, 3);
    bytes.extend(words(&[1, 0, max + 1, max + 1], u32::to_le_bytes));
    let file = capture_file(&bytes);
    let mut capture = Capture::open(file.path()).unwrap();
    assert!(matches!(capture.issue().unwrap().kind, ErrorKind::Limit(_)));
    assert_eq!(capture.read_range(1, max - 2..max).unwrap(), [3, 3]);

    let file = capture_file(&little_endian(&[&SECTION, &[7, 4 * 1024 * 1024 + 4]]));
    assert!(matches!(
        Capture::open(file.path()).unwrap_err().kind,
        ErrorKind::Limit(_)
    ));
}

#[test]
fn index_stops_at_the_packet_limit_and_keeps_the_last_valid_number() {
    // A zero-filled PCAP record is an empty frame. Grow the file without holding
    // a second copy of a million records in memory.
    let file = capture_file(&little_endian(&[&PCAP]));
    file.as_file().set_len(24 + 16 * 1_000_001).unwrap();
    let mut capture = Capture::open(file.path()).unwrap();
    assert_eq!(capture.packets().len(), 1_000_000);
    assert!(capture.read_packet(1_000_000).unwrap().is_empty());
    assert!(capture.packet(1_000_001).is_none());
    let issue = capture.issue().unwrap();
    assert!(matches!(issue.kind, ErrorKind::Limit(_)));
    assert_eq!(issue.offset, 24 + 16 * 1_000_000);
}

#[test]
fn pcapng_checks_block_and_interface_limits_before_growing_the_index() {
    let max = 4 * 1024 * 1024;
    let mut bytes = little_endian(&[&SECTION, &[0x1234_5678, max]]);
    bytes.resize(28 + max as usize - 4, 0);
    bytes.extend_from_slice(&max.to_le_bytes());
    let interface = little_endian(&[&INTERFACE]);
    for _ in 0..65_536 {
        bytes.extend_from_slice(&interface);
    }
    bytes.extend_from_slice(&little_endian(&[&SIMPLE, &INTERFACE]));
    let file = capture_file(&bytes);
    let capture = Capture::open(file.path()).unwrap();
    assert_eq!(capture.packets().len(), 1);
    let issue = capture.issue().unwrap();
    assert!(matches!(issue.kind, ErrorKind::Limit(_)));
    assert_eq!(issue.offset, 28 + u64::from(max) + 65_536 * 20 + 20);
}

#[test]
fn timestamp_conversion_handles_the_full_clock_encoding() {
    let mut time = Timestamp {
        ticks: u64::MAX,
        resolution: 0,
        offset_seconds: i64::MIN,
    };
    assert_eq!(time.unix_nanos(), i128::from(i64::MAX) * 1_000_000_000);
    time.offset_seconds = 0;
    for resolution in [127, 255] {
        time.resolution = resolution;
        assert_eq!(time.unix_nanos(), 0);
    }
}
