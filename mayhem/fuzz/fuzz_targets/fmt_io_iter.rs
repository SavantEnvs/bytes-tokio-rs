#![no_main]
//! `Debug`/`LowerHex`/`UpperHex`, `fmt::Write`, `io::Read`/`io::Write` adapters and
//! `FromIterator`/`Extend` on `Bytes`/`BytesMut`, checked against hand-written models.
use arbitrary::Arbitrary;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use libfuzzer_sys::fuzz_target;
use std::fmt::Write as _;
use std::io::{Read, Write};

#[derive(Arbitrary, Debug)]
struct Input {
    data: Vec<u8>,
    chunks: Vec<u8>,
}

fn debug_model(d: &[u8]) -> String {
    let mut s = String::from("b\"");
    for &b in d {
        match b {
            b'\n' => s.push_str("\\n"),
            b'\r' => s.push_str("\\r"),
            b'\t' => s.push_str("\\t"),
            b'\\' => s.push_str("\\\\"),
            b'"' => s.push_str("\\\""),
            0 => s.push_str("\\0"),
            0x20..=0x7e => s.push(b as char),
            _ => s.push_str(&format!("\\x{:02x}", b)),
        }
    }
    s.push('"');
    s
}

fuzz_target!(|i: Input| {
    let d = &i.data[..];
    let bytes = Bytes::copy_from_slice(d);
    let bm = BytesMut::from(d);

    assert_eq!(format!("{:?}", bytes), debug_model(d));
    assert_eq!(format!("{:?}", bm), debug_model(d));
    let lower: String = d.iter().map(|b| format!("{:02x}", b)).collect();
    let upper: String = d.iter().map(|b| format!("{:02X}", b)).collect();
    assert_eq!(format!("{:x}", bytes), lower);
    assert_eq!(format!("{:X}", bytes), upper);
    assert_eq!(format!("{:x}", bm), lower);
    assert_eq!(format!("{:X}", bm), upper);

    // io::Read through Buf::reader with fuzz-chosen read sizes.
    let mut r = bytes.clone().reader();
    let mut got = Vec::new();
    for &c in i.chunks.iter().chain(std::iter::once(&255u8)) {
        let mut buf = vec![0u8; c as usize];
        let n = r.read(&mut buf).unwrap();
        assert!(n <= c as usize);
        got.extend_from_slice(&buf[..n]);
    }
    let mut rest = Vec::new();
    r.read_to_end(&mut rest).unwrap();
    got.extend_from_slice(&rest);
    assert_eq!(&got[..], d);

    // io::Write through BufMut::writer, in fuzz-chosen pieces.
    let mut w = BytesMut::new().writer();
    let mut p = 0;
    for &c in &i.chunks {
        let end = (p + c as usize).min(d.len());
        w.write_all(&d[p..end]).unwrap();
        p = end;
    }
    w.write_all(&d[p..]).unwrap();
    w.flush().unwrap();
    assert_eq!(&w.into_inner()[..], d);

    // fmt::Write for BytesMut.
    let text = String::from_utf8_lossy(d).into_owned();
    let mut out = BytesMut::new();
    out.write_str(&text).unwrap();
    for ch in text.chars().take(8) {
        out.write_char(ch).unwrap();
    }
    let mut expect = text.clone().into_bytes();
    expect.extend(text.chars().take(8).collect::<String>().into_bytes());
    assert_eq!(&out[..], &expect[..]);

    // FromIterator / Extend / IntoIterator.
    let fi: Bytes = d.iter().copied().collect();
    assert_eq!(&fi[..], d);
    let fm: BytesMut = d.iter().copied().collect();
    assert_eq!(&fm[..], d);
    let mut ex = BytesMut::new();
    ex.extend(d.iter().copied());
    ex.extend(d.iter());
    assert_eq!(ex.len(), 2 * d.len());
    assert_eq!(&ex[..d.len()], d);
    assert_eq!(bytes.clone().into_iter().collect::<Vec<u8>>(), d);
    assert_eq!(bm.clone().into_iter().collect::<Vec<u8>>(), d);
    assert_eq!((&bytes).into_iter().copied().collect::<Vec<u8>>(), d);
});
