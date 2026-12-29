#![no_main]
//! Op sequences on several live `BytesMut` handles, each checked against a `Vec<u8>` model.
use arbitrary::Arbitrary;
use bytes::{Buf, BufMut, BytesMut};
use libfuzzer_sys::fuzz_target;

const MAX_HANDLES: usize = 8;

#[derive(Arbitrary, Debug)]
enum Op {
    New(u16),
    Reserve(u8, u16),
    Extend(u8, Vec<u8>),
    PutU8(u8, u8),
    SplitOff(u8, u16),
    SplitTo(u8, u16),
    Split(u8),
    Truncate(u8, u16),
    Freeze(u8),
    Unsplit(u8, u8),
    Advance(u8, u16),
    Resize(u8, u16, u8),
    Clear(u8),
    Drop(u8),
}

fn pick<T>(v: &[T], i: u8) -> Option<usize> {
    if v.is_empty() {
        None
    } else {
        Some(i as usize % v.len())
    }
}

fuzz_target!(|ops: Vec<Op>| {
    let mut h: Vec<(BytesMut, Vec<u8>)> = vec![(BytesMut::new(), Vec::new())];
    for op in ops {
        match op {
            Op::New(cap) => {
                if h.len() < MAX_HANDLES {
                    h.push((BytesMut::with_capacity(cap as usize), Vec::new()));
                }
            }
            Op::Reserve(i, n) => {
                if let Some(i) = pick(&h, i) {
                    let (b, _) = &mut h[i];
                    b.reserve(n as usize);
                    assert!(b.capacity() >= b.len() + n as usize);
                }
            }
            Op::Extend(i, d) => {
                if let Some(i) = pick(&h, i) {
                    let (b, m) = &mut h[i];
                    b.extend_from_slice(&d);
                    m.extend_from_slice(&d);
                }
            }
            Op::PutU8(i, v) => {
                if let Some(i) = pick(&h, i) {
                    let (b, m) = &mut h[i];
                    b.put_u8(v);
                    m.push(v);
                }
            }
            Op::SplitOff(i, at) => {
                if let Some(i) = pick(&h, i) {
                    let (b, m) = &mut h[i];
                    let at = at as usize % (m.len() + 1);
                    let tail = b.split_off(at);
                    let mt = m.split_off(at);
                    if h.len() < MAX_HANDLES {
                        h.push((tail, mt));
                    }
                }
            }
            Op::SplitTo(i, at) => {
                if let Some(i) = pick(&h, i) {
                    let (b, m) = &mut h[i];
                    let at = at as usize % (m.len() + 1);
                    let head = b.split_to(at);
                    let mh: Vec<u8> = m.drain(..at).collect();
                    if h.len() < MAX_HANDLES {
                        h.push((head, mh));
                    }
                }
            }
            Op::Split(i) => {
                if let Some(i) = pick(&h, i) {
                    let (b, m) = &mut h[i];
                    let head = b.split();
                    let mh = std::mem::take(m);
                    if h.len() < MAX_HANDLES {
                        h.push((head, mh));
                    }
                }
            }
            Op::Truncate(i, n) => {
                if let Some(i) = pick(&h, i) {
                    let (b, m) = &mut h[i];
                    b.truncate(n as usize);
                    m.truncate(n as usize);
                }
            }
            Op::Freeze(i) => {
                if let Some(i) = pick(&h, i) {
                    let (b, m) = h.remove(i);
                    let frozen = b.freeze();
                    assert_eq!(&frozen[..], &m[..]);
                    let c = frozen.clone();
                    drop(c);
                    // A unique handle converts back without copying; otherwise keep it frozen.
                    match frozen.try_into_mut() {
                        Ok(b) => h.push((b, m)),
                        Err(f) => assert_eq!(&f[..], &m[..]),
                    }
                }
            }
            Op::Unsplit(a, b) => {
                if h.len() >= 2 {
                    let a = a as usize % h.len();
                    let mut b = b as usize % h.len();
                    if a == b {
                        b = (b + 1) % h.len();
                    }
                    let (bb, mb) = h.remove(b);
                    let a = if b < a { a - 1 } else { a };
                    let (ba, ma) = &mut h[a];
                    ba.unsplit(bb);
                    ma.extend_from_slice(&mb);
                }
            }
            Op::Advance(i, n) => {
                if let Some(i) = pick(&h, i) {
                    let (b, m) = &mut h[i];
                    let n = n as usize % (m.len() + 1);
                    b.advance(n);
                    m.drain(..n);
                }
            }
            Op::Resize(i, n, v) => {
                if let Some(i) = pick(&h, i) {
                    let (b, m) = &mut h[i];
                    b.resize(n as usize, v);
                    m.resize(n as usize, v);
                }
            }
            Op::Clear(i) => {
                if let Some(i) = pick(&h, i) {
                    let (b, m) = &mut h[i];
                    b.clear();
                    m.clear();
                }
            }
            Op::Drop(i) => {
                if let Some(i) = pick(&h, i) {
                    h.remove(i);
                }
            }
        }
        for (b, m) in &h {
            assert_eq!(b.len(), m.len());
            assert_eq!(&b[..], &m[..]);
            assert!(b.capacity() >= b.len());
        }
        if h.is_empty() {
            h.push((BytesMut::new(), Vec::new()));
        }
    }
});
