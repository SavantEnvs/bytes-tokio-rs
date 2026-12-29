#![no_main]
//! Op sequences on several live `Bytes` handles (all constructors, clones, slices, splits,
//! conversions back to `BytesMut`/`Vec`), each checked against a `Vec<u8>` model.
use arbitrary::Arbitrary;
use bytes::{Buf, Bytes, BytesMut};
use libfuzzer_sys::fuzz_target;

static STATIC: [u8; 64] = *b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-";
const MAX_HANDLES: usize = 12;

#[derive(Arbitrary, Debug)]
enum Op {
    FromVec(Vec<u8>),
    FromBox(Vec<u8>),
    FromStatic(u8, u8),
    CopyFromSlice(Vec<u8>),
    FromOwner(Vec<u8>),
    FromBytesMut(Vec<u8>, u8),
    Slice(u8, u16, u16),
    SliceRef(u8, u16, u16),
    SplitOff(u8, u16),
    SplitTo(u8, u16),
    Truncate(u8, u16),
    Clone(u8),
    Advance(u8, u16),
    TryIntoMut(u8),
    IntoVec(u8),
    IntoBytesMut(u8),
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
    let mut h: Vec<(Bytes, Vec<u8>)> = Vec::new();
    for op in ops {
        let mut new: Option<(Bytes, Vec<u8>)> = None;
        match op {
            Op::FromVec(v) => new = Some((Bytes::from(v.clone()), v)),
            Op::FromBox(v) => new = Some((Bytes::from(v.clone().into_boxed_slice()), v)),
            Op::FromStatic(a, b) => {
                let a = a as usize % (STATIC.len() + 1);
                let b = a + b as usize % (STATIC.len() - a + 1);
                new = Some((Bytes::from_static(&STATIC[a..b]), STATIC[a..b].to_vec()));
            }
            Op::CopyFromSlice(v) => new = Some((Bytes::copy_from_slice(&v), v)),
            Op::FromOwner(v) => new = Some((Bytes::from_owner(v.clone()), v)),
            Op::FromBytesMut(v, adv) => {
                let mut b = BytesMut::from(&v[..]);
                let adv = adv as usize % (v.len() + 1);
                b.advance(adv);
                new = Some((b.freeze(), v[adv..].to_vec()));
            }
            Op::Slice(i, a, b) => {
                if let Some(i) = pick(&h, i) {
                    let (x, m) = &h[i];
                    let a = a as usize % (m.len() + 1);
                    let b = a + b as usize % (m.len() - a + 1);
                    new = Some((x.slice(a..b), m[a..b].to_vec()));
                }
            }
            Op::SliceRef(i, a, b) => {
                if let Some(i) = pick(&h, i) {
                    let (x, m) = &h[i];
                    let a = a as usize % (m.len() + 1);
                    let b = a + b as usize % (m.len() - a + 1);
                    // The subset is a view into `x` itself, the documented precondition.
                    let s = x.slice_ref(&x[a..b]);
                    new = Some((s, m[a..b].to_vec()));
                }
            }
            Op::SplitOff(i, at) => {
                if let Some(i) = pick(&h, i) {
                    let (x, m) = &mut h[i];
                    let at = at as usize % (m.len() + 1);
                    let t = x.split_off(at);
                    let mt = m.split_off(at);
                    new = Some((t, mt));
                }
            }
            Op::SplitTo(i, at) => {
                if let Some(i) = pick(&h, i) {
                    let (x, m) = &mut h[i];
                    let at = at as usize % (m.len() + 1);
                    let t = x.split_to(at);
                    let mt: Vec<u8> = m.drain(..at).collect();
                    new = Some((t, mt));
                }
            }
            Op::Truncate(i, n) => {
                if let Some(i) = pick(&h, i) {
                    let (x, m) = &mut h[i];
                    x.truncate(n as usize);
                    m.truncate(n as usize);
                }
            }
            Op::Clone(i) => {
                if let Some(i) = pick(&h, i) {
                    let (x, m) = &h[i];
                    new = Some((x.clone(), m.clone()));
                }
            }
            Op::Advance(i, n) => {
                if let Some(i) = pick(&h, i) {
                    let (x, m) = &mut h[i];
                    let n = n as usize % (m.len() + 1);
                    x.advance(n);
                    m.drain(..n);
                }
            }
            Op::TryIntoMut(i) => {
                if let Some(i) = pick(&h, i) {
                    let (x, m) = h.remove(i);
                    match x.try_into_mut() {
                        Ok(b) => {
                            assert_eq!(&b[..], &m[..]);
                            new = Some((b.freeze(), m));
                        }
                        Err(x) => new = Some((x, m)),
                    }
                }
            }
            Op::IntoVec(i) => {
                if let Some(i) = pick(&h, i) {
                    let (x, m) = h.remove(i);
                    let v: Vec<u8> = x.into();
                    assert_eq!(v, m);
                    new = Some((Bytes::from(v), m));
                }
            }
            Op::IntoBytesMut(i) => {
                if let Some(i) = pick(&h, i) {
                    let (x, m) = h.remove(i);
                    let mut b = BytesMut::from(x);
                    assert_eq!(&b[..], &m[..]);
                    b.extend_from_slice(b"!");
                    let mut m2 = m;
                    m2.push(b'!');
                    new = Some((b.freeze(), m2));
                }
            }
            Op::Drop(i) => {
                if let Some(i) = pick(&h, i) {
                    h.remove(i);
                }
            }
        }
        if let Some(n) = new {
            if h.len() >= MAX_HANDLES {
                h.remove(0);
            }
            h.push(n);
        }
        for (x, m) in &h {
            assert_eq!(x.len(), m.len());
            assert_eq!(&x[..], &m[..]);
        }
    }
});
