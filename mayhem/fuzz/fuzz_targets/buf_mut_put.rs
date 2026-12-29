#![no_main]
//! `BufMut` putters over `Vec<u8>`, `BytesMut`, `&mut [u8]`, `Limit` and `chain_mut`,
//! checked against a model built by hand, then read back through `Buf`.
use arbitrary::Arbitrary;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Op {
    U8(u8), I8(i8), U16(u16), U16Le(u16), I16(i16), U32(u32), U32Le(u32), I32(i32), U64(u64),
    U64Le(u64), I64(i64), U128(u128), U128Le(u128), I128(i128), F32(f32), F64Le(f64),
    Int(i64, u8), IntLe(i64, u8), Uint(u64, u8), UintLe(u64, u8),
    Slice(Vec<u8>), Bytes(u8, u8), Put(Vec<u8>), PutBytes(Bytes_),
}
#[derive(Arbitrary, Debug)]
struct Bytes_ {
    val: u8,
    cnt: u16,
}

#[derive(Arbitrary, Debug)]
struct Input {
    ops: Vec<Op>,
    cap: u16,
    limit: u16,
    split: u16,
}

/// Apply `ops` to `b`, skipping ops that don't fit in `remaining_mut()` (the documented
/// panic condition), and return the model of what was written.
fn run<B: BufMut>(b: &mut B, ops: &[Op]) -> Vec<u8> {
    let mut m = Vec::new();
    macro_rules! w {
        ($put:ident, $v:expr, $bytes:expr) => {{
            let bytes = $bytes;
            if b.remaining_mut() >= bytes.len() {
                b.$put($v);
                m.extend_from_slice(&bytes);
            }
        }};
    }
    macro_rules! w2 {
        ($put:ident, $v:expr, $n:expr, $bytes:expr) => {{
            let bytes = $bytes;
            if b.remaining_mut() >= bytes.len() {
                b.$put($v, $n);
                m.extend_from_slice(&bytes);
            }
        }};
    }
    for op in ops {
        match op {
            Op::U8(v) => w!(put_u8, *v, v.to_be_bytes()),
            Op::I8(v) => w!(put_i8, *v, v.to_be_bytes()),
            Op::U16(v) => w!(put_u16, *v, v.to_be_bytes()),
            Op::U16Le(v) => w!(put_u16_le, *v, v.to_le_bytes()),
            Op::I16(v) => w!(put_i16, *v, v.to_be_bytes()),
            Op::U32(v) => w!(put_u32, *v, v.to_be_bytes()),
            Op::U32Le(v) => w!(put_u32_le, *v, v.to_le_bytes()),
            Op::I32(v) => w!(put_i32, *v, v.to_be_bytes()),
            Op::U64(v) => w!(put_u64, *v, v.to_be_bytes()),
            Op::U64Le(v) => w!(put_u64_le, *v, v.to_le_bytes()),
            Op::I64(v) => w!(put_i64, *v, v.to_be_bytes()),
            Op::U128(v) => w!(put_u128, *v, v.to_be_bytes()),
            Op::U128Le(v) => w!(put_u128_le, *v, v.to_le_bytes()),
            Op::I128(v) => w!(put_i128, *v, v.to_be_bytes()),
            Op::F32(v) => w!(put_f32, *v, v.to_be_bytes()),
            Op::F64Le(v) => w!(put_f64_le, *v, v.to_le_bytes()),
            // nbytes must be 1..=8 (documented); the low nbytes of the value are written.
            Op::Int(v, n) => {
                let n = 1 + *n as usize % 8;
                w2!(put_int, *v, n, v.to_be_bytes()[8 - n..].to_vec())
            }
            Op::IntLe(v, n) => {
                let n = 1 + *n as usize % 8;
                w2!(put_int_le, *v, n, v.to_le_bytes()[..n].to_vec())
            }
            Op::Uint(v, n) => {
                let n = 1 + *n as usize % 8;
                w2!(put_uint, *v, n, v.to_be_bytes()[8 - n..].to_vec())
            }
            Op::UintLe(v, n) => {
                let n = 1 + *n as usize % 8;
                w2!(put_uint_le, *v, n, v.to_le_bytes()[..n].to_vec())
            }
            Op::Slice(s) => w!(put_slice, s, s.clone()),
            Op::Put(s) => w!(put, &s[..], s.clone()),
            Op::Bytes(v, c) => {
                let s = vec![*v; *c as usize];
                w!(put, Bytes::from(s.clone()), s.clone())
            }
            Op::PutBytes(p) => w2!(put_bytes, p.val, p.cnt as usize, vec![p.val; p.cnt as usize]),
        }
    }
    m
}

fuzz_target!(|i: Input| {
    // Growable sinks: nothing is skipped.
    let mut v = Vec::with_capacity(i.cap as usize);
    let m = run(&mut v, &i.ops);
    assert_eq!(v, m);

    let mut bm = BytesMut::with_capacity(i.cap as usize);
    let m = run(&mut bm, &i.ops);
    assert_eq!(&bm[..], &m[..]);
    let mut rd = bm.freeze();
    for &x in &m {
        assert_eq!(rd.get_u8(), x);
    }
    assert!(!rd.has_remaining());

    // Fixed slice: the written prefix is the model.
    let mut backing = vec![0u8; i.cap as usize];
    let mut s = &mut backing[..];
    let m = run(&mut s, &i.ops);
    let left = s.remaining_mut();
    assert_eq!(&backing[..backing.len() - left], &m[..]);

    // Limit over a growable buffer.
    let lim = i.limit as usize;
    let mut lv = Vec::new();
    let mut l = (&mut lv).limit(lim);
    let m = run(&mut l, &i.ops);
    assert!(m.len() <= lim);
    assert_eq!(lv, m);

    // Chain of two fixed slices.
    let total = i.cap as usize;
    let at = i.split as usize % (total + 1);
    let mut a = vec![0u8; at];
    let mut b = vec![0u8; total - at];
    let mut ch = (&mut a[..]).chain_mut(&mut b[..]);
    let m = run(&mut ch, &i.ops);
    let left = ch.remaining_mut();
    assert_eq!(left, total - m.len());
    let mut joined = a;
    joined.extend_from_slice(&b);
    assert_eq!(&joined[..m.len()], &m[..]);
});
