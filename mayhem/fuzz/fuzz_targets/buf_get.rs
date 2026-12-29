#![no_main]
//! `Buf` getters over `&[u8]`, `Bytes`, `Chain` and `Take`, each checked against a manual decode.
use arbitrary::Arbitrary;
use bytes::{Buf, Bytes};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Op {
    U8, I8, U16, U16Le, U16Ne, I16, I16Le, U32, U32Le, I32, I32Le, U64, U64Le, I64, I64Le,
    U128, U128Le, I128, I128Le, F32, F32Le, F64, F64Le,
    Int(u8), IntLe(u8), Uint(u8), UintLe(u8),
    CopyToSlice(u8), CopyToBytes(u8), Advance(u8),
}

#[derive(Arbitrary, Debug)]
struct Input {
    data: Vec<u8>,
    split: u16,
    take: u16,
    ops: Vec<Op>,
}

macro_rules! chk {
    ($b:ident, $d:ident, $p:ident, $get:ident, $ty:ty, $from:ident) => {{
        const N: usize = core::mem::size_of::<$ty>();
        if $b.remaining() >= N {
            let v = $b.$get();
            let e = <$ty>::$from(<[u8; N]>::try_from(&$d[$p..$p + N]).unwrap());
            assert_eq!(v, e);
            $p += N;
        }
    }};
}

macro_rules! chkf {
    ($b:ident, $d:ident, $p:ident, $get:ident, $ty:ty, $from:ident) => {{
        const N: usize = core::mem::size_of::<$ty>();
        if $b.remaining() >= N {
            let v = $b.$get();
            let e = <$ty>::$from(<[u8; N]>::try_from(&$d[$p..$p + N]).unwrap());
            assert_eq!(v.to_bits(), e.to_bits());
            $p += N;
        }
    }};
}

fn be(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |a, &b| (a << 8) | b as u64)
}
fn le(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0u64, |a, &b| (a << 8) | b as u64)
}
fn sext(v: u64, n: usize) -> i64 {
    let sh = 64 - 8 * n as u32;
    ((v << sh) as i64) >> sh
}

fn run<B: Buf>(mut b: B, d: &[u8], ops: &[Op]) {
    let mut p = 0usize;
    assert_eq!(b.remaining(), d.len());
    for op in ops {
        match op {
            Op::U8 => chk!(b, d, p, get_u8, u8, from_be_bytes),
            Op::I8 => chk!(b, d, p, get_i8, i8, from_be_bytes),
            Op::U16 => chk!(b, d, p, get_u16, u16, from_be_bytes),
            Op::U16Le => chk!(b, d, p, get_u16_le, u16, from_le_bytes),
            Op::U16Ne => chk!(b, d, p, get_u16_ne, u16, from_ne_bytes),
            Op::I16 => chk!(b, d, p, get_i16, i16, from_be_bytes),
            Op::I16Le => chk!(b, d, p, get_i16_le, i16, from_le_bytes),
            Op::U32 => chk!(b, d, p, get_u32, u32, from_be_bytes),
            Op::U32Le => chk!(b, d, p, get_u32_le, u32, from_le_bytes),
            Op::I32 => chk!(b, d, p, get_i32, i32, from_be_bytes),
            Op::I32Le => chk!(b, d, p, get_i32_le, i32, from_le_bytes),
            Op::U64 => chk!(b, d, p, get_u64, u64, from_be_bytes),
            Op::U64Le => chk!(b, d, p, get_u64_le, u64, from_le_bytes),
            Op::I64 => chk!(b, d, p, get_i64, i64, from_be_bytes),
            Op::I64Le => chk!(b, d, p, get_i64_le, i64, from_le_bytes),
            Op::U128 => chk!(b, d, p, get_u128, u128, from_be_bytes),
            Op::U128Le => chk!(b, d, p, get_u128_le, u128, from_le_bytes),
            Op::I128 => chk!(b, d, p, get_i128, i128, from_be_bytes),
            Op::I128Le => chk!(b, d, p, get_i128_le, i128, from_le_bytes),
            Op::F32 => chkf!(b, d, p, get_f32, f32, from_be_bytes),
            Op::F32Le => chkf!(b, d, p, get_f32_le, f32, from_le_bytes),
            Op::F64 => chkf!(b, d, p, get_f64, f64, from_be_bytes),
            Op::F64Le => chkf!(b, d, p, get_f64_le, f64, from_le_bytes),
            Op::Int(n) | Op::IntLe(n) | Op::Uint(n) | Op::UintLe(n) => {
                // nbytes must be 1..=8 (documented); remaining() must cover it.
                let n = 1 + (*n as usize % 8);
                if b.remaining() < n {
                    continue;
                }
                let s = &d[p..p + n];
                match op {
                    Op::Int(_) => assert_eq!(b.get_int(n), sext(be(s), n)),
                    Op::IntLe(_) => assert_eq!(b.get_int_le(n), sext(le(s), n)),
                    Op::Uint(_) => assert_eq!(b.get_uint(n), be(s)),
                    _ => assert_eq!(b.get_uint_le(n), le(s)),
                }
                p += n;
            }
            Op::CopyToSlice(n) => {
                let n = *n as usize;
                if b.remaining() >= n {
                    let mut out = vec![0u8; n];
                    b.copy_to_slice(&mut out);
                    assert_eq!(&out[..], &d[p..p + n]);
                    p += n;
                }
            }
            Op::CopyToBytes(n) => {
                let n = *n as usize;
                if b.remaining() >= n {
                    let out = b.copy_to_bytes(n);
                    assert_eq!(&out[..], &d[p..p + n]);
                    p += n;
                }
            }
            Op::Advance(n) => {
                let n = *n as usize;
                if b.remaining() >= n {
                    b.advance(n);
                    p += n;
                }
            }
        }
        assert_eq!(b.remaining(), d.len() - p);
        assert_eq!(b.has_remaining(), p < d.len());
        // chunk() must be a non-empty (while data remains) prefix of the model remainder.
        let c = b.chunk();
        assert!(d[p..].starts_with(c));
        assert_eq!(c.is_empty(), p == d.len());
        let mut iov = [std::io::IoSlice::new(&[]); 4];
        let n = b.chunks_vectored(&mut iov);
        let mut q = p;
        for s in &iov[..n] {
            assert!(d[q..].starts_with(s));
            q += s.len();
        }
    }
}

fuzz_target!(|i: Input| {
    let d = &i.data[..];
    run(d, d, &i.ops);
    run(Bytes::copy_from_slice(d), d, &i.ops);
    let at = i.split as usize % (d.len() + 1);
    run(d[..at].chain(&d[at..]), d, &i.ops);
    run(Bytes::copy_from_slice(&d[..at]).chain(Bytes::copy_from_slice(&d[at..])), d, &i.ops);
    // Take limits the view to the first `lim` bytes.
    let lim = i.take as usize % (d.len() + 1);
    run(d.take(lim), &d[..lim], &i.ops);
});
