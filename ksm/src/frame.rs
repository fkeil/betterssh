//! One question on stdin and one answer on stdout: 8 letters, the length in 4 bytes with the lowest first, and so many bytes of JSON.

use std::io::{Read, Write};

pub const FRONT: &[u8; 8] = b"BSSHKSM1";
/// A key file of 64 KiB, as long as JSON can make it.
pub const MOST_QUESTION: usize = 512 * 1024;
pub const MOST_ANSWER: usize = 4 * 1024 * 1024;

/// `None`: this is no question of bssh.
pub fn read(from: &mut impl Read) -> Option<Vec<u8>> {
    let mut head = [0u8; 12];
    from.read_exact(&mut head).ok()?;
    let n = u32::from_le_bytes(head[8..].try_into().ok()?) as usize;
    if &head[..8] != FRONT || n > MOST_QUESTION {
        return None;
    }
    let mut all = vec![0u8; n];
    from.read_exact(&mut all).ok()?;
    Some(all)
}

pub fn write(to: &mut impl Write, answer: &[u8]) -> std::io::Result<()> {
    if answer.len() > MOST_ANSWER {
        return Err(std::io::ErrorKind::FileTooLarge.into());
    }
    let mut all = Vec::with_capacity(12 + answer.len());
    all.extend_from_slice(FRONT);
    all.extend_from_slice(&(answer.len() as u32).to_le_bytes());
    all.extend_from_slice(answer);
    to.write_all(&all)?;
    to.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_goes_in_comes_out() {
        let mut b = Vec::new();
        write(&mut b, b"{\"a\":1}").unwrap();
        assert_eq!(b, b"BSSHKSM1\x07\0\0\0{\"a\":1}");
        assert_eq!(read(&mut &b[..]).unwrap(), b"{\"a\":1}");
        // What comes behind it is nobody's business.
        b.extend_from_slice(b"more");
        assert_eq!(read(&mut &b[..]).unwrap(), b"{\"a\":1}");
    }

    #[test]
    fn anything_else_is_no_question() {
        let mut good = Vec::new();
        write(&mut good, b"{}").unwrap();
        for n in 0..good.len() {
            assert!(read(&mut &good[..n]).is_none(), "{n} bytes");
        }
        let mut other = good.clone();
        other[7] = b'2';
        assert!(read(&mut &other[..]).is_none());
        let mut long = good.clone();
        long[8..12].copy_from_slice(&(MOST_QUESTION as u32 + 1).to_le_bytes());
        long.resize(MOST_QUESTION + 100, b' ');
        assert!(read(&mut &long[..]).is_none());
        long[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(read(&mut &long[..]).is_none());
        assert!(write(&mut Vec::new(), &vec![b' '; MOST_ANSWER + 1]).is_err());
    }
}
