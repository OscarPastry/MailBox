//! Big-endian reader/writer. Every variable-length field is a `u32` length
//! prefix followed by bytes, and the caller always supplies the maximum.

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    #[error("input truncated")]
    Truncated,
    #[error("field too long ({len} > {max})")]
    TooLong { len: usize, max: usize },
    #[error("trailing bytes after packet")]
    TrailingBytes,
    #[error("unsupported protocol version {0}")]
    BadVersion(u8),
    #[error("unknown packet tag {0}")]
    BadTag(u8),
    #[error("invalid UTF-8")]
    BadUtf8,
}

/// Cursor over untrusted bytes. The lifetime `'a` ties every returned slice to
/// the input buffer, so parsing never copies unless the caller asks for it.
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let (head, rest) = self.buf.split_at_checked(n).ok_or(CodecError::Truncated)?;
        self.buf = rest;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        // `take(N)` returned exactly N bytes, so the conversion cannot fail.
        self.take(N)?.try_into().map_err(|_| CodecError::Truncated)
    }

    /// A `u32`-length-prefixed byte string of at most `max` bytes. The length is
    /// checked against `max` before anything is allocated.
    pub fn var_bytes(&mut self, max: usize) -> Result<&'a [u8], CodecError> {
        let len = usize::try_from(self.u32()?).map_err(|_| CodecError::Truncated)?;
        if len > max {
            return Err(CodecError::TooLong { len, max });
        }
        self.take(len)
    }

    pub fn var_str(&mut self, max: usize) -> Result<&'a str, CodecError> {
        std::str::from_utf8(self.var_bytes(max)?).map_err(|_| CodecError::BadUtf8)
    }

    /// Fails unless the whole input was consumed.
    pub fn finish(self) -> Result<(), CodecError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }
}

#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn with_capacity(n: usize) -> Self {
        Self {
            buf: Vec::with_capacity(n),
        }
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn raw(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }

    pub fn var_bytes(&mut self, v: &[u8], max: usize) -> Result<(), CodecError> {
        let too_long = CodecError::TooLong { len: v.len(), max };
        if v.len() > max {
            return Err(too_long);
        }
        self.u32(u32::try_from(v.len()).map_err(|_| too_long)?);
        self.raw(v);
        Ok(())
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_is_checked_before_reading() {
        // Claims 4 GiB of data; must fail on the max, not try to allocate.
        let mut r = Reader::new(&[0xff, 0xff, 0xff, 0xff]);
        assert_eq!(
            r.var_bytes(10),
            Err(CodecError::TooLong {
                len: 0xffff_ffff,
                max: 10
            })
        );
    }

    #[test]
    fn truncated_and_trailing() {
        assert_eq!(Reader::new(&[1, 2]).u32(), Err(CodecError::Truncated));
        let mut r = Reader::new(&[0, 0, 0, 2, 9]);
        assert_eq!(r.var_bytes(10), Err(CodecError::Truncated));
        let mut r = Reader::new(&[7, 8]);
        r.u8().unwrap();
        assert_eq!(r.finish(), Err(CodecError::TrailingBytes));
    }

    #[test]
    fn writer_rejects_oversize() {
        let mut w = Writer::default();
        assert!(w.var_bytes(&[0; 11], 10).is_err());
        assert!(w.into_bytes().is_empty());
    }
}
