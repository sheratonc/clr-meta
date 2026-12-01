//! Bounds-checked little-endian cursor over a byte slice, with the
//! compressed integer encodings of ECMA-335 II.23.2.

use crate::Result;

#[derive(Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn at(data: &'a [u8], pos: usize) -> Self {
        Self { data, pos }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        match self.pos.checked_add(n) {
            Some(end) if end <= self.data.len() => {
                let out = &self.data[self.pos..end];
                self.pos = end;
                Ok(out)
            }
            _ => bail!(
                "unexpected end of data at offset {:#x} (needed {n} more bytes)",
                self.pos
            ),
        }
    }

    pub fn skip(&mut self, n: usize) -> Result<()> {
        self.bytes(n).map(|_| ())
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    pub fn i8(&mut self) -> Result<i8> {
        Ok(self.u8()? as i8)
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// Reads a 2- or 4-byte table column.
    pub fn index(&mut self, size: u8) -> Result<u32> {
        match size {
            2 => self.u16().map(u32::from),
            _ => self.u32(),
        }
    }

    /// Reads an unsigned compressed integer (II.23.2) and returns it with
    /// the number of bytes it took.
    pub fn compressed_with_len(&mut self) -> Result<(u32, usize)> {
        let start = self.pos;
        let b0 = self.u8()?;
        let out = if b0 & 0x80 == 0 {
            (u32::from(b0), 1)
        } else if b0 & 0x40 == 0 {
            let b1 = self.u8()?;
            ((u32::from(b0 & 0x3f) << 8) | u32::from(b1), 2)
        } else if b0 & 0x20 == 0 {
            let rest = self.bytes(3)?;
            (
                (u32::from(b0 & 0x1f) << 24)
                    | (u32::from(rest[0]) << 16)
                    | (u32::from(rest[1]) << 8)
                    | u32::from(rest[2]),
                4,
            )
        } else {
            self.pos = start;
            bail!("invalid compressed integer at offset {start:#x}");
        };
        Ok(out)
    }

    pub fn compressed(&mut self) -> Result<u32> {
        self.compressed_with_len().map(|(v, _)| v)
    }

    /// Reads a signed compressed integer: the value is rotated so the sign
    /// sits in bit 0, then sign-extended from the width it was stored in.
    pub fn compressed_signed(&mut self) -> Result<i32> {
        let (raw, len) = self.compressed_with_len()?;
        let negative = raw & 1 != 0;
        let mut value = (raw >> 1) as i32;
        if negative {
            value |= match len {
                1 => 0xffff_ffc0_u32 as i32,
                2 => 0xffff_e000_u32 as i32,
                _ => 0xf000_0000_u32 as i32,
            };
        }
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let bytes = self.bytes(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(bytes);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_integers_from_the_spec() {
        // ECMA-335 II.23.2 examples.
        for (bytes, value) in [
            (&[0x03][..], 0x03),
            (&[0x7f][..], 0x7f),
            (&[0x80, 0x80][..], 0x80),
            (&[0xae, 0x57][..], 0x2e57),
            (&[0xbf, 0xff][..], 0x3fff),
            (&[0xc0, 0x00, 0x40, 0x00][..], 0x4000),
            (&[0xdf, 0xff, 0xff, 0xff][..], 0x1fff_ffff),
        ] {
            assert_eq!(
                Reader::new(bytes).compressed().unwrap(),
                value,
                "{bytes:x?}"
            );
        }
        assert!(Reader::new(&[0xe0, 0, 0, 0]).compressed().is_err());
        assert!(Reader::new(&[0x80]).compressed().is_err());
    }

    #[test]
    fn signed_compressed_integers_from_the_spec() {
        for (bytes, value) in [
            (&[0x06][..], 3),
            (&[0x7b][..], -3),
            (&[0x80, 0x80][..], 64),
            (&[0x01][..], -64),
            (&[0xc0, 0x00, 0x40, 0x00][..], 8192),
            (&[0x80, 0x01][..], -8192),
            (&[0xdf, 0xff, 0xff, 0xfe][..], 268_435_455),
            (&[0xc0, 0x00, 0x00, 0x01][..], -268_435_456),
        ] {
            assert_eq!(
                Reader::new(bytes).compressed_signed().unwrap(),
                value,
                "{bytes:x?}"
            );
        }
    }

    #[test]
    fn reads_past_the_end_fail() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert!(r.u32().is_err());
        assert_eq!(r.u16().unwrap(), 0x0201);
        assert!(r.u16().is_err());
        assert_eq!(r.u8().unwrap(), 3);
        assert!(r.is_empty());
    }
}
