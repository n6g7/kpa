//! What an image a database stores has to be for kpa to name it or send it:
//! a PNG, JPEG or GIF, small in bytes and in pixels. Entries can be written
//! by other people, so anything else, SVG (markup) included, is refused.
//! Pure: bytes in, a verdict out.

/// The most bytes an icon may be.
pub(super) const MAX_BYTES: usize = 64 * 1024;
/// The most pixels an icon may be across, either way.
pub(super) const MAX_SIDE: u32 = 256;

/// The most steps the walk to a JPEG's frame header may take: each segment
/// hopped over and each `0xFF` fill byte skipped counts as one. A real icon
/// has a handful of segments before its frame header; the cap keeps the cost
/// per image small, however the 64 KiB are filled.
const MAX_JPEG_STEPS: usize = 256;

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

/// The media type of `bytes`, if they are an image kpa serves: a PNG, JPEG
/// or GIF by its magic bytes, within [`MAX_BYTES`] and with neither side
/// over [`MAX_SIDE`] or zero. `None` for anything else, including an image
/// whose header is cut short.
pub(super) fn mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let (mime, size) = if bytes.starts_with(PNG) {
        ("image/png", png_size(bytes))
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        ("image/gif", gif_size(bytes))
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        ("image/jpeg", jpeg_size(bytes))
    } else {
        return None;
    };
    let (width, height) = size?;
    let fits = |side: u32| (1..=MAX_SIDE).contains(&side);
    (fits(width) && fits(height)).then_some(mime)
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn be16(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from(u16::from_be_bytes(
        bytes.get(at..at + 2)?.try_into().ok()?,
    )))
}

/// Width and height from the IHDR chunk, which has to come first.
fn png_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.get(12..16)? != b"IHDR" {
        return None;
    }
    Some((be32(bytes, 16)?, be32(bytes, 20)?))
}

/// Width and height of the logical screen, little-endian after the header.
fn gif_size(bytes: &[u8]) -> Option<(u32, u32)> {
    let le16 = |at: usize| -> Option<u32> {
        Some(u32::from(u16::from_le_bytes(
            bytes.get(at..at + 2)?.try_into().ok()?,
        )))
    };
    Some((le16(6)?, le16(8)?))
}

/// Width and height from the first start-of-frame segment, found by hopping
/// over the segments before it. The walk takes at most [`MAX_JPEG_STEPS`]
/// steps, fill bytes and segments together; a JPEG whose frame header lies
/// further in is refused.
fn jpeg_size(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut at = 2;
    let mut steps = 0;
    loop {
        if *bytes.get(at)? != 0xFF {
            return None;
        }
        // Any number of 0xFF fill bytes may come before a marker.
        while *bytes.get(at + 1)? == 0xFF {
            at += 1;
            steps += 1;
            if steps > MAX_JPEG_STEPS {
                return None;
            }
        }
        steps += 1;
        if steps > MAX_JPEG_STEPS {
            return None;
        }
        let marker = *bytes.get(at + 1)?;
        match marker {
            // Start of frame, but not the tables DHT, JPG and DAC that sit
            // among the same numbers.
            0xC0..=0xCF if !matches!(marker, 0xC4 | 0xC8 | 0xCC) => {
                return Some((be16(bytes, at + 7)?, be16(bytes, at + 5)?));
            }
            // Start of scan, end of image: no frame header came first.
            0xDA | 0xD9 => return None,
            // Markers with no length.
            0x01 | 0xD0..=0xD8 => at += 2,
            _ => at += 2 + usize::try_from(be16(bytes, at + 2)?).ok()?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PNG header claiming `width` by `height`, and nothing else.
    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = PNG.to_vec();
        bytes.extend_from_slice(&13u32.to_be_bytes());
        bytes.extend_from_slice(b"IHDR");
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes
    }

    fn gif(width: u16, height: u16) -> Vec<u8> {
        let mut bytes = b"GIF89a".to_vec();
        bytes.extend_from_slice(&width.to_le_bytes());
        bytes.extend_from_slice(&height.to_le_bytes());
        bytes
    }

    /// A JPEG with a comment segment, then a baseline frame header.
    fn jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xD8, 0xFF, 0xFE, 0x00, 0x05, b'h', b'i', b'!'];
        bytes.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]);
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes
    }

    /// A JPEG whose frame header comes after `filler`, which a walk has to
    /// get through first.
    fn jpeg_after(filler: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xD8];
        bytes.extend_from_slice(filler);
        bytes.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08, 0, 16, 0, 16]);
        bytes
    }

    #[test]
    fn a_jpeg_walk_takes_a_bounded_number_of_steps_whatever_fills_the_image() {
        // One step each: a restart marker, an empty segment, a fill byte.
        let shapes: [(&str, &[u8]); 3] = [
            ("rst", &[0xFF, 0xD0]),
            ("seg", &[0xFF, 0xE0, 0x00, 0x02]),
            ("fill", &[0xFF]),
        ];
        for (name, unit) in shapes {
            // The frame header is the step after `count - 1` of filler.
            let within = jpeg_after(&unit.repeat(MAX_JPEG_STEPS - 1));
            assert_eq!(mime(&within), Some("image/jpeg"), "{name} within the cap");
            let past = jpeg_after(&unit.repeat(MAX_JPEG_STEPS + 1));
            assert_eq!(mime(&past), None, "{name} past the cap");
            let far = jpeg_after(&unit.repeat(10_000));
            assert_eq!(mime(&far), None, "{name} far past the cap");
        }
    }

    #[test]
    fn png_jpeg_and_gif_are_accepted_with_their_media_type() {
        assert_eq!(mime(&png(16, 16)), Some("image/png"));
        assert_eq!(mime(&jpeg(16, 16)), Some("image/jpeg"));
        assert_eq!(mime(&gif(16, 16)), Some("image/gif"));
    }

    #[test]
    fn svg_and_garbage_are_refused() {
        assert_eq!(mime(b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>"), None);
        assert_eq!(mime(b"<?xml version=\"1.0\"?><svg/>"), None);
        assert_eq!(mime(b"not an image"), None);
        assert_eq!(mime(b""), None);
        // Magic bytes alone, with no header after them.
        assert_eq!(mime(PNG), None);
        assert_eq!(mime(b"GIF89a"), None);
        assert_eq!(mime(&[0xFF, 0xD8, 0xFF]), None);
    }

    #[test]
    fn an_image_over_the_byte_cap_is_refused() {
        let mut at_cap = png(16, 16);
        at_cap.resize(MAX_BYTES, 0);
        assert_eq!(mime(&at_cap), Some("image/png"));
        at_cap.push(0);
        assert_eq!(mime(&at_cap), None);
    }

    #[test]
    fn a_png_over_256_pixels_either_way_is_refused() {
        assert_eq!(mime(&png(256, 256)), Some("image/png"));
        assert_eq!(mime(&png(257, 16)), None);
        assert_eq!(mime(&png(16, 257)), None);
        assert_eq!(mime(&png(u32::MAX, u32::MAX)), None);
        assert_eq!(mime(&png(0, 16)), None);
    }

    #[test]
    fn a_png_with_a_truncated_header_is_refused() {
        let whole = png(16, 16);
        for length in 0..whole.len() {
            assert_eq!(mime(&whole[..length]), None, "cut at {length}");
        }
    }

    #[test]
    fn a_png_whose_first_chunk_is_not_ihdr_is_refused() {
        let mut bytes = png(16, 16);
        bytes[12..16].copy_from_slice(b"IDAT");
        assert_eq!(mime(&bytes), None);
    }

    #[test]
    fn a_gif_over_256_pixels_or_cut_short_is_refused() {
        assert_eq!(mime(&gif(256, 256)), Some("image/gif"));
        assert_eq!(mime(&gif(257, 16)), None);
        assert_eq!(mime(&gif(16, 257)), None);
        let whole = gif(16, 16);
        for length in 6..whole.len() {
            assert_eq!(mime(&whole[..length]), None, "cut at {length}");
        }
    }

    #[test]
    fn a_jpeg_over_256_pixels_or_without_a_frame_header_is_refused() {
        assert_eq!(mime(&jpeg(256, 256)), Some("image/jpeg"));
        assert_eq!(mime(&jpeg(257, 16)), None);
        assert_eq!(mime(&jpeg(16, 257)), None);
        let whole = jpeg(16, 16);
        for length in 3..whole.len() {
            assert_eq!(mime(&whole[..length]), None, "cut at {length}");
        }
        // A scan that starts before any frame header.
        assert_eq!(mime(&[0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x02]), None);
        // A segment whose length runs past the end.
        assert_eq!(mime(&[0xFF, 0xD8, 0xFF, 0xE0, 0xFF, 0xFF]), None);
    }
}
