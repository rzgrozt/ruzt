//! Bounded host reader for the P6 screenshots emitted by QEMU's monitor.

pub(super) struct Screenshot<'a> {
    width: usize,
    height: usize,
    pixels: &'a [u8],
}

impl<'a> Screenshot<'a> {
    pub(super) fn parse(image: &'a [u8]) -> Option<Self> {
        let mut parts = image.splitn(4, |&byte| byte == b'\n');
        if parts.next()? != b"P6" {
            return None;
        }
        let mut dimensions = std::str::from_utf8(parts.next()?).ok()?.split_whitespace();
        let width = dimensions.next()?.parse::<usize>().ok()?;
        let height = dimensions.next()?.parse::<usize>().ok()?;
        if dimensions.next().is_some() || parts.next()? != b"255" || width == 0 || height == 0 {
            return None;
        }
        let pixels = parts.next()?;
        (pixels.len() == width.checked_mul(height)?.checked_mul(3)?).then_some(Self {
            width,
            height,
            pixels,
        })
    }

    pub(super) fn dimensions(&self) -> (usize, usize) {
        (self.width, self.height)
    }

    pub(super) fn region_is(&self, x: usize, y: usize, w: usize, h: usize, color: [u8; 3]) -> bool {
        let (Some(right), Some(bottom)) = (x.checked_add(w), y.checked_add(h)) else {
            return false;
        };
        if w == 0 || h == 0 || right > self.width || bottom > self.height {
            return false;
        }
        (y..bottom).all(|row| {
            let offset = row * self.width * 3;
            self.pixels[offset + x * 3..offset + right * 3]
                .chunks_exact(3)
                .all(|pixel| pixel == color)
        })
    }
}

#[test]
fn screenshot_regions_check_every_pixel_and_reject_bad_bounds() {
    let sample = b"P6\n2 2\n255\n\x10\x20\x30\x10\x20\x30\x10\x20\x30\x90\x80\x70";
    let img = Screenshot::parse(sample).expect("complete P6 screenshot");
    assert_eq!(img.dimensions(), (2, 2));
    let first = [0x10, 0x20, 0x30];
    assert!(img.region_is(0, 0, 2, 1, first));
    assert!(!img.region_is(0, 0, 2, 2, first));
    assert!(img.region_is(1, 1, 1, 1, [0x90, 0x80, 0x70]));
    assert!(!img.region_is(1, 1, 2, 1, first));
    assert!(!img.region_is(usize::MAX, 0, 2, 1, first));
    assert!(!img.region_is(0, 0, 2, 0, first));
}

#[test]
fn screenshot_parser_requires_the_exact_complete_rgb_payload() {
    for image in [
        &b"P6\n0 1\n255\n"[..],
        &b"P6\n1 1\n255\nx"[..],
        &b"P6\n1 1\n255\nabcd"[..],
        &b"P6\n1 1 1\n255\nabc"[..],
        &b"P6\n1 1\n256\nabc"[..],
    ] {
        assert!(Screenshot::parse(image).is_none(), "{image:?}");
    }
    assert!(Screenshot::parse(b"P6\n1 1\n255\n\n\0\r").is_some());
}
