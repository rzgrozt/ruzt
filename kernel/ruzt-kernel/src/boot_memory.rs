//! Architecture-neutral, allocation-free firmware RAM normalization and
//! early frame placement. This is not a global heap or a reclamation API.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Region {
    pub start: u64,
    pub end: u64,
}

impl Region {
    const EMPTY: Self = Self { start: 0, end: 0 };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MapError {
    InvalidGeometry,
    Capacity,
}

/// Sorted, disjoint, coalesced free byte ranges. Usable input is aligned
/// inward; reserved input is aligned outward and always takes precedence.
/// Construction publishes nothing on malformed input or capacity overflow.
pub(crate) struct BootFrameRanges<const CAPACITY: usize> {
    entries: [Region; CAPACITY],
    len: usize,
    page_bytes: u64,
}

impl<const CAPACITY: usize> BootFrameRanges<CAPACITY> {
    pub(crate) fn from_firmware(
        usable: &[Region],
        reserved: &[&[Region]],
        page_bytes: u64,
    ) -> Result<Self, MapError> {
        if !page_bytes.is_power_of_two() {
            return Err(MapError::InvalidGeometry);
        }
        let mut map = Self {
            entries: [Region::EMPTY; CAPACITY],
            len: 0,
            page_bytes,
        };
        // The firmware tables are bounded. Walk their distinct aligned
        // endpoints rather than allocating sorting scratch or accumulating
        // transient intervals that may all be removed by reservations.
        let claims = || {
            usable
                .iter()
                .copied()
                .map(|region| (region, true))
                .chain(
                    reserved
                        .iter()
                        .copied()
                        .flatten()
                        .copied()
                        .map(|region| (region, false)),
                )
                .map(|(region, usable)| {
                    align_claim(region, usable, page_bytes)
                        .map(|region| region.map(|region| (region, usable)))
                })
        };
        let mut first = None;
        for claim in claims() {
            if let Some((region, _)) = claim? {
                first = Some(first.map_or(region.start, |prev: u64| prev.min(region.start)));
            }
        }
        let Some(mut at) = first else {
            return Ok(map);
        };
        loop {
            let mut next = None;
            let (mut ram, mut reserved) = (false, false);
            for claim in claims() {
                let Some((region, usable)) = claim? else {
                    continue;
                };
                for boundary in [region.start, region.end] {
                    if boundary > at {
                        next = Some(next.map_or(boundary, |prev: u64| prev.min(boundary)));
                    }
                }
                if region.start <= at && at < region.end {
                    if usable {
                        ram = true;
                    } else {
                        reserved = true;
                    }
                }
            }
            let Some(end) = next else { break };
            if ram && !reserved {
                map.push_usable(Region { start: at, end })?;
            }
            at = end;
        }
        Ok(map)
    }

    fn push_usable(&mut self, region: Region) -> Result<(), MapError> {
        if let Some(prev) = self.entries[..self.len].last_mut() {
            if prev.end == region.start {
                prev.end = region.end;
                return Ok(());
            }
            debug_assert!(prev.end < region.start);
        }
        *self.entries.get_mut(self.len).ok_or(MapError::Capacity)? = region;
        self.len += 1;
        Ok(())
    }

    /// First safe aligned fit (alignment in frames), or no mutation. If a
    /// free range would require one more ledger entry, an aligned range at
    /// its upper edge may still fit without dropping any unallocated pages.
    pub(crate) fn take(&mut self, pages: u64, alignment_pages: u64) -> Option<Region> {
        if pages == 0 || !alignment_pages.is_power_of_two() {
            return None;
        }
        let size = self.page_bytes.checked_mul(pages)?;
        let align = self.page_bytes.checked_mul(alignment_pages)?;
        for index in 0..self.len {
            let free = self.entries[index];
            let Some(mut start) = free.start.checked_next_multiple_of(align) else {
                continue;
            };
            let Some(mut end) = start.checked_add(size).filter(|&end| end <= free.end) else {
                continue;
            };
            if start > free.start && end < free.end && self.len == CAPACITY {
                let last = free.end - size;
                if !last.is_multiple_of(align) {
                    continue;
                }
                start = last;
                end = free.end;
            }
            if start == free.start && end == free.end {
                self.entries.copy_within(index + 1..self.len, index);
                self.len -= 1;
                self.entries[self.len] = Region::EMPTY;
            } else if start == free.start {
                self.entries[index].start = end;
            } else if end == free.end {
                self.entries[index].end = start;
            } else {
                self.entries.copy_within(index + 1..self.len, index + 2);
                self.entries[index].end = start;
                self.entries[index + 1] = Region {
                    start: end,
                    end: free.end,
                };
                self.len += 1;
            }
            return Some(Region { start, end });
        }
        None
    }
}

fn align_claim(region: Region, usable: bool, page: u64) -> Result<Option<Region>, MapError> {
    if region.start >= region.end {
        return Err(MapError::InvalidGeometry);
    }
    let floor = |address: u64| address & !(page - 1);
    if usable {
        let Some(start) = region.start.checked_next_multiple_of(page) else {
            // No complete frame at the end of this address space.
            return Ok(None);
        };
        let end = floor(region.end);
        Ok((start < end).then_some(Region { start, end }))
    } else {
        let start = floor(region.start);
        // A clipped bound can't be represented as an aligned exclusive end;
        // refuse the map rather than accidentally expose the final frame.
        let end = region
            .end
            .checked_next_multiple_of(page)
            .ok_or(MapError::InvalidGeometry)?;
        Ok(Some(Region { start, end }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: u64 = 4096;
    const fn region(start: u64, end: u64) -> Region {
        Region { start, end }
    }

    #[test]
    fn merges_overlapping_usable_and_conservatively_excludes_all_reserved_bytes() {
        let usable = [
            region(0x8001, 0xf001),
            region(0x1001, 0xb913),
            region(0x9000, 0xa001),
            region(0x15001, 0x15fff), // no whole frame
        ];
        let reserved = [
            region(0x4fff, 0x5001),
            region(0x7001, 0x8020),
            region(0x1fff, 0x2001),
            region(0x5fff, 0x6001),
            region(0x13000, 0x14000), // outside RAM
        ];
        let mut map = BootFrameRanges::<3>::from_firmware(&usable, &[&reserved], PAGE).unwrap();
        assert_eq!(
            &map.entries[..map.len],
            &[region(0x3000, 0x4000), region(0x9000, 0xf000)]
        );
        assert_eq!(map.take(2, 2), Some(region(0xa000, 0xc000)));
        assert_eq!(map.take(1, 1), Some(region(0x3000, 0x4000)));
        assert_eq!(map.take(1, 1), Some(region(0x9000, 0xa000)));
        assert_eq!(map.take(3, 1), Some(region(0xc000, 0xf000)));
        assert_eq!(map.take(1, 1), None);
    }

    #[test]
    fn exact_capacity_no_transient_overflow_and_no_partial_construction() {
        let usable = [region(0, 0x5000), region(0x6000, 0x7000)];
        let reserved = [region(0x1000, 0x4000), region(0x6000, 0x7000)];
        assert!(matches!(
            BootFrameRanges::<1>::from_firmware(&usable, &[&reserved], PAGE),
            Err(MapError::Capacity)
        ));
        let mut map = BootFrameRanges::<2>::from_firmware(&usable, &[&reserved], PAGE).unwrap();
        assert_eq!(map.take(1, 1), Some(region(0, 0x1000)));
        assert_eq!(map.take(1, 1), Some(region(0x4000, 0x5000)));
        assert_eq!(map.take(1, 1), None);
    }

    #[test]
    fn full_ledger_preserves_prefix_and_suffix_or_uses_aligned_upper_edge() {
        let mut map =
            BootFrameRanges::<1>::from_firmware(&[region(0x1000, 0x7000)], &[], PAGE).unwrap();
        assert_eq!(map.take(2, 2), None);
        assert_eq!(&map.entries[..map.len], &[region(0x1000, 0x7000)]);
        assert_eq!(map.take(1, 2), Some(region(0x6000, 0x7000)));
        assert_eq!(map.take(5, 1), Some(region(0x1000, 0x6000)));
        assert_eq!(map.take(1, 1), None);
    }

    #[test]
    fn rejects_invalid_geometry_and_size_overflow_without_mutation() {
        for (usable, excluded, page) in [
            (region(5, 4), region(1, 3), PAGE),
            (region(0, 1 << 16), region(3, 1), PAGE),
            (region(0, 1 << 16), region(u64::MAX - 1, u64::MAX), PAGE),
            (region(0, 1 << 16), region(1, 3), 3),
        ] {
            assert!(matches!(
                BootFrameRanges::<2>::from_firmware(&[usable], &[&[excluded]], page),
                Err(MapError::InvalidGeometry)
            ));
        }
        let mut map = BootFrameRanges::<1>::from_firmware(
            &[region(0x1000, 0x2000), region(u64::MAX - 1, u64::MAX)],
            &[],
            PAGE,
        )
        .unwrap();
        assert_eq!(map.take(0, 1), None);
        assert_eq!(map.take(1, 0), None);
        assert_eq!(map.take(1, 3), None);
        assert_eq!(map.take(1, 1 << 60), None);
        assert_eq!(map.take(u64::MAX, 1), None);
        assert_eq!(map.take(1, 1), Some(region(0x1000, 0x2000)));
    }
}
