//! Allocation-free, architecture-independent early RAM carving. It does
//! not reclaim pages; a later allocator can use the retained ownership map.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Region {
    pub start: u64,
    pub end: u64,
}

impl Region {
    pub fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

pub(crate) struct EarlyPages<'a> {
    cursor: u64,
    end: u64,
    excluded: &'a [Region],
}

impl<'a> EarlyPages<'a> {
    pub fn new(ram: Region, excluded: &'a [Region]) -> Option<Self> {
        if ram.start >= ram.end || excluded.iter().any(|r| r.start >= r.end) {
            return None;
        }
        Some(Self {
            cursor: ram.start,
            end: ram.end,
            excluded,
        })
    }

    pub fn allocate(&mut self, pages: u64, page_size: u64) -> Option<Region> {
        if pages == 0 || !page_size.is_power_of_two() {
            return None;
        }
        let size = pages.checked_mul(page_size)?;
        let mut from = self.cursor;
        loop {
            let start = from.checked_next_multiple_of(page_size)?;
            let end = start.checked_add(size)?;
            if end > self.end {
                return None;
            }
            let candidate = Region { start, end };
            if let Some(last) = self
                .excluded
                .iter()
                .filter(|&&r| candidate.overlaps(r))
                .map(|r| r.end)
                .max()
            {
                from = last;
            } else {
                self.cursor = end;
                return Some(candidate);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_unsorted_overlapping_unaligned_reservations() {
        let ram = Region {
            start: 0x1001,
            end: 0xc000,
        };
        let excluded = [
            Region {
                start: 0x7001,
                end: 0x8001,
            },
            Region {
                start: 0x2000,
                end: 0x4001,
            },
            Region {
                start: 0x3000,
                end: 0x6001,
            },
        ];
        let mut allocator = EarlyPages::new(ram, &excluded).unwrap();
        assert_eq!(
            allocator.allocate(2, 4096),
            Some(Region {
                start: 0x9000,
                end: 0xb000
            })
        );
        assert_eq!(allocator.allocate(2, 4096), None);
        assert_eq!(
            allocator.allocate(1, 4096),
            Some(Region {
                start: 0xb000,
                end: 0xc000
            })
        );
        assert_eq!(allocator.allocate(1, 4096), None);
    }

    #[test]
    fn rejects_bad_geometry_and_arithmetic_overflow() {
        let mut allocator = EarlyPages::new(
            Region {
                start: u64::MAX - 63,
                end: u64::MAX,
            },
            &[],
        )
        .unwrap();
        assert_eq!(allocator.allocate(0, 4096), None);
        assert_eq!(allocator.allocate(1, 3), None);
        assert_eq!(allocator.allocate(u64::MAX, 4096), None);
        assert_eq!(allocator.allocate(1, 4096), None);
        assert!(EarlyPages::new(Region { start: 5, end: 4 }, &[]).is_none());
    }
}
