
use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr::copy_nonoverlapping;

struct Memory;

const LARGE: usize = 1 << 20;

unsafe impl GlobalAlloc for Memory {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        unsafe { System.dealloc(block, layout) }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if layout.size().max(size) <= LARGE {
            return unsafe { System.realloc(block, layout, size) };
        }
        unsafe {
            let new = System.alloc(Layout::from_size_align_unchecked(size, layout.align()));
            if !new.is_null() {
                copy_nonoverlapping(block, new, layout.size().min(size));
                System.dealloc(block, layout);
            }
            new
        }
    }
}

#[global_allocator]
static MEMORY: Memory = Memory;

#[cfg(test)]
mod tests {
    #[test]
    fn a_block_keeps_what_it_holds() {
        let mut bytes: Vec<u32> = Vec::new();
        for number in 0..1_500_000_u32 {
            bytes.push(number);
        }
        for left in [1_200_000_usize, 300_000, 200_000, 7] {
            bytes.truncate(left);
            bytes.shrink_to_fit();
            assert!(bytes.iter().copied().eq(0..u32::try_from(left).unwrap()));
        }
        bytes.reserve_exact(2_000_000);
        assert!(bytes.iter().copied().eq(0..7));
    }
}
