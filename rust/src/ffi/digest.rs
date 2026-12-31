
use std::ffi::c_void;

const LENGTH: usize = 32;

#[repr(C)]
struct Context {
    count: [u32; 2],
    hash: [u32; 8],
    buffer: [u32; 16],
}

extern "C" {
    fn CC_SHA256_Init(context: *mut Context) -> i32;
    fn CC_SHA256_Update(context: *mut Context, data: *const c_void, length: u32) -> i32;
    fn CC_SHA256_Final(out: *mut u8, context: *mut Context) -> i32;
}

pub struct Digest(Context);

impl Default for Digest {
    fn default() -> Self {
        let mut context = Context { count: [0; 2], hash: [0; 8], buffer: [0; 16] };
        unsafe { CC_SHA256_Init(&raw mut context) };
        Self(context)
    }
}

impl Digest {
    pub fn add(&mut self, bytes: &[u8]) {
        for part in bytes.chunks(1 << 30) {
            unsafe { CC_SHA256_Update(&raw mut self.0, part.as_ptr().cast(), u32::try_from(part.len()).unwrap_or(0)) };
        }
    }

    pub fn hex(mut self) -> String {
        let mut out = [0u8; LENGTH];
        unsafe { CC_SHA256_Final(out.as_mut_ptr(), &raw mut self.0) };
        out.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_digests() {
        let of = |parts: &[&[u8]]| {
            let mut digest = Digest::default();
            parts.iter().for_each(|part| digest.add(part));
            digest.hex()
        };
        assert_eq!(of(&[]), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(of(&[b"a", b"", b"bc"]), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(of(&[&[b'a'; 1_000_000]]), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }
}
