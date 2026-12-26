
const BLOCK: usize = 512;

pub struct File<'a> {
    pub name: String,
    pub content: &'a [u8],
}

pub struct Files<'a> {
    rest: &'a [u8],
    is_broken: bool,
}

impl<'a> Files<'a> {
    pub fn new(archive: &'a [u8]) -> Self {
        Files { rest: archive, is_broken: false }
    }

    pub fn is_broken(&self) -> bool {
        self.is_broken
    }

    fn entry(&mut self) -> Option<(File<'a>, bool)> {
        let (header, after) = self.rest.split_at_checked(BLOCK)?;
        let size = octal(header.get(124..136)?)?;
        let padded = size.checked_next_multiple_of(BLOCK)?;
        let content = after.get(..size)?;
        self.rest = after.get(padded..)?;
        let (name, folder) = (text(header.get(..100)?), text(header.get(345..500)?));
        let is_file = matches!(header.get(156), Some(b'0' | 0));
        Some((File { name: if folder.is_empty() { name } else { format!("{folder}/{name}") }, content }, is_file))
    }
}

impl<'a> Iterator for Files<'a> {
    type Item = File<'a>;

    fn next(&mut self) -> Option<File<'a>> {
        loop {
            if self.rest.get(..BLOCK).is_some_and(|block| block.iter().all(|b| *b == 0)) {
                return None;
            }
            let Some((file, is_file)) = self.entry() else {
                self.is_broken = true;
                return None;
            };
            if is_file {
                return Some(file);
            }
        }
    }
}

fn text(field: &[u8]) -> String {
    String::from_utf8_lossy(field.split(|b| *b == 0).next().unwrap_or_default()).into_owned()
}

fn octal(field: &[u8]) -> Option<usize> {
    let digits = std::str::from_utf8(field).ok()?.trim_matches(['\0', ' ']);
    usize::from_str_radix(digits, 8).ok()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn archive(files: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, content) in files {
            let mut header = vec![0u8; BLOCK];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[124..135].copy_from_slice(format!("{:011o}", content.len()).as_bytes());
            header[156] = b'0';
            out.extend(header);
            out.extend(content.as_bytes());
            out.resize(out.len().next_multiple_of(BLOCK), 0);
        }
        out.extend([0; BLOCK * 2]);
        out
    }

    #[test]
    fn reads_each_file() {
        let bytes = archive(&[("a/one.json", "1"), ("a/two.json", &"2".repeat(600))]);
        let mut files = Files::new(&bytes);
        let found: Vec<_> = files.by_ref().map(|f| (f.name, f.content.len())).collect();
        assert_eq!(found, [("a/one.json".to_owned(), 1), ("a/two.json".to_owned(), 600)]);
        assert!(!files.is_broken());
    }

    #[test]
    fn notices_a_cut_archive() {
        let bytes = archive(&[("a/one.json", "1"), ("a/two.json", &"2".repeat(600))]);
        for end in [0, 100, 1024 + 512 + 10, bytes.len() - 1024] {
            let mut files = Files::new(&bytes[..end]);
            files.by_ref().for_each(drop);
            assert!(files.is_broken(), "{end}");
        }
        let mut wrong = bytes;
        wrong[124] = b'9';
        let mut files = Files::new(&wrong);
        assert!(files.next().is_none() && files.is_broken());
    }
}
