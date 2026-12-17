
pub mod dna;
pub mod patterns;
pub mod rates;

fn is_before(a: f64, b: f64) -> bool {
    a < b
}

fn is_since(a: f64, b: f64) -> bool {
    a >= b
}
