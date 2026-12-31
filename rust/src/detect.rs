
pub mod countries;
pub mod dna;
pub mod industrial;
pub mod listeners;
pub mod patterns;
pub mod rates;
pub mod report;

fn is_before(a: f64, b: f64) -> bool {
    a < b
}

fn is_since(a: f64, b: f64) -> bool {
    a >= b
}
