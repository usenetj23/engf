
use crate::datapath::rest;

#[no_mangle]
pub extern "C" fn engf_datapath_rest(lookup: bool, awaits_proxy: bool, overdue: bool) -> u8 {
    rest(lookup, awaits_proxy, overdue) as u8
}
