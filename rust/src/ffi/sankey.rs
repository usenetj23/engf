
use super::{slice, slice_mut};
use crate::sankey::{diagram, Flow, Frame, Link, Node};
use crate::stats::spikes;

#[no_mangle]
pub unsafe extern "C" fn engf_sankey(
    flows: *const Flow, count: usize, frame: Frame, nodes: *mut Node, node_capacity: usize, links: *mut Link, link_capacity: usize, found: *mut usize,
) {
    let (flows, nodes, links, found) = unsafe { (slice(flows, count), slice_mut(nodes, node_capacity), slice_mut(links, link_capacity), slice_mut(found, 2)) };
    let (made_nodes, made_links) = diagram(flows, &frame);
    nodes.iter_mut().zip(&made_nodes).for_each(|(slot, node)| *slot = *node);
    links.iter_mut().zip(&made_links).for_each(|(slot, link)| *slot = *link);
    found.iter_mut().zip([made_nodes.len(), made_links.len()]).for_each(|(slot, count)| *slot = count);
}

#[no_mangle]
pub unsafe extern "C" fn engf_spikes(bytes: *const u64, count: usize, columns: *mut u32, times: *mut f64, capacity: usize) -> usize {
    let (bytes, columns, times) = unsafe { (slice(bytes, count), slice_mut(columns, capacity), slice_mut(times, capacity)) };
    let found = spikes(bytes, capacity);
    for ((column, time), (index, factor)) in columns.iter_mut().zip(times).zip(&found) {
        *column = u32::try_from(*index).unwrap_or(u32::MAX);
        *time = *factor;
    }
    found.len()
}
