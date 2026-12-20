//! Shared identifiers and decision types. Keep this crate independent of I/O.

/// A rule's intended action. Each enforcement adapter reports its own capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Allow,
    Block,
}
