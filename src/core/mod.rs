//! Shared core types with zero I/O or framework dependencies.

pub(crate) mod ids;
pub(crate) mod request;
pub(crate) mod response;

pub use ids::{EventId, InstanceId};
pub use request::{PathError, PercentDecodeError, RequestView, normalize_path, percent_decode};
pub use response::LureResponse;
