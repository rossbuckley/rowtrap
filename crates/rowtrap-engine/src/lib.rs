pub mod buffer;
pub mod control;
pub mod lineage;
pub mod loops;
pub mod origin;
pub mod pool;
pub mod redact;
pub mod safety;
pub mod session;
pub mod shape;
pub mod telemetry;
pub mod waste;
mod writes;

pub use buffer::{BufferKey, DEFAULT_MAX_BUFFER_BYTES, DEFAULT_MICRO_BUFFER_TTL, MicroBuffer};
pub use lineage::{Contribution, ParentLabel, SLOW_START_WINDOWS, WaterfallDetector};
pub use loops::{MIN_LOOP_VALUES, PossibleLoop};
pub use origin::Origin;
pub use pool::PoolIndex;
pub use redact::redact_sql;
pub use safety::{
    DdlRule, MAX_FINDINGS, SafetyFindings, SafetyLog, SafetyPolicy, UnboundedSelect, UnsafeDdl,
};
pub use session::{EngineConfig, handle_client_connection};
pub use shape::sql_shape;
pub use control::{ControlPlane, DEFAULT_QUARANTINE_THRESHOLD};
pub use telemetry::{
    ChainBatchEvent, ChainChild, ChainParent, DetectedChainSummary, HotPathStageBreakdownUs, IsolationPolicy,
    MetricsSnapshot, OperationsSnapshot, ProxyMode, REPORT_SQL_MAX_CHARS, Telemetry,
};
