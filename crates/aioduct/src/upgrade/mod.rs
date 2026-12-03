//! HTTP upgrade (e.g., WebSocket) support.

mod local_handoff;
mod managed;
mod observation;
mod upgrade_local;
mod upgrade_send;

trait UpgradeIo: hyper::rt::Read + hyper::rt::Write + Unpin + 'static {}
impl<T: hyper::rt::Read + hyper::rt::Write + Unpin + 'static> UpgradeIo for T {}

/// The native response exclusively owns the handoff until the caller claims it.
pub(crate) enum PendingUpgrade {
    H1Send(PendingUpgradeSend),
    H1Local(LocalUpgrade, crate::runtime::task_group::CloseOnDrop),
    H2 {
        // Drop the unclaimed Hyper I/O before its local permit.
        upgrade: hyper::upgrade::OnUpgrade,
        permit: Option<crate::pool::ActiveStreamPermit>,
    },
}
pub(crate) use observation::{HandoffMetadata, HandoffRequest};

pub(crate) use local_handoff::{LocalH1Handoff, LocalUpgrade};
pub use upgrade_local::UpgradedLocal;
pub(crate) use upgrade_local::on_upgrade_local;
pub(crate) use upgrade_send::{PendingUpgradeSend, on_upgrade};
pub use upgrade_send::{RawUpgraded, UpgradedSend};
