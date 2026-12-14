use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use crate::AioductError;

/// Client-side load balancing policy for all HTTP(S) origins addressed by name.
///
/// Omit the builder option to keep ordinary connection selection. Passing
/// `ClientSideLoadBalancingConfig::default()` opts in with the defaults below.
/// Native clients currently validate the policy but return
/// [`crate::AioductError::Unsupported`] for requests that need endpoint selection.
#[derive(Debug, Clone)]
#[must_use = "pass the config to .client_side_load_balancing() to apply it"]
pub struct ClientSideLoadBalancingConfig {
    refresh_interval: Duration,
    min_refresh_interval: Duration,
    max_stale: Option<Duration>,
}

impl Default for ClientSideLoadBalancingConfig {
    fn default() -> Self {
        Self {
            refresh_interval: Duration::from_secs(5),
            min_refresh_interval: Duration::from_secs(1),
            max_stale: None,
        }
    }
}

impl ClientSideLoadBalancingConfig {
    /// Set the refresh interval for answers without an expiry (default 5 seconds).
    /// The interval must be positive.
    pub fn refresh_interval(mut self, interval: Duration) -> Self {
        self.refresh_interval = interval;
        self
    }

    /// Limit how often refreshes may start, including for zero-TTL answers.
    /// Defaults to one second and must be positive. This limit never extends
    /// an answer's lifetime or postpones the start of its stale period.
    pub fn min_refresh_interval(mut self, interval: Duration) -> Self {
        self.min_refresh_interval = interval;
        self
    }

    /// Limit how long a previously confirmed address family may remain usable
    /// past its refresh due time when DNS fails. Zero permits no stale use.
    /// By default, age alone does not remove confirmed addresses.
    pub fn max_stale(mut self, duration: Duration) -> Self {
        self.max_stale = Some(duration);
        self
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn validate(
        &self,
        family: crate::AddressFamily,
        local: Option<std::net::IpAddr>,
    ) -> Result<(), AioductError> {
        if let Some(local) = local {
            let bound = if local.is_ipv4() {
                crate::EndpointFamilies::Ipv4
            } else {
                crate::EndpointFamilies::Ipv6
            };
            if !crate::EndpointFamilies::from_policy(family).contains(bound) {
                return Err(AioductError::IncompatibleAddressFamily);
            }
        }
        if self.refresh_interval.is_zero() {
            return Err(AioductError::ZeroLimit {
                field: "client_side_load_balancing.refresh_interval",
            });
        }
        if self.min_refresh_interval.is_zero() {
            return Err(AioductError::ZeroLimit {
                field: "client_side_load_balancing.min_refresh_interval",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
