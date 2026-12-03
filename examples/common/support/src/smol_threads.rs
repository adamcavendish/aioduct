/// Configure smol's process-wide executor before it is initialized.
///
/// `smol` reads `SMOL_THREADS` only during the first use of its global
/// executor. `available_parallelism` observes the process's CPU affinity and
/// cgroup quota, so examples use the CPU limit assigned to the container
/// instead of the host's CPU count. An explicit environment setting remains
/// authoritative.
///
/// # Safety
///
/// Call this at single-threaded process startup, before any threads that
/// could read or modify the environment have started.
pub unsafe fn configure() {
    if std::env::var_os("SMOL_THREADS").is_some() {
        return;
    }

    let threads = std::thread::available_parallelism()
        .map(|parallelism| parallelism.get())
        .unwrap_or(1);

    // SAFETY: the caller has exclusive access to the process environment.
    unsafe {
        std::env::set_var("SMOL_THREADS", threads.to_string());
    }
}
