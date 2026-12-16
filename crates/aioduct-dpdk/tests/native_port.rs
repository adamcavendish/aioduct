//! Isolated process for DPDK's single EAL lifetime. No PCI or hugepages.
#![cfg(all(target_os = "linux", feature = "dpdk"))]

use std::sync::Barrier;

use aioduct_dpdk::{AioductDpdkError, DpdkEalConfig, DpdkPortConfig, DpdkRuntime, MemoryMode};
use aioduct_dpdk_net::{PacketDevice, TxPacket};

#[test]
#[ignore = "requires a DPDK installation with the net_null virtual PMD"]
fn concurrent_open_claims_one_port_and_eal_cleanup_is_terminal() {
    let mut config = DpdkEalConfig::default();
    config.memory = MemoryMode::NoHuge { memory_mb: 128 };
    config.extra_args = vec!["--no-pci".into(), "--vdev=net_null0".into()];
    let runtime = DpdkRuntime::init(&config).unwrap();
    let barrier = Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let open = || {
            barrier.wait();
            runtime.open_port(&DpdkPortConfig::default())
        };
        let a = scope.spawn(open);
        let b = scope.spawn(open);
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(
        results
            .iter()
            .any(|r| matches!(r, Err(AioductDpdkError::InvalidConfig(_))))
    );

    // Exercise the inline mbuf and burst APIs and the port counters across DPDK ABIs.
    let port = results.iter().flatten().next().unwrap();
    let mut queue = port.queue_device(0).unwrap();
    let mut frames = vec![TxPacket {
        data: vec![0; 64],
        meta: Default::default(),
    }];
    assert_eq!(queue.tx_burst(&mut frames), 1);
    assert_eq!(port.stats().unwrap().opackets, 1);
    drop(queue);

    drop(runtime);
    drop(results);
    assert!(matches!(
        DpdkRuntime::init(&config),
        Err(AioductDpdkError::AlreadyInitialized)
    ));
}
