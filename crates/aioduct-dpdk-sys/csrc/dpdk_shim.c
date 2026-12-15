#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_flow.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_thread.h>
#include <rte_version.h>

/* DPDK uses release number 99 for a final release, after all release candidates. */
#if RTE_VERSION < RTE_VERSION_NUM(24, 11, 2, 99)
#error "aioduct-dpdk-sys requires DPDK 24.11.2 or later"
#endif

#define AIODUCT_DPDK_MODE_DEDICATED_VF 0
#define AIODUCT_DPDK_MODE_SHARED_BIFURCATED 1

#define AIODUCT_RX_FLAG_IPV4_CKSUM_GOOD (1u << 0)
#define AIODUCT_RX_FLAG_IPV4_CKSUM_BAD  (1u << 1)
#define AIODUCT_RX_FLAG_UDP_CKSUM_GOOD  (1u << 2)
#define AIODUCT_RX_FLAG_UDP_CKSUM_BAD   (1u << 3)
#define AIODUCT_RX_FLAG_TCP_CKSUM_GOOD  (1u << 4)
#define AIODUCT_RX_FLAG_TCP_CKSUM_BAD   (1u << 5)

#define AIODUCT_TX_FLAG_IPV4_CKSUM      (1u << 0)
#define AIODUCT_TX_FLAG_UDP_CKSUM       (1u << 1)
#define AIODUCT_TX_FLAG_TCP_CKSUM       (1u << 2)
#define AIODUCT_TX_FLAG_TCP_TSO         (1u << 3)

struct aioduct_dpdk_port_info {
    char driver_name[64];
    uint8_t mac[6];
    uint16_t mtu;
    int32_t socket_id;
    uint16_t max_rx_queues;
    uint16_t max_tx_queues;
    uint32_t max_rx_pktlen;
    uint64_t rx_offload_capa;
    uint64_t tx_offload_capa;
    uint64_t flow_type_rss_offloads;
    uint8_t has_rx_ipv4_cksum;
    uint8_t has_rx_udp_cksum;
    uint8_t has_rx_tcp_cksum;
    uint8_t has_tx_ipv4_cksum;
    uint8_t has_tx_udp_cksum;
    uint8_t has_tx_tcp_cksum;
    uint8_t has_tx_tcp_tso;
    uint8_t has_tx_multi_segs;
};

struct aioduct_dpdk_port_cfg {
    uint16_t port_id;
    uint16_t num_queues;
    uint16_t rx_desc;
    uint16_t tx_desc;
    uint16_t mtu;
    uint32_t mbufs_per_queue;
    uint32_t mempool_cache_size;
    uint8_t ownership_mode;
    uint8_t disable_hw_rx_cksum;
    uint8_t disable_hw_tx_cksum;
    uint8_t disable_hw_tso;
    uint8_t disable_hw_multi_segs;
    uint8_t promiscuous;
};

struct aioduct_dpdk_active_caps {
    uint8_t mac[6];
    uint16_t mtu;
    uint16_t max_rx_pktlen;
    uint32_t max_tso_payload;
    uint8_t rx_ipv4_cksum;
    uint8_t tx_ipv4_cksum;
    uint8_t rx_udp_cksum;
    uint8_t tx_udp_cksum;
    uint8_t rx_tcp_cksum;
    uint8_t tx_tcp_cksum;
    uint8_t tx_tcp_tso;
    uint8_t tx_multi_segs;
    uint8_t rss_enabled;
    uint8_t flow_isolated;
};

struct aioduct_dpdk_rx_desc {
    uint8_t *buf;
    uint32_t buf_cap;
    uint32_t pkt_len;
    uint32_t rx_flags;
};

struct aioduct_dpdk_tx_desc {
    const uint8_t *data;
    uint32_t len;
    uint32_t tx_flags;
    uint8_t l2_len;
    uint8_t l3_len;
    uint8_t l4_len;
    uint16_t tso_segsz;
};

struct aioduct_dpdk_stats {
    uint64_t ipackets;
    uint64_t opackets;
    uint64_t ibytes;
    uint64_t obytes;
    uint64_t imissed;
    uint64_t ierrors;
    uint64_t oerrors;
    uint64_t rx_nombuf;
    uint32_t mempool_avail;
    uint32_t mempool_in_use;
};

struct aioduct_dpdk_tcp_flow_spec {
    uint8_t dst_mac[6];
    uint16_t dst_port_be;
    uint32_t dst_ip_be;
    uint32_t src_ip_be;
    uint16_t src_port_be;
    uint16_t vlan_id;
    uint8_t has_remote;
    uint8_t has_vlan;
    uint8_t _pad[2];
};

struct aioduct_dpdk_port_handle {
    uint16_t port_id;
    uint16_t num_queues;
    uint16_t max_tx_segs;
    uint8_t ownership_mode;
    uint8_t rx_ipv4_cksum;
    uint8_t rx_udp_cksum;
    uint8_t rx_tcp_cksum;
    uint8_t tx_multi_segs;
    uint8_t tx_tcp_tso;
    struct rte_mempool **mbuf_pools;
    struct rte_mempool **tso_pools;
};

/* Symmetric Toeplitz RSS key (RFC / RSS++ standard) for stable bidirectional hashing. */
static uint8_t symmetric_rss_key[40] = {
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
};

int aioduct_dpdk_eal_init(int argc, char **argv) {
    int ret = rte_eal_init(argc, argv);
    if (ret < 0) {
        int err = rte_errno;
        return err > 0 ? -err : -EINVAL;
    }
    return ret;
}

int aioduct_dpdk_eal_cleanup(void) {
    return rte_eal_cleanup();
}

int aioduct_dpdk_thread_register(void) {
    return rte_thread_register();
}

void aioduct_dpdk_thread_unregister(void) {
    rte_thread_unregister();
}

const char *aioduct_dpdk_version_str(void) {
    return rte_version();
}

uint16_t aioduct_dpdk_port_count(void) {
    return rte_eth_dev_count_avail();
}

int aioduct_dpdk_port_probe(uint16_t port_id, struct aioduct_dpdk_port_info *out) {
    if (!out || !rte_eth_dev_is_valid_port(port_id)) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));

    struct rte_eth_dev_info info;
    memset(&info, 0, sizeof(info));
    int ret = rte_eth_dev_info_get(port_id, &info);
    if (ret != 0) {
        return ret;
    }

    if (info.driver_name) {
        snprintf(out->driver_name, sizeof(out->driver_name), "%s", info.driver_name);
    }

    struct rte_ether_addr mac;
    memset(&mac, 0, sizeof(mac));
    ret = rte_eth_macaddr_get(port_id, &mac);
    if (ret == 0) {
        memcpy(out->mac, mac.addr_bytes, 6);
    }

    uint16_t mtu = 1500;
    if (rte_eth_dev_get_mtu(port_id, &mtu) == 0) {
        out->mtu = mtu;
    } else {
        out->mtu = 1500;
    }

    out->socket_id = rte_eth_dev_socket_id(port_id);
    out->max_rx_queues = info.max_rx_queues;
    out->max_tx_queues = info.max_tx_queues;
    out->max_rx_pktlen = info.max_rx_pktlen;
    out->rx_offload_capa = info.rx_offload_capa;
    out->tx_offload_capa = info.tx_offload_capa;
    out->flow_type_rss_offloads = info.flow_type_rss_offloads;
    out->has_rx_ipv4_cksum = (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_IPV4_CKSUM) ? 1 : 0;
    out->has_rx_udp_cksum = (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_UDP_CKSUM) ? 1 : 0;
    out->has_rx_tcp_cksum = (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_TCP_CKSUM) ? 1 : 0;
    out->has_tx_ipv4_cksum = (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM) ? 1 : 0;
    out->has_tx_udp_cksum = (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_UDP_CKSUM) ? 1 : 0;
    out->has_tx_tcp_cksum = (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_TCP_CKSUM) ? 1 : 0;
    out->has_tx_tcp_tso = (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_TCP_TSO) ? 1 : 0;
    out->has_tx_multi_segs = (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MULTI_SEGS) ? 1 : 0;
    return 0;
}

/* On failure the PMD may still reference the pools. Keep the entire
 * allocation live and let the runtime quarantine this port and EAL. */
static int close_port(struct aioduct_dpdk_port_handle *h, int stop) {
    if (stop) {
        int ret = rte_eth_dev_stop(h->port_id);
        if (ret != 0) {
            return ret;
        }
    }
    int ret = rte_eth_dev_close(h->port_id);
    if (ret != 0) {
        return ret;
    }
    for (uint16_t q = 0; q < h->num_queues; q++) {
        if (h->mbuf_pools && h->mbuf_pools[q]) {
            rte_mempool_free(h->mbuf_pools[q]);
        }
        if (h->tso_pools && h->tso_pools[q]) {
            rte_mempool_free(h->tso_pools[q]);
        }
    }
    free(h->mbuf_pools);
    free(h->tso_pools);
    free(h);
    return 0;
}

int aioduct_dpdk_port_setup(
    const struct aioduct_dpdk_port_cfg *cfg,
    struct aioduct_dpdk_port_handle **out_handle,
    struct aioduct_dpdk_active_caps *out_caps
) {
    if (!cfg || !out_handle || !out_caps || cfg->num_queues == 0) {
        return -EINVAL;
    }
    if (!rte_eth_dev_is_valid_port(cfg->port_id)) {
        return -ENODEV;
    }

    memset(out_caps, 0, sizeof(*out_caps));
    *out_handle = NULL;

    struct rte_eth_dev_info info;
    memset(&info, 0, sizeof(info));
    int ret = rte_eth_dev_info_get(cfg->port_id, &info);
    if (ret != 0) {
        return ret;
    }

    if (cfg->num_queues > info.max_rx_queues || cfg->num_queues > info.max_tx_queues) {
        return -EINVAL;
    }

    uint8_t flow_isolated = 0;
    if (cfg->ownership_mode == AIODUCT_DPDK_MODE_SHARED_BIFURCATED) {
        struct rte_flow_error flow_err;
        memset(&flow_err, 0, sizeof(flow_err));
        ret = rte_flow_isolate(cfg->port_id, 1, &flow_err);
        if (ret != 0) {
            return ret < 0 ? ret : -EOPNOTSUPP;
        }
        flow_isolated = 1;
    }

    struct rte_eth_conf port_conf;
    memset(&port_conf, 0, sizeof(port_conf));

    uint64_t rx_offloads = 0;
    if (!cfg->disable_hw_rx_cksum) {
        if (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_IPV4_CKSUM) {
            rx_offloads |= RTE_ETH_RX_OFFLOAD_IPV4_CKSUM;
        }
        if (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_UDP_CKSUM) {
            rx_offloads |= RTE_ETH_RX_OFFLOAD_UDP_CKSUM;
        }
        if (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_TCP_CKSUM) {
            rx_offloads |= RTE_ETH_RX_OFFLOAD_TCP_CKSUM;
        }
    }

    uint64_t tx_offloads = 0;
    if (!cfg->disable_hw_tx_cksum) {
        if (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM) {
            tx_offloads |= RTE_ETH_TX_OFFLOAD_IPV4_CKSUM;
        }
        if (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_UDP_CKSUM) {
            tx_offloads |= RTE_ETH_TX_OFFLOAD_UDP_CKSUM;
        }
        if (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_TCP_CKSUM) {
            tx_offloads |= RTE_ETH_TX_OFFLOAD_TCP_CKSUM;
        }
    }

    uint16_t cur_mtu = 1500;
    (void)rte_eth_dev_get_mtu(cfg->port_id, &cur_mtu);
    uint16_t port_mtu = cur_mtu;
    uint16_t logical_mtu = cfg->mtu ? cfg->mtu : cur_mtu;
    uint32_t max_frame_overhead = RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN + 8;

    if (cfg->ownership_mode == AIODUCT_DPDK_MODE_SHARED_BIFURCATED) {
        /* Never mutate the shared host PF MTU; clamp only the logical MTU reported to the stack. */
        port_mtu = cur_mtu;
        if (logical_mtu > cur_mtu) {
            logical_mtu = cur_mtu;
        }
    } else {
        port_mtu = cfg->mtu ? cfg->mtu : 1500;
        logical_mtu = port_mtu;
    }

    uint32_t desired_pktlen = (uint32_t)port_mtu + max_frame_overhead;
    if (info.max_rx_pktlen > 0 && desired_pktlen > info.max_rx_pktlen) {
        desired_pktlen = info.max_rx_pktlen;
        if (desired_pktlen > max_frame_overhead) {
            uint16_t max_mtu = (uint16_t)(desired_pktlen - max_frame_overhead);
            if (cfg->ownership_mode != AIODUCT_DPDK_MODE_SHARED_BIFURCATED) {
                port_mtu = max_mtu;
            }
            if (logical_mtu > max_mtu) {
                logical_mtu = max_mtu;
            }
        }
    }

    uint16_t data_room = RTE_MBUF_DEFAULT_BUF_SIZE;
    uint32_t needed_room = desired_pktlen + RTE_PKTMBUF_HEADROOM + 128;
    if (needed_room > data_room) {
        uint32_t aligned = (needed_room + 63u) & ~63u;
        if (aligned <= 65472u) {
            data_room = (uint16_t)aligned;
        } else {
            data_room = 65472u;
        }
    }

    /* Enable hardware TCP TSO when IPv4/TCP TX checksum and TSO are supported and not overridden.
     * Prefer single-segment linear TSO mbufs (`tso_pools`, 34 KiB data_room) so every TSO
     * super-segment is a single contiguous DMA descriptor (`nb_segs == 1`) on mlx5 and standard
     * PMDs without multi-segment WQE overhead. */
    uint16_t max_tx_segs = 1;
    uint32_t max_tso_payload = 0;
    uint16_t tso_data_room = 0;
    if (!cfg->disable_hw_tx_cksum && !cfg->disable_hw_tso
        && (tx_offloads & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM)
        && (tx_offloads & RTE_ETH_TX_OFFLOAD_TCP_CKSUM)
        && (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_TCP_TSO)) {
        uint32_t tso_cap = 32768u;
        uint16_t seg_tailroom =
            (data_room > RTE_PKTMBUF_HEADROOM) ? (uint16_t)(data_room - RTE_PKTMBUF_HEADROOM) : 0;
        if (!cfg->disable_hw_multi_segs
            && (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MULTI_SEGS)) {
            uint16_t seg_lim = info.tx_desc_lim.nb_mtu_seg_max;
            if (seg_lim == 0 || seg_lim == UINT16_MAX) {
                seg_lim = info.tx_desc_lim.nb_seg_max;
            }
            if (seg_lim == 0 || seg_lim == UINT16_MAX) {
                seg_lim = 32;
            }
            if (seg_lim > 32) {
                seg_lim = 32;
            }
            if (seg_lim >= 2) {
                tx_offloads |= RTE_ETH_TX_OFFLOAD_MULTI_SEGS;
                max_tx_segs = seg_lim;
                uint32_t chain_bytes = (uint32_t)seg_lim * (uint32_t)seg_tailroom;
                if (chain_bytes > 128u && chain_bytes - 128u < tso_cap) {
                    tso_cap = chain_bytes - 128u;
                }
            }
        }
        if (tso_cap >= (uint32_t)logical_mtu * 2u) {
            tx_offloads |= RTE_ETH_TX_OFFLOAD_TCP_TSO;
            max_tso_payload = tso_cap;
            tso_data_room = (uint16_t)(tso_cap + RTE_PKTMBUF_HEADROOM + 256u);
        } else {
            tx_offloads &= ~RTE_ETH_TX_OFFLOAD_MULTI_SEGS;
            max_tx_segs = 1;
        }
    }

    port_conf.rxmode.mtu = port_mtu;
    port_conf.rxmode.offloads = rx_offloads;
    port_conf.txmode.offloads = tx_offloads;

    uint8_t rss_enabled = 0;
    if (cfg->ownership_mode == AIODUCT_DPDK_MODE_DEDICATED_VF && cfg->num_queues > 1) {
        uint64_t rss_hf =
            (RTE_ETH_RSS_IP | RTE_ETH_RSS_UDP | RTE_ETH_RSS_TCP) & info.flow_type_rss_offloads;
        if (rss_hf != 0) {
            port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
            port_conf.rx_adv_conf.rss_conf.rss_key = symmetric_rss_key;
            port_conf.rx_adv_conf.rss_conf.rss_key_len =
                info.hash_key_size ? info.hash_key_size : sizeof(symmetric_rss_key);
            if (port_conf.rx_adv_conf.rss_conf.rss_key_len > sizeof(symmetric_rss_key)) {
                port_conf.rx_adv_conf.rss_conf.rss_key = NULL;
                port_conf.rx_adv_conf.rss_conf.rss_key_len = 0;
            }
            port_conf.rx_adv_conf.rss_conf.rss_hf = rss_hf;
            rss_enabled = 1;
        }
    }

    /* Complete all fallible handle allocation before starting the device. */
    struct aioduct_dpdk_port_handle *handle = calloc(1, sizeof(*handle));
    if (!handle) {
        return -ENOMEM;
    }
    struct rte_mempool **pools = calloc(cfg->num_queues, sizeof(*pools));
    if (!pools) {
        free(handle);
        return -ENOMEM;
    }
    struct rte_mempool **tso_pools = NULL;
    if (tso_data_room > 0) {
        tso_pools = calloc(cfg->num_queues, sizeof(*tso_pools));
        if (!tso_pools) {
            free(pools);
            free(handle);
            return -ENOMEM;
        }
    }
    handle->port_id = cfg->port_id;
    handle->num_queues = cfg->num_queues;
    handle->max_tx_segs = max_tx_segs;
    handle->ownership_mode = cfg->ownership_mode;
    handle->rx_ipv4_cksum = (rx_offloads & RTE_ETH_RX_OFFLOAD_IPV4_CKSUM) ? 1 : 0;
    handle->rx_udp_cksum = (rx_offloads & RTE_ETH_RX_OFFLOAD_UDP_CKSUM) ? 1 : 0;
    handle->rx_tcp_cksum = (rx_offloads & RTE_ETH_RX_OFFLOAD_TCP_CKSUM) ? 1 : 0;
    handle->tx_multi_segs = (tx_offloads & RTE_ETH_TX_OFFLOAD_MULTI_SEGS) ? 1 : 0;
    handle->tx_tcp_tso = (tx_offloads & RTE_ETH_TX_OFFLOAD_TCP_TSO) ? 1 : 0;
    handle->mbuf_pools = pools;
    handle->tso_pools = tso_pools;
    int attempted_start = 0;
    ret = rte_eth_dev_configure(cfg->port_id, cfg->num_queues, cfg->num_queues, &port_conf);
    if (ret != 0) {
        free(tso_pools);
        free(pools);
        free(handle);
        return ret;
    }

    uint16_t nb_rxd = cfg->rx_desc ? cfg->rx_desc : 1024;
    uint16_t nb_txd = cfg->tx_desc ? cfg->tx_desc : 1024;
    ret = rte_eth_dev_adjust_nb_rx_tx_desc(cfg->port_id, &nb_rxd, &nb_txd);
    if (ret != 0) {
        goto rollback;
    }

    int socket_id = rte_eth_dev_socket_id(cfg->port_id);
    if (socket_id < 0) {
        socket_id = (int)rte_socket_id();
    }

    uint32_t per_q_mbufs = cfg->mbufs_per_queue ? cfg->mbufs_per_queue : 4096;
    if (per_q_mbufs < 4095) {
        per_q_mbufs = 4095;
    }
    uint32_t cache_sz = cfg->mempool_cache_size ? cfg->mempool_cache_size : 256;
    if (cache_sz > RTE_MEMPOOL_CACHE_MAX_SIZE) {
        cache_sz = RTE_MEMPOOL_CACHE_MAX_SIZE;
    }
    if (cache_sz * 2 >= per_q_mbufs) {
        cache_sz = 0;
    }

    struct rte_eth_rxconf rxconf = info.default_rxconf;
    rxconf.offloads = port_conf.rxmode.offloads;
    struct rte_eth_txconf txconf = info.default_txconf;
    txconf.offloads = port_conf.txmode.offloads;

    for (uint16_t q = 0; q < cfg->num_queues; q++) {
        char pool_name[64];
        snprintf(
            pool_name,
            sizeof(pool_name),
            "aioduct_mp_p%u_q%u_%u",
            cfg->port_id,
            q,
            (unsigned)getpid()
        );
        pools[q] = rte_pktmbuf_pool_create(
            pool_name,
            per_q_mbufs,
            cache_sz,
            0,
            data_room,
            socket_id
        );
        if (!pools[q]) {
            ret = rte_errno > 0 ? -rte_errno : -ENOMEM;
            goto rollback;
        }
        if (tso_pools) {
            char tso_name[64];
            snprintf(
                tso_name,
                sizeof(tso_name),
                "aioduct_tso_p%u_q%u_%u",
                cfg->port_id,
                q,
                (unsigned)getpid()
            );
            tso_pools[q] = rte_pktmbuf_pool_create(
                tso_name,
                511,
                64,
                0,
                tso_data_room,
                socket_id
            );
            if (!tso_pools[q]) {
                ret = rte_errno > 0 ? -rte_errno : -ENOMEM;
                goto rollback;
            }
        }
        ret = rte_eth_rx_queue_setup(
            cfg->port_id,
            q,
            nb_rxd,
            (unsigned)socket_id,
            &rxconf,
            pools[q]
        );
        if (ret != 0) {
            goto rollback;
        }
        ret = rte_eth_tx_queue_setup(cfg->port_id, q, nb_txd, (unsigned)socket_id, &txconf);
        if (ret != 0) {
            goto rollback;
        }
    }

    if (cfg->ownership_mode == AIODUCT_DPDK_MODE_DEDICATED_VF && cfg->promiscuous) {
        (void)rte_eth_promiscuous_enable(cfg->port_id);
    }

    attempted_start = 1;
    ret = rte_eth_dev_start(cfg->port_id);
    if (ret != 0) {
        goto rollback;
    }

    struct rte_ether_addr mac;
    memset(&mac, 0, sizeof(mac));
    if (rte_eth_macaddr_get(cfg->port_id, &mac) == 0) {
        memcpy(out_caps->mac, mac.addr_bytes, 6);
    }
    uint16_t actual_mtu = port_mtu;
    (void)rte_eth_dev_get_mtu(cfg->port_id, &actual_mtu);
    if (cfg->ownership_mode == AIODUCT_DPDK_MODE_SHARED_BIFURCATED && logical_mtu < actual_mtu) {
        out_caps->mtu = logical_mtu;
    } else {
        out_caps->mtu = actual_mtu;
    }
    out_caps->max_rx_pktlen = (uint16_t)(desired_pktlen > 65535 ? 65535 : desired_pktlen);
    out_caps->max_tso_payload = max_tso_payload;
    out_caps->rx_ipv4_cksum = (rx_offloads & RTE_ETH_RX_OFFLOAD_IPV4_CKSUM) ? 1 : 0;
    out_caps->rx_udp_cksum = (rx_offloads & RTE_ETH_RX_OFFLOAD_UDP_CKSUM) ? 1 : 0;
    out_caps->rx_tcp_cksum = (rx_offloads & RTE_ETH_RX_OFFLOAD_TCP_CKSUM) ? 1 : 0;
    out_caps->tx_ipv4_cksum = (tx_offloads & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM) ? 1 : 0;
    out_caps->tx_udp_cksum = (tx_offloads & RTE_ETH_TX_OFFLOAD_UDP_CKSUM) ? 1 : 0;
    out_caps->tx_tcp_cksum = (tx_offloads & RTE_ETH_TX_OFFLOAD_TCP_CKSUM) ? 1 : 0;
    out_caps->tx_tcp_tso = (tx_offloads & RTE_ETH_TX_OFFLOAD_TCP_TSO) ? 1 : 0;
    out_caps->tx_multi_segs = (tx_offloads & RTE_ETH_TX_OFFLOAD_MULTI_SEGS) ? 1 : 0;
    out_caps->rss_enabled = rss_enabled;
    out_caps->flow_isolated = flow_isolated;

    *out_handle = handle;
    return 0;

rollback: {
    int cleanup = close_port(handle, attempted_start);
    if (cleanup != 0) {
        *out_handle = handle;
        return cleanup;
    }
    return ret;
}
}

int aioduct_dpdk_port_stop_and_close(struct aioduct_dpdk_port_handle *h) {
    if (!h) {
        return 0;
    }
    if (h->ownership_mode == AIODUCT_DPDK_MODE_SHARED_BIFURCATED) {
        struct rte_flow_error flow_err = {0};
        int ret = rte_flow_flush(h->port_id, &flow_err);
        if (ret != 0) {
            fprintf(stderr, "DPDK port %u: rte_flow_flush failed (%d)\n", h->port_id, ret);
        }
    }
    return close_port(h, 1);
}

static int aioduct_dpdk_flow_create_l4_rx(
    uint16_t port_id,
    uint16_t queue_id,
    const uint8_t dst_mac[6],
    uint32_t dst_ip_be,
    int has_remote,
    uint32_t src_ip_be,
    enum rte_flow_item_type l4_type,
    const void *l4_spec,
    const void *l4_mask,
    uint32_t preferred_priority,
    int has_vlan,
    uint16_t vlan_id,
    void **out_flow
) {
    if (!dst_mac || !out_flow) {
        return -EINVAL;
    }
    *out_flow = NULL;

    struct rte_flow_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.ingress = 1;
    attr.priority = preferred_priority;

    struct rte_flow_item_eth eth_spec;
    struct rte_flow_item_eth eth_mask;
    memset(&eth_spec, 0, sizeof(eth_spec));
    memset(&eth_mask, 0, sizeof(eth_mask));
    memcpy(eth_spec.hdr.dst_addr.addr_bytes, dst_mac, 6);
    memset(eth_mask.hdr.dst_addr.addr_bytes, 0xff, 6);

    struct rte_flow_item_vlan vlan_spec;
    struct rte_flow_item_vlan vlan_mask;
    memset(&vlan_spec, 0, sizeof(vlan_spec));
    memset(&vlan_mask, 0, sizeof(vlan_mask));
    if (has_vlan) {
        vlan_spec.hdr.vlan_tci = rte_cpu_to_be_16(vlan_id & 0x0fff);
        vlan_mask.hdr.vlan_tci = rte_cpu_to_be_16(0x0fff);
    }

    struct rte_flow_item_ipv4 ip_spec;
    struct rte_flow_item_ipv4 ip_mask;
    memset(&ip_spec, 0, sizeof(ip_spec));
    memset(&ip_mask, 0, sizeof(ip_mask));
    ip_spec.hdr.dst_addr = dst_ip_be;
    ip_mask.hdr.dst_addr = 0xffffffffu;
    if (has_remote) {
        ip_spec.hdr.src_addr = src_ip_be;
        ip_mask.hdr.src_addr = 0xffffffffu;
    }

    struct rte_flow_item pattern[5];
    memset(pattern, 0, sizeof(pattern));
    int idx = 0;
    pattern[idx].type = RTE_FLOW_ITEM_TYPE_ETH;
    pattern[idx].spec = &eth_spec;
    pattern[idx].mask = &eth_mask;
    idx++;

    if (has_vlan) {
        pattern[idx].type = RTE_FLOW_ITEM_TYPE_VLAN;
        pattern[idx].spec = &vlan_spec;
        pattern[idx].mask = &vlan_mask;
        idx++;
    }

    pattern[idx].type = RTE_FLOW_ITEM_TYPE_IPV4;
    pattern[idx].spec = &ip_spec;
    pattern[idx].mask = &ip_mask;
    idx++;

    pattern[idx].type = l4_type;
    pattern[idx].spec = l4_spec;
    pattern[idx].mask = l4_mask;
    idx++;

    pattern[idx].type = RTE_FLOW_ITEM_TYPE_END;

    struct rte_flow_action_queue queue_action;
    memset(&queue_action, 0, sizeof(queue_action));
    queue_action.index = queue_id;

    struct rte_flow_action actions[2];
    memset(actions, 0, sizeof(actions));
    actions[0].type = RTE_FLOW_ACTION_TYPE_QUEUE;
    actions[0].conf = &queue_action;
    actions[1].type = RTE_FLOW_ACTION_TYPE_END;

    struct rte_flow_error flow_err;
    memset(&flow_err, 0, sizeof(flow_err));
    int valid = rte_flow_validate(port_id, &attr, pattern, actions, &flow_err);
    if (valid != 0 && attr.priority != 0) {
        attr.priority = 0;
        memset(&flow_err, 0, sizeof(flow_err));
        valid = rte_flow_validate(port_id, &attr, pattern, actions, &flow_err);
    }
    if (valid != 0) {
        return valid < 0 ? valid : -EINVAL;
    }

    struct rte_flow *flow = rte_flow_create(port_id, &attr, pattern, actions, &flow_err);
    if (!flow) {
        int err = rte_errno;
        return err > 0 ? -err : -EIO;
    }
    *out_flow = (void *)flow;
    return 0;
}

int aioduct_dpdk_flow_create_udp_rx(
    uint16_t port_id,
    uint16_t queue_id,
    const uint8_t dst_mac[6],
    uint32_t dst_ip_be,
    uint16_t dst_port_be,
    int has_vlan,
    uint16_t vlan_id,
    void **out_flow
) {
    struct rte_flow_item_udp udp_spec;
    struct rte_flow_item_udp udp_mask;
    memset(&udp_spec, 0, sizeof(udp_spec));
    memset(&udp_mask, 0, sizeof(udp_mask));
    udp_spec.hdr.dst_port = dst_port_be;
    udp_mask.hdr.dst_port = 0xffffu;

    return aioduct_dpdk_flow_create_l4_rx(
        port_id,
        queue_id,
        dst_mac,
        dst_ip_be,
        0,
        0,
        RTE_FLOW_ITEM_TYPE_UDP,
        &udp_spec,
        &udp_mask,
        0,
        has_vlan,
        vlan_id,
        out_flow
    );
}

int aioduct_dpdk_flow_create_tcp_rx(
    uint16_t port_id,
    uint16_t queue_id,
    const struct aioduct_dpdk_tcp_flow_spec *spec,
    void **out_flow
) {
    if (!spec || !out_flow) {
        return -EINVAL;
    }
    struct rte_flow_item_tcp tcp_spec;
    struct rte_flow_item_tcp tcp_mask;
    memset(&tcp_spec, 0, sizeof(tcp_spec));
    memset(&tcp_mask, 0, sizeof(tcp_mask));
    tcp_spec.hdr.dst_port = spec->dst_port_be;
    tcp_mask.hdr.dst_port = 0xffffu;
    if (spec->has_remote) {
        tcp_spec.hdr.src_port = spec->src_port_be;
        tcp_mask.hdr.src_port = 0xffffu;
    }

    /* Give exact 4-tuple connection rules higher priority than passive listener rules when
     * the PMD supports multiple priority groups, falling back to priority 0 otherwise. */
    uint32_t preferred_priority = spec->has_remote ? 0u : 1u;
    return aioduct_dpdk_flow_create_l4_rx(
        port_id,
        queue_id,
        spec->dst_mac,
        spec->dst_ip_be,
        spec->has_remote ? 1 : 0,
        spec->src_ip_be,
        RTE_FLOW_ITEM_TYPE_TCP,
        &tcp_spec,
        &tcp_mask,
        preferred_priority,
        spec->has_vlan ? 1 : 0,
        spec->vlan_id,
        out_flow
    );
}

int aioduct_dpdk_flow_destroy(uint16_t port_id, void *flow) {
    if (!flow) {
        return 0;
    }
    struct rte_flow_error flow_err;
    memset(&flow_err, 0, sizeof(flow_err));
    return rte_flow_destroy(port_id, (struct rte_flow *)flow, &flow_err);
}

uint16_t aioduct_dpdk_rx_burst(
    struct aioduct_dpdk_port_handle *h,
    uint16_t queue_id,
    struct aioduct_dpdk_rx_desc *out,
    uint16_t max_pkts
) {
    if (!h || !out || max_pkts == 0 || queue_id >= h->num_queues) {
        return 0;
    }
    if (max_pkts > 64) {
        max_pkts = 64;
    }

    struct rte_mbuf *bufs[64];
    uint16_t nb_rx = rte_eth_rx_burst(h->port_id, queue_id, bufs, max_pkts);
    uint16_t delivered = 0;

    for (uint16_t i = 0; i < nb_rx; i++) {
        struct rte_mbuf *m = bufs[i];
        uint32_t total_len = rte_pktmbuf_pkt_len(m);
        if (total_len <= out[delivered].buf_cap && out[delivered].buf != NULL) {
            const void *linear = rte_pktmbuf_read(m, 0, total_len, out[delivered].buf);
            if (linear != NULL) {
                if (linear != out[delivered].buf) {
                    memcpy(out[delivered].buf, linear, total_len);
                }
                uint32_t flags = 0;
                uint64_t ol = m->ol_flags;
                if (h->rx_ipv4_cksum) {
                    if ((ol & RTE_MBUF_F_RX_IP_CKSUM_MASK) == RTE_MBUF_F_RX_IP_CKSUM_GOOD) {
                        flags |= AIODUCT_RX_FLAG_IPV4_CKSUM_GOOD;
                    } else if ((ol & RTE_MBUF_F_RX_IP_CKSUM_MASK) == RTE_MBUF_F_RX_IP_CKSUM_BAD) {
                        flags |= AIODUCT_RX_FLAG_IPV4_CKSUM_BAD;
                    }
                }
                if ((ol & RTE_MBUF_F_RX_L4_CKSUM_MASK) == RTE_MBUF_F_RX_L4_CKSUM_GOOD) {
                    if (h->rx_udp_cksum) {
                        flags |= AIODUCT_RX_FLAG_UDP_CKSUM_GOOD;
                    }
                    if (h->rx_tcp_cksum) {
                        flags |= AIODUCT_RX_FLAG_TCP_CKSUM_GOOD;
                    }
                } else if ((ol & RTE_MBUF_F_RX_L4_CKSUM_MASK) == RTE_MBUF_F_RX_L4_CKSUM_BAD) {
                    if (h->rx_udp_cksum) {
                        flags |= AIODUCT_RX_FLAG_UDP_CKSUM_BAD;
                    }
                    if (h->rx_tcp_cksum) {
                        flags |= AIODUCT_RX_FLAG_TCP_CKSUM_BAD;
                    }
                }
                out[delivered].pkt_len = total_len;
                out[delivered].rx_flags = flags;
                delivered++;
            }
        }
    }
    if (nb_rx > 0) {
        rte_pktmbuf_free_bulk(bufs, nb_rx);
    }

    return delivered;
}

static int aioduct_tx_desc_valid(
    const struct aioduct_dpdk_port_handle *h,
    const struct aioduct_dpdk_tx_desc *d
) {
    if (!d->data || d->len == 0 || d->len > UINT16_MAX) {
        return 0;
    }
    if ((d->tx_flags & AIODUCT_TX_FLAG_TCP_TSO) && (!h->tx_tcp_tso || d->tso_segsz == 0)) {
        return 0;
    }
    return 1;
}

static void aioduct_apply_tx_offload(
    struct rte_mbuf *m,
    const struct aioduct_dpdk_tx_desc *d
) {
    uint32_t tf = d->tx_flags;
    uint64_t ol = 0;
    if (tf & (AIODUCT_TX_FLAG_IPV4_CKSUM | AIODUCT_TX_FLAG_UDP_CKSUM
              | AIODUCT_TX_FLAG_TCP_CKSUM | AIODUCT_TX_FLAG_TCP_TSO)) {
        ol |= RTE_MBUF_F_TX_IPV4;
        m->l2_len = d->l2_len;
        m->l3_len = d->l3_len;
        if (tf & AIODUCT_TX_FLAG_IPV4_CKSUM) {
            ol |= RTE_MBUF_F_TX_IP_CKSUM;
        }
        if (tf & AIODUCT_TX_FLAG_UDP_CKSUM) {
            ol |= RTE_MBUF_F_TX_UDP_CKSUM;
        }
        if (tf & AIODUCT_TX_FLAG_TCP_TSO) {
            ol |= RTE_MBUF_F_TX_IP_CKSUM | RTE_MBUF_F_TX_TCP_CKSUM | RTE_MBUF_F_TX_TCP_SEG;
            m->l4_len = d->l4_len;
            m->tso_segsz = d->tso_segsz;
        } else if (tf & AIODUCT_TX_FLAG_TCP_CKSUM) {
            ol |= RTE_MBUF_F_TX_TCP_CKSUM;
            m->l4_len = d->l4_len;
        }
    }
    m->ol_flags = ol;
}

uint16_t aioduct_dpdk_tx_burst(
    struct aioduct_dpdk_port_handle *h,
    uint16_t queue_id,
    const struct aioduct_dpdk_tx_desc *descs,
    uint16_t count
) {
    if (!h || !descs || count == 0 || !h->mbuf_pools || queue_id >= h->num_queues) {
        return 0;
    }
    struct rte_mempool *pool = h->mbuf_pools[queue_id];
    if (!pool) {
        return 0;
    }
    struct rte_mempool *tso_pool = h->tso_pools ? h->tso_pools[queue_id] : NULL;
    if (count > 64) {
        count = 64;
    }

    uint16_t default_room = rte_pktmbuf_data_room_size(pool);
    uint16_t default_tailroom =
        (default_room > RTE_PKTMBUF_HEADROOM) ? (uint16_t)(default_room - RTE_PKTMBUF_HEADROOM) : 0;

    /* Fast path: when all frames fit inside the standard MTU pool, use one bulk allocation. */
    int all_small = 1;
    for (uint16_t i = 0; i < count; i++) {
        if (descs[i].len > default_tailroom) {
            all_small = 0;
            break;
        }
    }

    struct rte_mbuf *bufs[64];
    uint16_t ready = 0;
    if (all_small) {
        if (rte_pktmbuf_alloc_bulk(pool, bufs, count) != 0) {
            return 0;
        }
        for (uint16_t i = 0; i < count; i++) {
            struct rte_mbuf *m = bufs[i];
            if (!aioduct_tx_desc_valid(h, &descs[i])) {
                break;
            }
            char *dst = rte_pktmbuf_append(m, (uint16_t)descs[i].len);
            if (!dst) {
                break;
            }
            memcpy(dst, descs[i].data, descs[i].len);
            aioduct_apply_tx_offload(m, &descs[i]);
            ready++;
        }
        if (ready < count) {
            rte_pktmbuf_free_bulk(&bufs[ready], (unsigned int)(count - ready));
        }
    } else {
        /* Mixed or TSO super-segment burst: prefer the per-queue single-segment linear TSO pool,
         * falling back to multi-segment mbuf chains from `pool` when `tso_pool` is absent or empty. */
        if (count > 16) {
            count = 16;
        }
        for (uint16_t i = 0; i < count; i++) {
            if (!aioduct_tx_desc_valid(h, &descs[i])) {
                break;
            }
            uint32_t len = descs[i].len;
            struct rte_mbuf *m = NULL;
            if (len <= default_tailroom) {
                m = rte_pktmbuf_alloc(pool);
            } else {
                if (tso_pool) {
                    m = rte_pktmbuf_alloc(tso_pool);
                }
                if (!m && h->tx_multi_segs) {
                    m = rte_pktmbuf_alloc(pool);
                }
            }
            if (!m) {
                break;
            }
            uint16_t head_tailroom = rte_pktmbuf_tailroom(m);
            if (len <= head_tailroom) {
                char *dst = rte_pktmbuf_append(m, (uint16_t)len);
                if (!dst) {
                    rte_pktmbuf_free(m);
                    break;
                }
                memcpy(dst, descs[i].data, len);
            } else {
                if (!h->tx_multi_segs || head_tailroom == 0) {
                    rte_pktmbuf_free(m);
                    break;
                }
                uint32_t offset = 0;
                uint16_t seg_count = 1;
                char *first_dst = rte_pktmbuf_append(m, head_tailroom);
                if (!first_dst) {
                    rte_pktmbuf_free(m);
                    break;
                }
                memcpy(first_dst, descs[i].data, head_tailroom);
                offset += head_tailroom;

                struct rte_mbuf *tail = m;
                int chain_ok = 1;
                while (offset < len) {
                    if (seg_count >= h->max_tx_segs) {
                        chain_ok = 0;
                        break;
                    }
                    struct rte_mbuf *seg = rte_pktmbuf_alloc(pool);
                    if (!seg) {
                        chain_ok = 0;
                        break;
                    }
                    uint16_t room = rte_pktmbuf_tailroom(seg);
                    uint32_t rem = len - offset;
                    uint16_t take = (rem < (uint32_t)room) ? (uint16_t)rem : room;
                    if (take == 0) {
                        rte_pktmbuf_free(seg);
                        chain_ok = 0;
                        break;
                    }
                    char *seg_dst = rte_pktmbuf_append(seg, take);
                    if (!seg_dst) {
                        rte_pktmbuf_free(seg);
                        chain_ok = 0;
                        break;
                    }
                    memcpy(seg_dst, descs[i].data + offset, take);
                    tail->next = seg;
                    tail = seg;
                    seg_count++;
                    offset += take;
                    m->nb_segs = seg_count;
                    m->pkt_len = offset;
                }
                if (!chain_ok) {
                    rte_pktmbuf_free(m);
                    break;
                }
            }

            aioduct_apply_tx_offload(m, &descs[i]);
            bufs[ready++] = m;
        }
    }
    if (ready == 0) {
        return 0;
    }

    uint16_t sent = rte_eth_tx_burst(h->port_id, queue_id, bufs, ready);
    if (sent < ready) {
        rte_pktmbuf_free_bulk(&bufs[sent], (unsigned int)(ready - sent));
    }
    return sent;
}

int aioduct_dpdk_port_stats(struct aioduct_dpdk_port_handle *h, struct aioduct_dpdk_stats *out) {
    if (!h || !out) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    struct rte_eth_stats st;
    memset(&st, 0, sizeof(st));
    int ret = rte_eth_stats_get(h->port_id, &st);
    if (ret != 0) {
        return ret;
    }
    out->ipackets = st.ipackets;
    out->opackets = st.opackets;
    out->ibytes = st.ibytes;
    out->obytes = st.obytes;
    out->imissed = st.imissed;
    out->ierrors = st.ierrors;
    out->oerrors = st.oerrors;
    out->rx_nombuf = st.rx_nombuf;
    if (h->mbuf_pools || h->tso_pools) {
        uint32_t avail = 0;
        uint32_t in_use = 0;
        for (uint16_t q = 0; q < h->num_queues; q++) {
            if (h->mbuf_pools && h->mbuf_pools[q]) {
                avail += rte_mempool_avail_count(h->mbuf_pools[q]);
                in_use += rte_mempool_in_use_count(h->mbuf_pools[q]);
            }
            if (h->tso_pools && h->tso_pools[q]) {
                avail += rte_mempool_avail_count(h->tso_pools[q]);
                in_use += rte_mempool_in_use_count(h->tso_pools[q]);
            }
        }
        out->mempool_avail = avail;
        out->mempool_in_use = in_use;
    }
    return 0;
}
