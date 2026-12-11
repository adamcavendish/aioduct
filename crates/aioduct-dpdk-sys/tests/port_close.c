/* Run with: cc -std=gnu11 $(pkg-config --cflags libdpdk) tests/port_close.c
 * $(pkg-config --libs libdpdk) -o port_close && ./port_close
 * Exercise the shim without touching an Ethernet device. */
#include <assert.h>
#include <rte_ethdev.h>
#include <rte_mempool.h>

static int stop_status, close_status, close_calls, frees;

static int fake_stop(uint16_t port_id) {
    assert(port_id == 42);
    return stop_status;
}

static int fake_close(uint16_t port_id) {
    assert(port_id == 42);
    close_calls++;
    return close_status;
}

static void fake_free(struct rte_mempool *pool) {
    assert(pool);
    frees++;
}

#define rte_eth_dev_stop fake_stop
#define rte_eth_dev_close fake_close
#define rte_mempool_free fake_free
#include "../csrc/dpdk_shim.c"

int main(void) {
    struct aioduct_dpdk_port_handle *h = calloc(1, sizeof(*h));
    assert(h);
    h->port_id = 42;
    h->num_queues = 2;
    h->mbuf_pools = calloc(2, sizeof(*h->mbuf_pools));
    assert(h->mbuf_pools);
    /* Only the first queue owns a pool during partial setup rollback. */
    h->mbuf_pools[0] = (struct rte_mempool *)h;
    stop_status = -EIO;
    close_status = -EBUSY;
    assert(aioduct_dpdk_port_stop_and_close(h) == -EIO);
    assert(close_calls == 0 && frees == 0);
    assert(close_port(h, 0) == -EBUSY);
    assert(close_calls == 1 && frees == 0);
    stop_status = 0;
    assert(aioduct_dpdk_port_stop_and_close(h) == -EBUSY);
    assert(close_calls == 2 && frees == 0);
    close_status = 0;
    assert(aioduct_dpdk_port_stop_and_close(h) == 0);
    assert(close_calls == 3 && frees == 1);
    return 0;
}
