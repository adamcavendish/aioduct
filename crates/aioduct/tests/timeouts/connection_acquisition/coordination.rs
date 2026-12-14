use super::{
    Arc, AtomicUsize, DelayAfterFirstConnector, Duration, HttpEngineSend, PendingConnector,
    TcpConnector, TokioRuntime, assert_connect_timeout, start_delayed_stale_h1_server,
};

#[tokio::test]
async fn stale_pooled_fallback_starts_a_fresh_connection_budget() {
    let phase_delay = Duration::from_millis(180);
    let (addr, server) = start_delayed_stale_h1_server(phase_delay).await;
    let connector = DelayAfterFirstConnector {
        inner: TcpConnector,
        attempts: Arc::new(AtomicUsize::new(0)),
        delay: phase_delay,
    };
    let client =
        HttpEngineSend::<TokioRuntime, DelayAfterFirstConnector>::builder_with_connector(connector)
            .connect_timeout(Duration::from_millis(300))
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
    let url = format!("http://{addr}/");

    let warm = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(warm.text().await.unwrap(), "ok");

    let response = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(response.text().await.unwrap(), "fresh");
    server.await.unwrap();
}

#[tokio::test]
async fn h2_coordination_wait_uses_the_connection_deadline() {
    let connector = PendingConnector::default();
    let client =
        HttpEngineSend::<TokioRuntime, PendingConnector>::builder_with_connector(connector.clone())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
    let url = "http://127.0.0.1:9/";

    let first_client = client.clone();
    let first = tokio::spawn(async move {
        first_client
            .get(url)
            .unwrap()
            .h2c_prior_knowledge()
            .connect_timeout(Duration::from_secs(3))
            .send()
            .await
    });
    tokio::time::timeout(Duration::from_millis(200), async {
        while connector.attempts() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first connection attempt did not start");

    let error = client
        .get(url)
        .unwrap()
        .h2c_prior_knowledge()
        .connect_timeout(Duration::from_millis(80))
        .send()
        .await
        .unwrap_err();

    first.abort();
    assert_connect_timeout(&error);
    assert_eq!(
        connector.attempts(),
        1,
        "waiter must not start a fresh dial"
    );
}

#[tokio::test]
async fn cancelling_the_leader_promotes_only_the_oldest_with_its_remaining_budget() {
    tokio::time::timeout(Duration::from_secs(4), check_leader_promotion())
        .await
        .expect("followers did not take over the cancelled negotiation");
}

async fn check_leader_promotion() {
    let connector = PendingConnector::default();
    let client = HttpEngineSend::<TokioRuntime, _>::builder_with_connector(connector.clone())
        .pool_http2_expand_to(4)
        .build()
        .unwrap();
    let send = |limit| {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .get("http://127.0.0.1:9/")
                .unwrap()
                .h2c_prior_knowledge()
                .connect_timeout(limit)
                .send()
                .await
        })
    };
    let leader = send(Duration::from_secs(10));
    while connector.attempts() == 0 {
        tokio::task::yield_now().await;
    }
    let next = send(Duration::from_millis(800));
    while client.pool_stats().waiters != 1 {
        tokio::task::yield_now().await;
    }
    let last = send(Duration::from_secs(5));
    while client.pool_stats().waiters != 2 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(connector.attempts(), 1);
    leader.abort();
    assert!(leader.await.unwrap_err().is_cancelled());
    while connector.attempts() == 1 {
        tokio::task::yield_now().await;
    }
    assert_eq!(connector.attempts(), 2);
    assert_eq!(client.pool_stats().waiters, 1);
    let error = tokio::time::timeout(Duration::from_millis(600), next)
        .await
        .expect("promotion reset the original connection deadline")
        .unwrap()
        .unwrap_err();
    assert_connect_timeout(&error);
    while connector.attempts() == 2 {
        tokio::task::yield_now().await;
    }
    assert_eq!(connector.attempts(), 3);
    assert_eq!(client.pool_stats().waiters, 0);
    last.abort();
    assert!(last.await.unwrap_err().is_cancelled());
}
