//! The enrolment door over loopback: what it answers, and what it never passes
//! to the gateway.

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use aether::key_negotiation::{DoorIdentity, DoorRequest, DoorResponse, SignedAdmission};
use async_trait::async_trait;
use quinn::Endpoint;

use super::fixtures::test_pki;
use crate::{door_request, door_server_config, serve_door, DoorHandler};

#[derive(Default)]
struct Gateway {
    calls: AtomicUsize,
    open: bool,
}

#[async_trait]
impl DoorHandler for Gateway {
    async fn identity(&self) -> Option<DoorIdentity> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.open.then(|| DoorIdentity {
            server_name: "vpn.example".into(),
            wireguard_public_key: "key".into(),
            pq_certificate: "leaf".into(),
        })
    }

    async fn admit(
        &self,
        _admission: SignedAdmission,
    ) -> Option<aether::key_negotiation::EnrolmentAnswer> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        None
    }
}

fn door(gateway: &Arc<Gateway>) -> (Endpoint, SocketAddr) {
    let pki = test_pki();
    let endpoint = Endpoint::server(
        door_server_config(&pki.server).expect("door config"),
        "127.0.0.1:0".parse().expect("loopback"),
    )
    .expect("door endpoint");
    let address = endpoint.local_addr().expect("bound");
    tokio::spawn(serve_door(
        endpoint.clone(),
        Arc::clone(gateway) as Arc<dyn DoorHandler>,
    ));
    (endpoint, address)
}

#[tokio::test]
async fn a_client_without_a_certificate_reads_the_identity() {
    let gateway = Arc::new(Gateway {
        open: true,
        ..Gateway::default()
    });
    let (_endpoint, address) = door(&gateway);
    let response = door_request(address, "vpn.example", &DoorRequest::Identity {})
        .await
        .expect("answered");
    assert!(
        matches!(response, DoorResponse::Identity(identity) if identity.server_name == "vpn.example")
    );
}

#[tokio::test]
async fn whatever_the_gateway_declines_is_one_same_refusal() {
    let gateway = Arc::new(Gateway::default());
    let (_endpoint, address) = door(&gateway);
    let response = door_request(address, "vpn.example", &DoorRequest::Identity {})
        .await
        .expect("answered");
    assert_eq!(response, DoorResponse::Refused {});
    assert_eq!(gateway.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_negotiation_alpn_does_not_open_the_door() {
    let gateway = Arc::new(Gateway::default());
    let (_endpoint, address) = door(&gateway);
    let pki = test_pki();
    let client = crate::client_endpoint(
        "127.0.0.1:0".parse().expect("loopback"),
        &pki.client,
        pki.ca_der.clone(),
    )
    .expect("negotiation client");
    let connected = client.connect(address, "localhost").expect("connect").await;
    assert!(connected.is_err());
    assert_eq!(gateway.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_source_past_its_window_quota_is_no_longer_served() {
    let gateway = Arc::new(Gateway {
        open: true,
        ..Gateway::default()
    });
    let (_endpoint, address) = door(&gateway);
    for _ in 0..crate::door::MAX_DOOR_CONNECTIONS_PER_SOURCE {
        door_request(address, "vpn.example", &DoorRequest::Identity {})
            .await
            .expect("within the quota");
    }
    let refused = door_request(address, "vpn.example", &DoorRequest::Identity {}).await;
    assert!(refused.is_err());
    assert_eq!(
        gateway.calls.load(Ordering::SeqCst),
        crate::door::MAX_DOOR_CONNECTIONS_PER_SOURCE as usize
    );
}

/// The daemon opens the firewall only for a port it got.
#[tokio::test]
async fn a_port_another_program_holds_is_not_bound() {
    let held = std::net::UdpSocket::bind("0.0.0.0:0").expect("a port");
    let port = held.local_addr().expect("bound").port();
    assert!(crate::bind_door_socket(port).is_err());
}
