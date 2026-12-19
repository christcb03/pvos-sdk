//! PVOS D387 — the backend of `examples/private-demo`, a private app's
//! smallest backend. Its client (the signed bundle in `private/`) sets up the
//! browser as a device and calls `demo.device.ping`; this answers who called
//! and when. It never sees the browser's key: pvosd checked the call's
//! signature against the device grant before it got here.
//!
//!   cargo build -p pvos-sdk --example private_demo
//!   cp target/debug/examples/private_demo examples/private-demo/private-demo
//!
//! Launched by pvosd with `PVOS_CONTROL_SOCKET`, like every app.

use std::path::Path;

use pvos_proto::CallOutcome;
use pvos_sdk::keys::crypto;
use pvos_sdk::pv_notice;
use serde_json::json;

fn main() {
    pvos_sdk::init_logging("private-demo");
    let control = std::env::var("PVOS_CONTROL_SOCKET").expect("PVOS_CONTROL_SOCKET");
    let key = pvos_sdk::app_key().expect("the app's key");
    let pubkey = key.pubkey();
    let conn = pvos_sdk::connect(Path::new(&control), &pubkey, |d| crypto::sign_digest(&key.signing_key, d).unwrap())
        .expect("attach");
    conn.on_call_as(|_service, method, args, caller| match (method, caller) {
        ("ping", Some(c)) => CallOutcome::Ok {
            value: json!({
                "pong": true,
                "person": c.person,
                "device": c.device,
                "at_ms": std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0),
                "you_sent": args,
            }),
        },
        ("ping", None) => CallOutcome::Err { code: "forbidden".into(), message: "ping is for a device".into() },
        _ => CallOutcome::Err { code: "not_found".into(), message: format!("no method {method}") },
    });
    conn.publish(pvos_proto::manifest::ServiceDecl {
        name: "demo.device".into(),
        version: "0.1.0".into(),
        interface: None,
        methods: vec!["ping".into()],
        api: vec![pvos_proto::manifest::ApiMethod { name: "ping".into(), companion: false }],
    })
    .expect("publish demo.device");
    pv_notice!("pvos.private_demo.serving"; "private-demo: serving");
    conn.wait_closed();
}
