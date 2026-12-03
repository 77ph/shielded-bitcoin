//! The small parsers: the burn body of both families (a variable-length
//! script in a fixed-length body), the proxy URL, an outpoint, and both
//! families' deployment files. Never panic; a body that parses rebuilds to
//! its bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, b)) = data.split_first() else {
        return;
    };
    match sel % 4 {
        0 => {
            // a burn body that parses is canonical: it rebuilds to its bytes
            // (the fixed-length body with its padded release script)
            if let Ok(body) = sb_core::envelope::BurnBody::parse(b) {
                assert_eq!(body.to_bytes(), b);
                assert!((1..=34).contains(&body.script_pubkey.len()));
            }
            if let Ok(body) = sba_core::envelope::BurnBody::parse(b) {
                assert_eq!(body.to_bytes(), b);
                assert!((1..=34).contains(&body.script_pubkey.len()));
            }
        }
        1 => {
            let Ok(s) = std::str::from_utf8(b) else {
                return;
            };
            let _ = sb_common::net::Proxy::parse(s);
            let _ = sb_common::htlc::parse_outpoint(s);
        }
        2 => {
            let Ok(s) = std::str::from_utf8(b) else {
                return;
            };
            if let Ok(d) = sb_indexer::Deployment::from_json(s) {
                let again = serde_json::to_string(&d).unwrap();
                let d2 = sb_indexer::Deployment::from_json(&again).unwrap();
                assert_eq!(serde_json::to_string(&d2).unwrap(), again);
            }
        }
        _ => {
            let Ok(s) = std::str::from_utf8(b) else {
                return;
            };
            if let Ok(d) = sba_indexer::Deployment::from_json(s) {
                let again = d.to_json();
                assert_eq!(
                    sba_indexer::Deployment::from_json(&again)
                        .unwrap()
                        .to_json(),
                    again
                );
            }
        }
    }
});
