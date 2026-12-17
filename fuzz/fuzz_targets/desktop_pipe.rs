//! Fuzz the desktop-pipe decoders (ADR 0024).
//!
//! The SYSTEM injector decodes these frames from a less-privileged
//! process, so this is a parser on a privilege boundary: arbitrary bytes
//! must never panic, a declared batch must never escape its bound, and
//! anything that decodes must re-encode to exactly the bytes it came from
//! (one encoding per message, so validation cannot be sidestepped by an
//! alternative spelling).

#![no_main]

use crossover_desktop_pipe::{
    Error, MAX_BATCH_EVENTS, MAX_FRAME_BYTES, ToInjector, decode_from_injector, decode_to_injector,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut out = Vec::with_capacity(MAX_FRAME_BYTES);

    match decode_to_injector(data) {
        Ok((message, used)) => {
            if let ToInjector::Inject(batch) | ToInjector::ReleaseHeld(batch) = &message {
                assert!(!batch.is_empty() && batch.len() <= MAX_BATCH_EVENTS);
            }
            message
                .encode_into(&mut out)
                .expect("a decoded worker message must re-encode");
            assert_eq!(&out[..], &data[..used], "worker frames must be canonical");
        }
        Err(Error::Incomplete { needed }) => {
            assert!(needed > data.len() && needed <= MAX_FRAME_BYTES);
        }
        Err(Error::Invalid(_)) => {}
    }

    match decode_from_injector(data) {
        Ok((message, used)) => {
            message
                .encode_into(&mut out)
                .expect("a decoded injector message must re-encode");
            assert_eq!(&out[..], &data[..used], "injector frames must be canonical");
        }
        Err(Error::Incomplete { needed }) => {
            assert!(needed > data.len() && needed <= MAX_FRAME_BYTES);
        }
        Err(Error::Invalid(_)) => {}
    }
});
