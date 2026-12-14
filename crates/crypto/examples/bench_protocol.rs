//! Reproducible performance and memory benchmark for iced.cloud's hybrid post-quantum protocol.
//!
//! Run in release mode:
//!   cargo run --locked --release -p iced-crypto --example bench_protocol

use iced_crypto::{FrameType, HandshakeContext, HostHandshake, ReceiverHandshake};
use std::time::Instant;

fn read_vm_rss_kb() -> Option<(u64, u64)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let mut rss = None;
    let mut hwm = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = rest.split_whitespace().next()?.parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm = rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    Some((rss?, hwm?))
}

fn main() {
    let ctx = HandshakeContext {
        room_id: "p4Xn8Ws".into(),
        host_peer_id: "host-bench".into(),
        receiver_peer_id: "recv-bench".into(),
    };
    let pin = "91827364";

    // 1. Full Hybrid Post-Quantum Handshake (SPAKE2 + X25519 + ML-KEM-768 + HKDF-SHA-384)
    let hs_iters = 200u32;
    let t0 = Instant::now();
    for _ in 0..hs_iters {
        let (r_hs, m1) = ReceiverHandshake::start(ctx.clone(), pin);
        let (h_hs, m2) = HostHandshake::respond(ctx.clone(), pin, &m1).expect("host respond");
        let (m3, _r_sess) = r_hs.finish(&m2).expect("receiver finish");
        let _h_sess = h_hs.finish(&m3).expect("host finish");
    }
    let hs_elapsed = t0.elapsed();
    let hs_ms = (hs_elapsed.as_secs_f64() * 1000.0) / f64::from(hs_iters);
    let hs_ops = f64::from(hs_iters) / hs_elapsed.as_secs_f64();

    // Establish one session for data-plane & lane benchmarks
    let (r_hs, m1) = ReceiverHandshake::start(ctx.clone(), pin);
    let (h_hs, m2) = HostHandshake::respond(ctx.clone(), pin, &m1).expect("host respond");
    let (m3, mut r_sess) = r_hs.finish(&m2).expect("receiver finish");
    let mut h_sess = h_hs.finish(&m3).expect("host finish");

    // 2. XChaCha20-Poly1305 64 KiB Chunk Seal + Open Throughput (256 MiB total)
    let chunk_size = 64 * 1024usize;
    let total_chunks = 4096u64; // 256 MiB
    let payload = vec![0xA5u8; chunk_size];

    let mut sealed_frames = Vec::with_capacity(total_chunks as usize);
    let t_seal = Instant::now();
    for i in 0..total_chunks {
        let wire = h_sess
            .seal_frame(FrameType::FileChunk, 1, i, 0, &payload)
            .expect("seal");
        sealed_frames.push(wire);
    }
    let seal_elapsed = t_seal.elapsed();

    let t_open = Instant::now();
    let mut bytes_verified = 0u64;
    for wire in &sealed_frames {
        let (_hdr, pt) = r_sess.open_frame(wire).expect("open");
        bytes_verified += pt.len() as u64;
    }
    let open_elapsed = t_open.elapsed();
    drop(sealed_frames);

    let total_mb = (bytes_verified as f64) / (1024.0 * 1024.0);
    let seal_mb_s = total_mb / seal_elapsed.as_secs_f64();
    let open_mb_s = total_mb / open_elapsed.as_secs_f64();

    // 3. Streaming zero-buffering 1 GiB seal+open (measures steady-state RSS)
    let stream_chunks = 16_384u64; // 1 GiB
    let t_stream = Instant::now();
    for i in 0..stream_chunks {
        let wire = h_sess
            .seal_frame(FrameType::FileChunk, 2, i, 0, &payload)
            .expect("stream seal");
        let (_hdr, pt) = r_sess.open_frame(&wire).expect("stream open");
        debug_assert_eq!(pt.len(), chunk_size);
    }
    let stream_elapsed = t_stream.elapsed();
    let stream_mb_s = 1024.0 / stream_elapsed.as_secs_f64();

    // 4. Parallel Lane Derivation + Directional Rekeying
    let lane_iters = 5_000u32;
    let t_lane = Instant::now();
    for inc in 1..=lane_iters {
        let _lane = h_sess.derive_lane(1, inc).expect("derive_lane");
    }
    let lane_us = (t_lane.elapsed().as_secs_f64() * 1_000_000.0) / f64::from(lane_iters);

    let rekey_iters = 2_000u32;
    let t_rekey = Instant::now();
    for _ in 0..rekey_iters {
        let (wire, _ep) = h_sess.seal_rekey_and_ratchet().expect("rekey tx");
        let _ = r_sess.open_frame(&wire).expect("rekey rx");
    }
    let rekey_us = (t_rekey.elapsed().as_secs_f64() * 1_000_000.0) / f64::from(rekey_iters);

    println!("=== iced.cloud Protocol Benchmarks (Release, Single Thread) ===");
    println!(
        "Hybrid PQ Handshake (SPAKE2+X25519+ML-KEM-768): {hs_ms:.2} ms/handshake ({hs_ops:.1} handshakes/s)"
    );
    println!("XChaCha20-Poly1305 64 KiB Seal (256 MiB):       {seal_mb_s:.1} MiB/s");
    println!("XChaCha20-Poly1305 64 KiB Open (256 MiB):       {open_mb_s:.1} MiB/s");
    println!("Combined 1 GiB Streaming Seal+Open (64 KiB):    {stream_mb_s:.1} MiB/s");
    println!("Parallel Lane Derivation (HKDF-SHA-384):        {lane_us:.2} us/lane");
    println!("Directional Rekey Roundtrip (TX+RX ratchet):    {rekey_us:.2} us/rekey");
    if let Some((rss_kb, hwm_kb)) = read_vm_rss_kb() {
        println!(
            "Process Memory (VmRSS / Peak VmHWM):            {:.2} MiB / {:.2} MiB",
            rss_kb as f64 / 1024.0,
            hwm_kb as f64 / 1024.0
        );
    }
}
