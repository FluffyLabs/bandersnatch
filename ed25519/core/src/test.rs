#[cfg(test)]
mod tests {
    use ed25519_consensus::SigningKey;

    use crate::ffi::{verify_ed25519, verify_ed25519_batch};

    fn make_record(seed_id: u32, message: &[u8]) -> Vec<u8> {
        assert!(message.len() <= u8::MAX as usize);
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&seed_id.to_le_bytes());
        let sk = SigningKey::from(seed);
        let vk_bytes = sk.verification_key().to_bytes();
        let sig_bytes = sk.sign(message).to_bytes();

        let mut record = Vec::with_capacity(32 + 64 + 1 + message.len());
        record.extend_from_slice(&vk_bytes);
        record.extend_from_slice(&sig_bytes);
        record.push(message.len() as u8);
        record.extend_from_slice(message);
        record
    }

    fn make_batch(count: u32, msg_len: usize) -> Vec<u8> {
        let mut data = Vec::with_capacity(count as usize * (32 + 64 + 1 + msg_len));
        for i in 0..count {
            let mut msg = vec![0u8; msg_len];
            for (j, byte) in msg.iter_mut().enumerate() {
                *byte = ((i as usize).wrapping_add(j) & 0xff) as u8;
            }
            data.extend_from_slice(&make_record(i, &msg));
        }
        data
    }

    #[test]
    fn should_verify_jam_guarantee_vector() {
        let data = hex::decode(
            "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29\
             f23e45d7f8977a8eda61513bd5cab1451eb64f265edf340c415f254801233913\
             64521f9bb4c14f840a0dae20eb4dc4a735c961d9966da51dde0d85281dc1dc0b\
             2d\
             6a616d5f67756172616e74656511da6d1f761ddf9bdb4c9d6e5303ebd41f6185\
             8d0a5647a1a7bfe089bf921be9",
        )
        .unwrap();

        assert_eq!(verify_ed25519(&data), vec![1]);
        assert!(verify_ed25519_batch(&data));
    }

    #[test]
    fn should_verify_rfc8032_empty_message_vector() {
        let mut data = hex::decode(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\
             e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b\
             00",
        )
        .unwrap();

        assert_eq!(verify_ed25519(&data), vec![1]);
        assert!(verify_ed25519_batch(&data));

        data[32] ^= 1;
        assert_eq!(verify_ed25519(&data), vec![0]);
        assert!(!verify_ed25519_batch(&data));
    }

    #[test]
    fn should_enforce_zip215_semantics() {
        // ZIP-215 accepts small-order public key & R (e.g. identity point 0x0100..00) with s = 0,
        // because [8][0]B = [8]R + [8][k]A = 0.
        let mut zip215_small_order = Vec::new();
        let mut identity_point = [0u8; 32];
        identity_point[0] = 1;
        let mut sig = [0u8; 64];
        sig[0] = 1; // R = identity, s = 0
        zip215_small_order.extend_from_slice(&identity_point);
        zip215_small_order.extend_from_slice(&sig);
        zip215_small_order.push(4);
        zip215_small_order.extend_from_slice(b"test");

        assert_eq!(verify_ed25519(&zip215_small_order), vec![1]);
        assert!(verify_ed25519_batch(&zip215_small_order));

        // ZIP-215 accepts non-canonical point encodings of y = 1:
        // (1) non-canonical field encoding y = 1 + p = 2^255 - 18
        let mut non_canonical_y = [0xffu8; 32];
        non_canonical_y[0] = 238;
        non_canonical_y[31] = 127;
        // (2) canonical y = 1 with non-canonical sign bit set
        let mut non_canonical_sign_bit = [0u8; 32];
        non_canonical_sign_bit[0] = 1;
        non_canonical_sign_bit[31] = 128;

        for point in [non_canonical_y, non_canonical_sign_bit] {
            let mut non_canonical_rec = Vec::new();
            let mut sig_nc = [0u8; 64];
            sig_nc[..32].copy_from_slice(&point);
            non_canonical_rec.extend_from_slice(&point);
            non_canonical_rec.extend_from_slice(&sig_nc);
            non_canonical_rec.push(5);
            non_canonical_rec.extend_from_slice(b"Zcash");
            assert_eq!(verify_ed25519(&non_canonical_rec), vec![1]);
            assert!(verify_ed25519_batch(&non_canonical_rec));
        }

        // ZIP-215 rejects non-canonical s >= l (l = 2^252 + 27742317777372353535851937790883648493).
        let mut non_canonical_s = zip215_small_order.clone();
        // Set s = l (little-endian: ed d3 f5 5c 1a 63 12 58 d6 9c f7 a2 de f9 de 14 00..00 10)
        let l_le = hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
            .unwrap();
        non_canonical_s[64..96].copy_from_slice(&l_le);
        assert_eq!(verify_ed25519(&non_canonical_s), vec![0]);
        assert!(!verify_ed25519_batch(&non_canonical_s));

        #[cfg(feature = "parallel")]
        {
            use crate::ffi::{verify_ed25519_batch_parallel, verify_ed25519_parallel};

            for max_threads in [None, Some(1), Some(2)] {
                assert_eq!(
                    verify_ed25519_parallel(&zip215_small_order, max_threads, None).unwrap(),
                    vec![1]
                );
                assert!(
                    verify_ed25519_batch_parallel(&zip215_small_order, max_threads, None).unwrap()
                );
                assert_eq!(
                    verify_ed25519_parallel(&non_canonical_s, max_threads, None).unwrap(),
                    vec![0]
                );
                assert!(
                    !verify_ed25519_batch_parallel(&non_canonical_s, max_threads, None).unwrap()
                );
            }

            let mut combined_nc = Vec::new();
            for point in [non_canonical_y, non_canonical_sign_bit] {
                let mut sig_nc = [0u8; 64];
                sig_nc[..32].copy_from_slice(&point);
                combined_nc.extend_from_slice(&point);
                combined_nc.extend_from_slice(&sig_nc);
                combined_nc.push(5);
                combined_nc.extend_from_slice(b"Zcash");
            }
            assert_eq!(
                verify_ed25519_parallel(&combined_nc, Some(2), None).unwrap(),
                vec![1, 1]
            );
            assert!(verify_ed25519_batch_parallel(&combined_nc, Some(2), None).unwrap());
        }
    }

    #[test]
    fn should_handle_empty_max_length_mixed_and_truncated_batches() {
        // Empty input
        assert_eq!(verify_ed25519(&[]), Vec::<u8>::new());
        assert!(verify_ed25519_batch(&[]));

        // Max 255-byte message length
        let max_msg = vec![0x42u8; 255];
        let max_rec = make_record(7, &max_msg);
        assert_eq!(verify_ed25519(&max_rec), vec![1]);
        assert!(verify_ed25519_batch(&max_rec));

        // Mixed valid, invalid signature, invalid public key, valid
        let r0 = make_record(10, b"msg-0");
        let mut r1 = make_record(11, b"msg-1");
        r1[40] ^= 0xff; // corrupt signature
        let mut r2 = make_record(12, b"msg-2");
        r2[..32].fill(0xff); // invalid compressed Edwards point
        let r3 = make_record(13, b"");

        let mut mixed = Vec::new();
        mixed.extend_from_slice(&r0);
        mixed.extend_from_slice(&r1);
        mixed.extend_from_slice(&r2);
        mixed.extend_from_slice(&r3);

        assert_eq!(verify_ed25519(&mixed), vec![1, 0, 0, 1]);
        assert!(!verify_ed25519_batch(&mixed));

        // Truncated header alone (< 97 bytes)
        let short_header = &r0[..50];
        assert_eq!(verify_ed25519(short_header), vec![0]);
        assert!(!verify_ed25519_batch(short_header));

        // Valid record + truncated trailing header
        let mut valid_plus_short = r0.clone();
        valid_plus_short.extend_from_slice(&r3[..12]);
        assert_eq!(verify_ed25519(&valid_plus_short), vec![1, 0]);
        assert!(!verify_ed25519_batch(&valid_plus_short));

        // Truncated message payload (header claims 5 bytes, only 2 present)
        let trunc_msg = &r0[..r0.len() - 3];
        assert_eq!(verify_ed25519(trunc_msg), vec![0]);
        assert!(!verify_ed25519_batch(trunc_msg));

        // Valid record + second record with truncated message
        let mut valid_plus_trunc_msg = r0.clone();
        valid_plus_trunc_msg.extend_from_slice(&r0[..r0.len() - 2]);
        assert_eq!(verify_ed25519(&valid_plus_trunc_msg), vec![1, 0]);
        assert!(!verify_ed25519_batch(&valid_plus_trunc_msg));

        // Multi-record valid batch
        let batch_16 = make_batch(16, 45);
        assert_eq!(verify_ed25519(&batch_16), vec![1u8; 16]);
        assert!(verify_ed25519_batch(&batch_16));

        // Mixed variable-length messages in a single batch (0B, 1B, 45B, 255B)
        let mut var_len_batch = Vec::new();
        for (idx, len) in [0usize, 1, 45, 255].into_iter().enumerate() {
            let msg = vec![(idx as u8).wrapping_add(1); len];
            var_len_batch.extend_from_slice(&make_record(200 + idx as u32, &msg));
        }
        assert_eq!(verify_ed25519(&var_len_batch), vec![1, 1, 1, 1]);
        assert!(verify_ed25519_batch(&var_len_batch));
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn should_match_sync_for_parallel_verification_across_thread_counts() {
        use crate::ffi::{verify_ed25519_batch_parallel, verify_ed25519_parallel};

        let valid_1023 = make_batch(1023, 45);
        let expected_per = verify_ed25519(&valid_1023);
        assert_eq!(expected_per.len(), 1023);
        assert!(expected_per.iter().all(|&b| b == 1));
        assert!(verify_ed25519_batch(&valid_1023));

        for max_threads in [None, Some(1), Some(2), Some(4), Some(16)] {
            assert_eq!(
                verify_ed25519_parallel(&valid_1023, max_threads, None).unwrap(),
                expected_per
            );
            assert!(verify_ed25519_batch_parallel(&valid_1023, max_threads, None).unwrap());
        }

        // Single invalid record at start, middle, and end
        let rec_len = 32 + 64 + 1 + 45;
        for bad_idx in [0usize, 511, 1022] {
            let mut mutated = valid_1023.clone();
            mutated[bad_idx * rec_len + 32] ^= 0x80;
            let expected = verify_ed25519(&mutated);
            assert_eq!(expected[bad_idx], 0);
            assert!(!verify_ed25519_batch(&mutated));

            for max_threads in [None, Some(1), Some(4)] {
                assert_eq!(
                    verify_ed25519_parallel(&mutated, max_threads, None).unwrap(),
                    expected
                );
                assert!(!verify_ed25519_batch_parallel(&mutated, max_threads, None).unwrap());
            }
        }
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn should_match_sync_for_edge_cases_in_parallel_verification() {
        use crate::ffi::{verify_ed25519_batch_parallel, verify_ed25519_parallel};

        let r0 = make_record(1, b"hello");
        let mut r1 = make_record(2, b"world");
        r1[50] ^= 0xff;
        let r2 = make_record(3, b"");

        let mut mixed = Vec::new();
        mixed.extend_from_slice(&r0);
        mixed.extend_from_slice(&r1);
        mixed.extend_from_slice(&r2);

        let mut valid_plus_trunc_header = r0.clone();
        valid_plus_trunc_header.extend_from_slice(&r0[..10]);

        let mut valid_plus_trunc_msg = r0.clone();
        valid_plus_trunc_msg.extend_from_slice(&r0[..r0.len() - 2]);

        let mut var_len_batch = Vec::new();
        for (idx, len) in [0usize, 1, 45, 255].into_iter().enumerate() {
            let msg = vec![(idx as u8).wrapping_add(1); len];
            var_len_batch.extend_from_slice(&make_record(300 + idx as u32, &msg));
        }

        let cases: &[&[u8]] = &[
            &[],
            &r0,
            &mixed,
            &var_len_batch,
            &r0[..10],
            &r0[..r0.len() - 1],
            &valid_plus_trunc_header,
            &valid_plus_trunc_msg,
        ];

        for &case in cases {
            let expected_per = verify_ed25519(case);
            let expected_batch = verify_ed25519_batch(case);
            for max_threads in [None, Some(1), Some(4)] {
                assert_eq!(
                    verify_ed25519_parallel(case, max_threads, None).unwrap(),
                    expected_per
                );
                assert_eq!(
                    verify_ed25519_batch_parallel(case, max_threads, None).unwrap(),
                    expected_batch
                );
            }
        }
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn should_cancel_parallel_verification_when_flag_is_set() {
        use std::sync::atomic::AtomicBool;

        use crate::BatchCancelError;
        use crate::ffi::{verify_ed25519_batch_parallel, verify_ed25519_parallel};

        let data = make_batch(64, 32);
        let cancelled = AtomicBool::new(true);

        assert_eq!(
            verify_ed25519_parallel(&data, Some(2), Some(&cancelled)),
            Err(BatchCancelError::Cancelled)
        );
        assert_eq!(
            verify_ed25519_batch_parallel(&data, Some(2), Some(&cancelled)),
            Err(BatchCancelError::Cancelled)
        );
        // Even on empty or truncated input, pre-aborted flag returns Cancelled.
        assert_eq!(
            verify_ed25519_parallel(&[], Some(2), Some(&cancelled)),
            Err(BatchCancelError::Cancelled)
        );
        assert_eq!(
            verify_ed25519_batch_parallel(&[0xaa; 10], Some(2), Some(&cancelled)),
            Err(BatchCancelError::Cancelled)
        );

        // Mid-batch cancellation flipped from another thread aborts in-flight verification.
        let heavy = make_batch(1023, 45);
        for mode in ["per-sig", "batch"] {
            let mid_cancel = std::sync::Arc::new(AtomicBool::new(false));
            let trigger = std::sync::Arc::clone(&mid_cancel);
            let handle = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(2));
                trigger.store(true, std::sync::atomic::Ordering::Release);
            });
            let res = if mode == "per-sig" {
                verify_ed25519_parallel(&heavy, Some(1), Some(&mid_cancel)).map(|_| ())
            } else {
                verify_ed25519_batch_parallel(&heavy, Some(1), Some(&mid_cancel)).map(|_| ())
            };
            handle.join().unwrap();
            assert_eq!(
                res,
                Err(BatchCancelError::Cancelled),
                "expected mid-batch cancellation for {mode}"
            );
        }
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn should_bound_cached_rayon_pools_with_lru_eviction() {
        let max = crate::pool::MAX_CACHED_POOLS;
        let mut cache = crate::pool::PoolCache::new(max, "ed25519-test");
        for size in 1..=(max + 2) {
            assert!(cache.get_or_create(size).is_some());
            assert!(cache.len() <= max);
        }

        let before = cache.sizes();
        assert_eq!(before.len(), max);
        let lru_size = *before.last().unwrap();
        assert!(cache.get_or_create(lru_size).is_some());
        let after = cache.sizes();
        assert_eq!(after.len(), max);
        assert_eq!(after[0], lru_size);
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn should_run_concurrent_parallel_verifications_with_max_threads() {
        use std::sync::{Arc, Barrier};

        use crate::ffi::{verify_ed25519_batch_parallel, verify_ed25519_parallel};

        let valid = make_batch(128, 32);
        let expected_per = verify_ed25519(&valid);
        let barrier = Arc::new(Barrier::new(8));

        std::thread::scope(|s| {
            for _ in 0..4 {
                let barrier = Arc::clone(&barrier);
                let valid = &valid;
                let expected_per = &expected_per;
                s.spawn(move || {
                    barrier.wait();
                    let actual = verify_ed25519_parallel(valid, Some(4), None).unwrap();
                    assert_eq!(&actual, expected_per);
                });
            }
            for _ in 0..4 {
                let barrier = Arc::clone(&barrier);
                let valid = &valid;
                s.spawn(move || {
                    barrier.wait();
                    assert!(verify_ed25519_batch_parallel(valid, Some(4), None).unwrap());
                });
            }
        });
    }
}
