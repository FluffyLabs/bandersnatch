#[cfg(test)]
mod tests {
    use crate::{
        RING_SIGNATURE_SIZE, RingSize, batch_generate_ring_vrf_for_validators_impl,
        batch_generate_ring_vrf_impl, compute_ring_commitment, compute_vrf_output_hash,
        derive_public_key_from_seed, deserialize_public_key, generate_ietf_seal,
        generate_ring_vrf_impl, verify_header_seals_impl, verify_seal_impl,
    };

    #[test]
    fn should_get_ring_commitment() {
        let keys_str = "ff71c6c03ff88adb5ed52c9681de1629a54e702fc14729f6b50d2f0a76f185b3dee6d555b82024f1ccf8a1e37e60fa60fd40b1958c4bb3006af78647950e1b919326edb21e5541717fde24ec085000b28709847b8aab1ac51f84e94b37ca1b660746846d17469fb2f95ef365efcab9f4e22fa1feb53111c995376be8019981cc151e5c8fe2b9d8a606966a79edd2f9e5db47e83947ce368ccba53bf6ba20a40b2105650944fcd101621fd5bb3124c9fd191d114b7ad936c1d79d734f9f21392e";
        let keys = hex::decode(keys_str).unwrap();

        let public_keys: Vec<_> = keys.chunks(32).map(deserialize_public_key).collect();

        let start = std::time::Instant::now();
        let commitment = compute_ring_commitment(&public_keys, RingSize::Tiny).unwrap();
        let duration1 = start.elapsed();
        println!("First call took: {:?}", duration1);

        let start = std::time::Instant::now();
        let commitment2 = compute_ring_commitment(&public_keys, RingSize::Tiny).unwrap();
        let duration2 = start.elapsed();
        println!("Second call took: {:?}", duration2);

        println!("Difference: {:?}", duration1.saturating_sub(duration2));

        let mut expected = vec![0u8];
        expected.extend_from_slice(&commitment);
        assert_eq!(
            hex::encode(&expected),
            "00af39b7de5fcfb9fb8a46b1645310529ce7d08af7301d9758249da4724ec698eb127f489b58e49ae9ab85027509116962a135fc4d97b66fbbed1d3df88cd7bf5cc6e5d7391d261a4b552246648defcb64ad440d61d69ec61b5473506a48d58e1992e630ae2b14e758ab0960e372172203f4c9a41777dadd529971d7ab9d23ab29fe0e9c85ec450505dde7f5ac038274cf"
        );

        assert_eq!(hex::encode(&commitment), hex::encode(&commitment2));
    }

    #[test]
    fn should_derive_public_key_from_seed() {
        let seed = b"example seed";

        let public_key = derive_public_key_from_seed(seed).unwrap();

        assert_eq!(
            hex::encode(&public_key),
            "a777e887df9b783c6734140cdd95f74615bfd083ec8189c98ef5e3892f1a2ac1"
        );
    }

    #[test]
    fn should_derive_public_key_from_seed2() {
        let seed = hex::decode("007596986419e027e65499cc87027a236bf4a78b5e8bd7f675759d73e7a9c799")
            .unwrap();

        let public_key = derive_public_key_from_seed(&seed).unwrap();

        assert_eq!(
            hex::encode(&public_key),
            "ff71c6c03ff88adb5ed52c9681de1629a54e702fc14729f6b50d2f0a76f185b3"
        );
    }

    #[test]
    fn should_generate_correct_seal() {
        let seed = b"example seed";
        let input = b"example input";
        let aux_data = b"example aux data";
        let seal = generate_ietf_seal(seed, input, aux_data).unwrap();

        assert_eq!(
            hex::encode(&seal),
            "5a997d4d260d49d2e4e02d3f2aae9a2beeea52e7678be6589694bf83677cb7d8916417d843bfdb512c2bc75efb60c78ab538d7bf386c081362af6091018ac61a4fe98b04015e62d9bd792093562aa3b6eba3a19c3a2575e2e5e2305d5d4c500b"
        );
    }

    #[test]
    fn should_verify_correct_seal_and_return_id() {
        let pub_key =
            hex::decode("a777e887df9b783c6734140cdd95f74615bfd083ec8189c98ef5e3892f1a2ac1")
                .unwrap();
        let seal = hex::decode("5a997d4d260d49d2e4e02d3f2aae9a2beeea52e7678be6589694bf83677cb7d85e383d4c699839a21a15f01e44d4d585190372d889110ea192337e4b87c7b419932bf668597b49bb4797f64bcbe843deb96393722cbfcc2c80365b483826531c").unwrap();
        let input = b"example input";
        let aux_data = b"example aux data";

        let id = verify_seal_impl(&pub_key, &seal, input, aux_data).unwrap();

        assert_eq!(
            hex::encode(id),
            "5814cea12deefefd92c497453ac7defdcacabce180074926251d8f00e420a841"
        );
    }

    #[test]
    fn should_verify_incorrect_seal_and_return_error() {
        let incorrect_pub_key =
            hex::decode("b777e887df9b783c6734140cdd95f74615bfd083ec8189c98ef5e3892f1a2ac1")
                .unwrap();
        let seal = hex::decode("5a997d4d260d49d2e4e02d3f2aae9a2beeea52e7678be6589694bf83677cb7d85e383d4c699839a21a15f01e44d4d585190372d889110ea192337e4b87c7b419932bf668597b49bb4797f64bcbe843deb96393722cbfcc2c80365b483826531c").unwrap();
        let input = b"example input";
        let aux_data = b"example aux data";

        let result = verify_seal_impl(&incorrect_pub_key, &seal, input, aux_data);
        assert!(result.is_err());
    }

    #[test]
    fn should_generate_seal_and_verify_it() {
        let seed = hex::decode("007596986419e027e65499cc87027a236bf4a78b5e8bd7f675759d73e7a9c799")
            .unwrap();
        let input = b"test input data";
        let aux_data = b"test auxiliary data";

        let pub_key = derive_public_key_from_seed(&seed).unwrap();
        let entropy = compute_vrf_output_hash(&seed, input).unwrap();
        let seal = generate_ietf_seal(&seed, input, aux_data).unwrap();
        let verify_result = verify_seal_impl(&pub_key, &seal, input, aux_data).unwrap();

        assert_eq!(entropy, verify_result);
    }

    #[test]
    fn should_verify_header_seals() {
        let seed = hex::decode("007596986419e027e65499cc87027a236bf4a78b5e8bd7f675759d73e7a9c799")
            .unwrap();
        let seal_payload = b"seal vrf input";
        let unsealed_header = b"unsealed header bytes";
        let entropy_prefix = b"entropy_prefix:";

        let pub_key = derive_public_key_from_seed(&seed).unwrap();
        let seal_data = generate_ietf_seal(&seed, seal_payload, unsealed_header).unwrap();
        let seal_output =
            verify_seal_impl(&pub_key, &seal_data, seal_payload, unsealed_header).unwrap();

        let mut entropy_payload = Vec::with_capacity(entropy_prefix.len() + seal_output.len());
        entropy_payload.extend_from_slice(entropy_prefix);
        entropy_payload.extend_from_slice(&seal_output);

        let entropy_data = generate_ietf_seal(&seed, &entropy_payload, &[]).unwrap();

        let (returned_seal, returned_entropy) = verify_header_seals_impl(
            &pub_key,
            &seal_data,
            seal_payload,
            unsealed_header,
            &entropy_data,
            entropy_prefix,
        )
        .unwrap();

        assert_eq!(returned_seal, seal_output);

        let expected_entropy =
            verify_seal_impl(&pub_key, &entropy_data, &entropy_payload, &[]).unwrap();
        assert_eq!(returned_entropy, expected_entropy);
    }

    #[test]
    fn should_fail_verify_header_seals_with_invalid_seal() {
        let seed = hex::decode("007596986419e027e65499cc87027a236bf4a78b5e8bd7f675759d73e7a9c799")
            .unwrap();
        let seal_payload = b"seal vrf input";
        let unsealed_header = b"unsealed header bytes";
        let entropy_prefix = b"entropy_prefix:";

        let pub_key = derive_public_key_from_seed(&seed).unwrap();
        let seal_with_wrong_aux =
            generate_ietf_seal(&seed, seal_payload, b"wrong aux data").unwrap();
        let entropy_data = generate_ietf_seal(&seed, b"dummy", &[]).unwrap();

        let result = verify_header_seals_impl(
            &pub_key,
            &seal_with_wrong_aux,
            seal_payload,
            unsealed_header,
            &entropy_data,
            entropy_prefix,
        );

        assert!(result.is_err());
    }

    #[test]
    fn should_fail_verify_header_seals_with_invalid_entropy() {
        let seed = hex::decode("007596986419e027e65499cc87027a236bf4a78b5e8bd7f675759d73e7a9c799")
            .unwrap();
        let seal_payload = b"seal vrf input";
        let unsealed_header = b"unsealed header bytes";
        let entropy_prefix = b"entropy_prefix:";

        let pub_key = derive_public_key_from_seed(&seed).unwrap();
        let seal_data = generate_ietf_seal(&seed, seal_payload, unsealed_header).unwrap();
        let entropy_with_wrong_input =
            generate_ietf_seal(&seed, b"completely wrong input", &[]).unwrap();

        let result = verify_header_seals_impl(
            &pub_key,
            &seal_data,
            seal_payload,
            unsealed_header,
            &entropy_with_wrong_input,
            entropy_prefix,
        );

        assert!(result.is_err());
    }

    /// Helper: create a ring of `size` keys, returning (seeds, public_keys).
    fn make_ring(size: usize) -> (Vec<Vec<u8>>, Vec<crate::bandersnatch::Public>) {
        let seeds: Vec<Vec<u8>> = (0..size).map(|i| i.to_le_bytes().to_vec()).collect();
        let public_keys: Vec<_> = seeds
            .iter()
            .map(|s| {
                let pk_bytes = derive_public_key_from_seed(s).unwrap();
                deserialize_public_key(&pk_bytes)
            })
            .collect();
        (seeds, public_keys)
    }

    #[test]
    fn should_batch_generate_and_batch_verify() {
        let (seeds, public_keys) = make_ring(RingSize::Tiny.size());
        let prover_index = 1;
        let input_len = 36;
        let num_inputs = 3u32;

        // Build concatenated inputs
        let mut inputs_data = Vec::new();
        for attempt in 0..num_inputs {
            inputs_data.extend_from_slice(&[0xCD; 32]);
            inputs_data.extend_from_slice(&attempt.to_le_bytes());
        }

        let results = batch_generate_ring_vrf_impl(
            &public_keys,
            prover_index,
            &seeds[prover_index],
            &inputs_data,
            input_len,
        );

        assert_eq!(results.len(), num_inputs as usize);

        let commitment_bytes = compute_ring_commitment(&public_keys, RingSize::Tiny).unwrap();

        // Build verify input: signature || vrf_input per item
        let mut verify_data = Vec::new();
        for (i, result) in results.iter().enumerate() {
            let signature = result.as_ref().unwrap();
            verify_data.extend_from_slice(signature);
            verify_data.extend_from_slice(&inputs_data[i * input_len..(i + 1) * input_len]);
        }

        let verify_results = crate::batch_verify_tickets_impl(
            RingSize::Tiny,
            &commitment_bytes,
            &verify_data,
            input_len,
        )
        .expect("batch verification should succeed");

        assert_eq!(verify_results.len(), num_inputs as usize);
        for (i, verified_hash) in verify_results.iter().enumerate() {
            let vrf_input = &inputs_data[i * input_len..(i + 1) * input_len];
            let expected = compute_vrf_output_hash(&seeds[prover_index], vrf_input).unwrap();
            assert_eq!(*verified_hash, expected);
        }
    }

    #[test]
    fn should_generate_specific_ring_vrf_attempt() {
        let (seeds, public_keys) = make_ring(RingSize::Tiny.size());
        let prover_index = 1;
        let input_len = 36;
        let attempt = 7u32;

        let mut vrf_input = Vec::new();
        vrf_input.extend_from_slice(&[0xCD; 32]);
        vrf_input.extend_from_slice(&attempt.to_le_bytes());

        let signature =
            generate_ring_vrf_impl(&public_keys, prover_index, &seeds[prover_index], &vrf_input)
                .unwrap();

        let commitment_bytes = compute_ring_commitment(&public_keys, RingSize::Tiny).unwrap();
        let mut verify_data = Vec::new();
        verify_data.extend_from_slice(&signature);
        verify_data.extend_from_slice(&vrf_input);

        let verify_results = crate::batch_verify_tickets_impl(
            RingSize::Tiny,
            &commitment_bytes,
            &verify_data,
            input_len,
        )
        .expect("single-attempt ticket should verify");

        let expected = compute_vrf_output_hash(&seeds[prover_index], &vrf_input).unwrap();
        assert_eq!(verify_results, vec![expected]);
    }

    #[test]
    fn should_batch_generate_for_multiple_validators() {
        let (seeds, public_keys) = make_ring(RingSize::Tiny.size());
        let prover_indices = vec![1usize, 3usize];
        let secret_seeds: Vec<&[u8]> = prover_indices
            .iter()
            .map(|&index| seeds[index].as_slice())
            .collect();
        let input_len = 36;
        let num_inputs = 2u32;

        let mut inputs_data = Vec::new();
        for attempt in 0..num_inputs {
            inputs_data.extend_from_slice(&[0xCD; 32]);
            inputs_data.extend_from_slice(&attempt.to_le_bytes());
        }

        let results = batch_generate_ring_vrf_for_validators_impl(
            &public_keys,
            &prover_indices,
            &secret_seeds,
            &inputs_data,
            input_len,
        )
        .unwrap();

        assert_eq!(results.len(), prover_indices.len() * num_inputs as usize);

        let commitment_bytes = compute_ring_commitment(&public_keys, RingSize::Tiny).unwrap();
        let mut verify_data = Vec::new();
        for validator_offset in 0..prover_indices.len() {
            for input_offset in 0..num_inputs as usize {
                let result_offset = validator_offset * num_inputs as usize + input_offset;
                let signature = results[result_offset].as_ref().unwrap();
                verify_data.extend_from_slice(signature);
                verify_data.extend_from_slice(
                    &inputs_data[input_offset * input_len..(input_offset + 1) * input_len],
                );
            }
        }

        let verify_results = crate::batch_verify_tickets_impl(
            RingSize::Tiny,
            &commitment_bytes,
            &verify_data,
            input_len,
        )
        .expect("multi-validator tickets should verify");

        for (validator_offset, &prover_index) in prover_indices.iter().enumerate() {
            for input_offset in 0..num_inputs as usize {
                let result_offset = validator_offset * num_inputs as usize + input_offset;
                let vrf_input =
                    &inputs_data[input_offset * input_len..(input_offset + 1) * input_len];
                let expected = compute_vrf_output_hash(&seeds[prover_index], vrf_input).unwrap();
                assert_eq!(verify_results[result_offset], expected);
            }
        }
    }

    #[test]
    fn should_encode_multi_validator_batch_generation_ffi_wire_format() {
        const RESULT_OK: u8 = 0;

        let (seeds, public_keys) = make_ring(RingSize::Tiny.size());
        let prover_indices = [1u32, 3u32];
        let input_len = 36;
        let num_inputs = 2u32;

        let mut ring_keys = Vec::new();
        for seed in &seeds {
            ring_keys.extend_from_slice(&derive_public_key_from_seed(seed).unwrap());
        }

        let mut prover_key_indices_data = Vec::new();
        for index in prover_indices {
            prover_key_indices_data.extend_from_slice(&index.to_le_bytes());
        }

        let mut secret_seeds_data = Vec::new();
        secret_seeds_data.extend_from_slice(&seeds[1]);
        secret_seeds_data.extend_from_slice(&seeds[3]);

        let mut inputs_data = Vec::new();
        for attempt in 0..num_inputs {
            inputs_data.extend_from_slice(&[0xCD; 32]);
            inputs_data.extend_from_slice(&attempt.to_le_bytes());
        }

        let encoded = crate::ffi::batch_generate_ring_vrf_for_validators(
            &ring_keys,
            &prover_key_indices_data,
            &secret_seeds_data,
            seeds[1].len() as u32,
            &inputs_data,
            input_len as u32,
        );

        assert_eq!(
            encoded.len(),
            prover_indices.len() * num_inputs as usize * (1 + RING_SIGNATURE_SIZE)
        );
        for record in encoded.chunks(1 + RING_SIGNATURE_SIZE) {
            assert_eq!(record[0], RESULT_OK);
            assert_ne!(&record[1..], &[0u8; RING_SIGNATURE_SIZE]);
        }

        let commitment_bytes = compute_ring_commitment(&public_keys, RingSize::Tiny).unwrap();
        let mut verify_data = Vec::new();
        for (record_index, record) in encoded.chunks(1 + RING_SIGNATURE_SIZE).enumerate() {
            let input_offset = record_index % num_inputs as usize;
            verify_data.extend_from_slice(&record[1..]);
            verify_data.extend_from_slice(
                &inputs_data[input_offset * input_len..(input_offset + 1) * input_len],
            );
        }

        crate::batch_verify_tickets_impl(
            RingSize::Tiny,
            &commitment_bytes,
            &verify_data,
            input_len,
        )
        .expect("encoded multi-validator tickets should verify");
    }

    /// Build a valid batch of `num_inputs` tickets for the tiny ring and return
    /// `(commitment_bytes, verify_data, input_len)` ready for batch verification.
    fn make_valid_batch(num_inputs: u32) -> (Vec<u8>, Vec<u8>, usize) {
        let (seeds, public_keys) = make_ring(RingSize::Tiny.size());
        let prover_index = 1;
        let input_len = 36;

        let mut inputs_data = Vec::new();
        for attempt in 0..num_inputs {
            inputs_data.extend_from_slice(&[0xCD; 32]);
            inputs_data.extend_from_slice(&attempt.to_le_bytes());
        }

        let results = batch_generate_ring_vrf_impl(
            &public_keys,
            prover_index,
            &seeds[prover_index],
            &inputs_data,
            input_len,
        );

        let commitment_bytes = compute_ring_commitment(&public_keys, RingSize::Tiny).unwrap();

        let mut verify_data = Vec::new();
        for (i, result) in results.iter().enumerate() {
            let signature = result.as_ref().unwrap();
            verify_data.extend_from_slice(signature);
            verify_data.extend_from_slice(&inputs_data[i * input_len..(i + 1) * input_len]);
        }

        (commitment_bytes, verify_data, input_len)
    }

    #[test]
    fn should_fail_whole_batch_when_one_ticket_is_invalid() {
        let num_inputs = 3u32;
        let (commitment_bytes, mut verify_data, input_len) = make_valid_batch(num_inputs);

        // Tamper with the VRF input of the last ticket. The point is still a
        // valid curve point (hash-to-curve), so this exercises the batch
        // verification failure path rather than a deserialization error.
        let last = verify_data.len() - 1;
        verify_data[last] ^= 0xFF;

        let result = crate::batch_verify_tickets_impl(
            RingSize::Tiny,
            &commitment_bytes,
            &verify_data,
            input_len,
        );

        // All-or-nothing: a single bad ticket fails the entire batch.
        assert_eq!(result, Err(crate::Error::VerificationFailure));
    }

    #[test]
    fn should_fail_batch_with_invalid_commitment() {
        let (_commitment_bytes, verify_data, input_len) = make_valid_batch(2);
        let bad_commitment = [0xAB; 16];

        let result = crate::batch_verify_tickets_impl(
            RingSize::Tiny,
            &bad_commitment,
            &verify_data,
            input_len,
        );

        assert_eq!(result, Err(crate::Error::InvalidSignature));
    }

    #[test]
    fn should_encode_batch_verify_ffi_wire_format() {
        const RESULT_OK: u8 = 0;
        const RESULT_ERR: u8 = 1;

        let num_inputs = 3u32;
        let (commitment_bytes, verify_data, input_len) = make_valid_batch(num_inputs);

        // Success: status byte + one 32-byte entropy hash per ticket.
        let ok = crate::ffi::batch_verify_tickets(
            RingSize::Tiny.size() as u32,
            &commitment_bytes,
            &verify_data,
            input_len as u32,
        );
        assert_eq!(ok[0], RESULT_OK);
        assert_eq!(ok.len(), 1 + num_inputs as usize * 32);

        // The encoded hashes must match the impl's returned entropy in order.
        let expected = crate::batch_verify_tickets_impl(
            RingSize::Tiny,
            &commitment_bytes,
            &verify_data,
            input_len,
        )
        .unwrap();
        for (i, hash) in expected.iter().enumerate() {
            assert_eq!(&ok[1 + i * 32..1 + (i + 1) * 32], hash.as_slice());
        }

        // Failure: same length, status byte ERR, zero-filled entropy region.
        let err = crate::ffi::batch_verify_tickets(
            RingSize::Tiny.size() as u32,
            &[0xAB; 16],
            &verify_data,
            input_len as u32,
        );
        assert_eq!(err[0], RESULT_ERR);
        assert_eq!(err.len(), 1 + num_inputs as usize * 32);
        assert!(err[1..].iter().all(|&b| b == 0));
    }

    #[cfg(feature = "parallel")]
    fn make_ffi_ring_inputs(
        size: usize,
        prover_indices: &[u32],
        num_inputs: u32,
        input_len: usize,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>, usize, Vec<u8>) {
        let (seeds, _) = make_ring(size);
        let mut ring_keys = Vec::new();
        for seed in &seeds {
            ring_keys.extend_from_slice(&derive_public_key_from_seed(seed).unwrap());
        }

        let mut prover_key_indices_data = Vec::new();
        let mut secret_seeds_data = Vec::new();
        let seed_len = seeds[0].len();
        for &index in prover_indices {
            prover_key_indices_data.extend_from_slice(&index.to_le_bytes());
            let seed = &seeds[(index as usize) % seeds.len()];
            secret_seeds_data.extend_from_slice(seed);
        }

        let mut inputs_data = Vec::new();
        for attempt in 0..num_inputs {
            inputs_data.extend_from_slice(&[0xCD; 32]);
            inputs_data.extend_from_slice(&attempt.to_le_bytes());
            if input_len > 36 {
                inputs_data.resize(inputs_data.len() + input_len - 36, 0);
            }
        }

        (
            ring_keys,
            prover_key_indices_data,
            secret_seeds_data,
            seed_len,
            inputs_data,
        )
    }

    #[cfg(feature = "parallel")]
    fn assert_ring_vrf_batch_parity(
        ring_keys: &[u8],
        inputs_data: &[u8],
        input_len: usize,
        num_inputs: usize,
        actual: &[u8],
        expected: &[u8],
    ) {
        const RESULT_OK: u8 = 0;
        const RESULT_ERR: u8 = 1;
        const RECORD_SIZE: usize = 1 + RING_SIGNATURE_SIZE;
        // status (1B) + VRF output (32B) + Pedersen proof (160B) are deterministic;
        // the trailing Plonk ring proof (592B) includes fresh ZK hiding randomness per call.
        const DETERMINISTIC_PREFIX_LEN: usize = 1 + 32 + 160;

        assert_eq!(actual.len(), expected.len());
        assert_eq!(actual.len() % RECORD_SIZE, 0);

        let mut actual_verify = Vec::new();
        let mut expected_verify = Vec::new();
        let mut ok_count = 0usize;

        for (record_idx, (actual_rec, expected_rec)) in actual
            .as_chunks::<RECORD_SIZE>()
            .0
            .iter()
            .zip(expected.as_chunks::<RECORD_SIZE>().0.iter())
            .enumerate()
        {
            assert_eq!(
                actual_rec[0], expected_rec[0],
                "status mismatch at {record_idx}"
            );
            match actual_rec[0] {
                RESULT_ERR => assert_eq!(
                    actual_rec, expected_rec,
                    "error record mismatch at {record_idx}"
                ),
                RESULT_OK => {
                    assert_eq!(
                        &actual_rec[..DETERMINISTIC_PREFIX_LEN],
                        &expected_rec[..DETERMINISTIC_PREFIX_LEN],
                        "deterministic prefix mismatch at {record_idx}"
                    );
                    let input_offset = (record_idx % num_inputs) * input_len;
                    let vrf_input = &inputs_data[input_offset..input_offset + input_len];
                    actual_verify.extend_from_slice(&actual_rec[1..]);
                    actual_verify.extend_from_slice(vrf_input);
                    expected_verify.extend_from_slice(&expected_rec[1..]);
                    expected_verify.extend_from_slice(vrf_input);
                    ok_count += 1;
                }
                other => panic!("unexpected status byte {other} at record {record_idx}"),
            }
        }

        if ok_count > 0 {
            let public_keys: Vec<_> = ring_keys.chunks(32).map(deserialize_public_key).collect();
            let ring_size = RingSize::from_size(public_keys.len());
            let commitment = compute_ring_commitment(&public_keys, ring_size).unwrap();
            let actual_hashes =
                crate::batch_verify_tickets_impl(ring_size, &commitment, &actual_verify, input_len)
                    .expect("parallel proofs should batch-verify");
            let expected_hashes = crate::batch_verify_tickets_impl(
                ring_size,
                &commitment,
                &expected_verify,
                input_len,
            )
            .expect("sync proofs should batch-verify");
            assert_eq!(actual_hashes, expected_hashes);
        }
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn should_match_sync_for_parallel_multi_validator_batch_generation() {
        let input_len = 36usize;
        let indices: Vec<u32> = (0..6).collect();
        let (ring_keys, prover_indices_bytes, secret_seeds_data, seed_len, inputs_data) =
            make_ffi_ring_inputs(RingSize::Tiny.size(), &indices, 2, input_len);

        let expected = crate::ffi::batch_generate_ring_vrf_for_validators(
            &ring_keys,
            &prover_indices_bytes,
            &secret_seeds_data,
            seed_len as u32,
            &inputs_data,
            input_len as u32,
        );

        for max_threads in [None, Some(1), Some(2), Some(12)] {
            let actual = crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
                &ring_keys,
                &prover_indices_bytes,
                &secret_seeds_data,
                seed_len as u32,
                &inputs_data,
                input_len as u32,
                max_threads,
                None,
            )
            .unwrap();
            assert_ring_vrf_batch_parity(
                &ring_keys,
                &inputs_data,
                input_len,
                2,
                &actual,
                &expected,
            );
        }

        // Single validator, multiple inputs (fine-grained `(validator, input)` branch).
        let (ring_keys_1, idx_1, seeds_1, seed_len_1, inputs_1) =
            make_ffi_ring_inputs(RingSize::Tiny.size(), &[2], 3, input_len);
        let expected_1 = crate::ffi::batch_generate_ring_vrf_for_validators(
            &ring_keys_1,
            &idx_1,
            &seeds_1,
            seed_len_1 as u32,
            &inputs_1,
            input_len as u32,
        );
        let actual_1 = crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
            &ring_keys_1,
            &idx_1,
            &seeds_1,
            seed_len_1 as u32,
            &inputs_1,
            input_len as u32,
            Some(3),
            None,
        )
        .unwrap();
        assert_ring_vrf_batch_parity(
            &ring_keys_1,
            &inputs_1,
            input_len,
            3,
            &actual_1,
            &expected_1,
        );
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn should_handle_errors_and_edge_cases_in_parallel_batch_generation() {
        const RESULT_ERR: u8 = 1;
        let input_len = 36usize;

        // Mixed valid and out-of-range prover key indices.
        let (ring_keys, idx_mixed, seeds_mixed, seed_len, inputs_data) =
            make_ffi_ring_inputs(RingSize::Tiny.size(), &[1, 99, 3], 2, input_len);
        let expected_mixed = crate::ffi::batch_generate_ring_vrf_for_validators(
            &ring_keys,
            &idx_mixed,
            &seeds_mixed,
            seed_len as u32,
            &inputs_data,
            input_len as u32,
        );
        for max_threads in [Some(1), Some(2), Some(8)] {
            let actual_mixed = crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
                &ring_keys,
                &idx_mixed,
                &seeds_mixed,
                seed_len as u32,
                &inputs_data,
                input_len as u32,
                max_threads,
                None,
            )
            .unwrap();
            assert_ring_vrf_batch_parity(
                &ring_keys,
                &inputs_data,
                input_len,
                2,
                &actual_mixed,
                &expected_mixed,
            );
        }

        // All out-of-range prover key indices.
        let (ring_keys, idx_bad, seeds_bad, seed_len, inputs_data) =
            make_ffi_ring_inputs(RingSize::Tiny.size(), &[99, 100], 2, input_len);
        let expected_bad = crate::ffi::batch_generate_ring_vrf_for_validators(
            &ring_keys,
            &idx_bad,
            &seeds_bad,
            seed_len as u32,
            &inputs_data,
            input_len as u32,
        );
        let actual_bad = crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
            &ring_keys,
            &idx_bad,
            &seeds_bad,
            seed_len as u32,
            &inputs_data,
            input_len as u32,
            Some(4),
            None,
        )
        .unwrap();
        assert_eq!(actual_bad, expected_bad);

        // Invalid metadata returns single error byte.
        assert_eq!(
            crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
                &ring_keys,
                &idx_mixed,
                &seeds_mixed,
                0,
                &inputs_data,
                input_len as u32,
                Some(2),
                None,
            )
            .unwrap(),
            vec![RESULT_ERR]
        );
        assert_eq!(
            crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
                &ring_keys,
                &idx_mixed,
                &seeds_mixed[..seeds_mixed.len() - 1],
                seed_len as u32,
                &inputs_data,
                input_len as u32,
                Some(2),
                None,
            )
            .unwrap(),
            vec![RESULT_ERR]
        );
        assert_eq!(
            crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
                &ring_keys,
                &idx_mixed[..idx_mixed.len() - 1],
                &seeds_mixed,
                seed_len as u32,
                &inputs_data,
                input_len as u32,
                Some(2),
                None,
            )
            .unwrap(),
            vec![RESULT_ERR]
        );
        assert_eq!(
            crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
                &ring_keys,
                &idx_mixed[..4],
                &seeds_mixed,
                seed_len as u32,
                &inputs_data,
                input_len as u32,
                Some(2),
                None,
            )
            .unwrap(),
            vec![RESULT_ERR]
        );

        // Empty validators.
        assert_eq!(
            crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
                &ring_keys,
                &[],
                &[],
                seed_len as u32,
                &inputs_data,
                input_len as u32,
                Some(2),
                None,
            )
            .unwrap(),
            Vec::<u8>::new()
        );

        // Empty inputs with non-zero input length (guards zero-stride chunks_exact_mut).
        assert_eq!(
            crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
                &ring_keys,
                &idx_mixed,
                &seeds_mixed,
                seed_len as u32,
                &[],
                input_len as u32,
                Some(2),
                None,
            )
            .unwrap(),
            Vec::<u8>::new()
        );

        // Zero vrf_input_data_len and empty ring_keys return all-error records.
        for (rk, inp, inp_len) in [
            (ring_keys.as_slice(), inputs_data.as_slice(), 0u32),
            (&[][..], inputs_data.as_slice(), input_len as u32),
        ] {
            let expected = crate::ffi::batch_generate_ring_vrf_for_validators(
                rk,
                &idx_mixed,
                &seeds_mixed,
                seed_len as u32,
                inp,
                inp_len,
            );
            let actual = crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
                rk,
                &idx_mixed,
                &seeds_mixed,
                seed_len as u32,
                inp,
                inp_len,
                Some(4),
                None,
            )
            .unwrap();
            assert_eq!(actual, expected);
        }

        // Trailing partial input chunk yields Ok for full chunks and Err for the partial tail.
        let partial_inputs = &inputs_data[..input_len + 5];
        let expected_partial = crate::ffi::batch_generate_ring_vrf_for_validators(
            &ring_keys,
            &idx_mixed,
            &seeds_mixed,
            seed_len as u32,
            partial_inputs,
            input_len as u32,
        );
        let actual_partial = crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
            &ring_keys,
            &idx_mixed,
            &seeds_mixed,
            seed_len as u32,
            partial_inputs,
            input_len as u32,
            Some(4),
            None,
        )
        .unwrap();
        assert_ring_vrf_batch_parity(
            &ring_keys,
            partial_inputs,
            input_len,
            2,
            &actual_partial,
            &expected_partial,
        );
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn should_cancel_parallel_batch_generation_when_flag_is_set() {
        use std::sync::atomic::AtomicBool;

        let input_len = 36usize;
        let (ring_keys, prover_indices_bytes, secret_seeds_data, seed_len, inputs_data) =
            make_ffi_ring_inputs(RingSize::Tiny.size(), &[0, 1, 2], 2, input_len);
        let cancelled = AtomicBool::new(true);

        let result = crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
            &ring_keys,
            &prover_indices_bytes,
            &secret_seeds_data,
            seed_len as u32,
            &inputs_data,
            input_len as u32,
            Some(2),
            Some(&cancelled),
        );
        assert_eq!(result, Err(crate::BatchCancelError::Cancelled));
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn should_bound_cached_rayon_pools_with_lru_eviction() {
        let max = crate::pool::MAX_CACHED_POOLS;
        let mut cache = crate::pool::PoolCache::new(max, "bandersnatch-test");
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
    fn should_match_sync_for_parallel_batch_verify_tickets() {
        // Build 70 tickets (exceeds VERIFY_PREPARE_WINDOW = 64) on the Tiny ring.
        let (commitment_bytes, verify_data, input_len) = make_valid_batch(70);
        let expected = crate::ffi::batch_verify_tickets(
            RingSize::Tiny.size() as u32,
            &commitment_bytes,
            &verify_data,
            input_len as u32,
        );
        assert_eq!(expected[0], 0);
        assert_eq!(expected.len(), 1 + 70 * 32);

        for max_threads in [None, Some(1), Some(4)] {
            let actual = crate::ffi::batch_verify_tickets_parallel(
                RingSize::Tiny.size() as u32,
                &commitment_bytes,
                &verify_data,
                input_len as u32,
                max_threads,
                None,
            )
            .unwrap();
            assert_eq!(actual, expected, "mismatch for max_threads={max_threads:?}");
        }

        // Tampered ticket, invalid commitment, truncated bytes, and empty batches.
        let mut tampered = verify_data.clone();
        *tampered.last_mut().unwrap() ^= 0xff;
        let bad_commitment = [0xab; 16];
        let truncated = &verify_data[..verify_data.len() - 5];

        for (commitment, data) in [
            (commitment_bytes.as_slice(), tampered.as_slice()),
            (bad_commitment.as_slice(), verify_data.as_slice()),
            (commitment_bytes.as_slice(), truncated),
            (commitment_bytes.as_slice(), &[][..]),
            (bad_commitment.as_slice(), &[][..]),
        ] {
            let expected_case = crate::ffi::batch_verify_tickets(
                RingSize::Tiny.size() as u32,
                commitment,
                data,
                input_len as u32,
            );
            let actual_case = crate::ffi::batch_verify_tickets_parallel(
                RingSize::Tiny.size() as u32,
                commitment,
                data,
                input_len as u32,
                Some(2),
                None,
            )
            .unwrap();
            assert_eq!(actual_case, expected_case);
        }
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn should_cancel_parallel_batch_verify_tickets_when_flag_is_set() {
        use std::sync::atomic::AtomicBool;

        let (commitment_bytes, verify_data, input_len) = make_valid_batch(4);
        let cancelled = AtomicBool::new(true);
        let result = crate::ffi::batch_verify_tickets_parallel(
            RingSize::Tiny.size() as u32,
            &commitment_bytes,
            &verify_data,
            input_len as u32,
            Some(2),
            Some(&cancelled),
        );
        assert_eq!(result, Err(crate::BatchCancelError::Cancelled));
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn should_not_deadlock_initializing_ring_proof_params_concurrently_inside_rayon_pool() {
        use std::sync::{Arc, Barrier, OnceLock};

        for pool_threads in [2usize, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(pool_threads)
                .build()
                .expect("should build rayon pool");

            for _ in 0..4 {
                let lock = Arc::new(OnceLock::new());
                let barrier = Arc::new(Barrier::new(pool_threads * 2));
                std::thread::scope(|s| {
                    for _ in 0..(pool_threads * 2) {
                        let pool = &pool;
                        let lock = Arc::clone(&lock);
                        let barrier = Arc::clone(&barrier);
                        s.spawn(move || {
                            barrier.wait();
                            let params = pool.install(|| {
                                lock.get_or_init(|| {
                                    crate::build_ring_proof_params(RingSize::Full.size())
                                })
                            });
                            assert!(params.max_ring_size() >= RingSize::Full.size());
                        });
                    }
                });
            }
        }
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn should_run_concurrent_parallel_generation_and_verification_with_max_threads() {
        use std::sync::{Arc, Barrier};

        let input_len = 36usize;
        let (ring_keys, prover_indices_bytes, secret_seeds_data, seed_len, inputs_data) =
            make_ffi_ring_inputs(RingSize::Tiny.size(), &[0, 1, 2], 2, input_len);
        let expected_gen = crate::ffi::batch_generate_ring_vrf_for_validators(
            &ring_keys,
            &prover_indices_bytes,
            &secret_seeds_data,
            seed_len as u32,
            &inputs_data,
            input_len as u32,
        );

        let (commitment_bytes, verify_data, verify_input_len) = make_valid_batch(4);
        let expected_verify = crate::ffi::batch_verify_tickets(
            RingSize::Tiny.size() as u32,
            &commitment_bytes,
            &verify_data,
            verify_input_len as u32,
        );

        let barrier = Arc::new(Barrier::new(8));
        std::thread::scope(|s| {
            for _ in 0..4 {
                let barrier = Arc::clone(&barrier);
                let ring_keys = &ring_keys;
                let prover_indices_bytes = &prover_indices_bytes;
                let secret_seeds_data = &secret_seeds_data;
                let inputs_data = &inputs_data;
                let expected_gen = &expected_gen;
                s.spawn(move || {
                    barrier.wait();
                    let actual = crate::ffi::batch_generate_ring_vrf_for_validators_parallel(
                        ring_keys,
                        prover_indices_bytes,
                        secret_seeds_data,
                        seed_len as u32,
                        inputs_data,
                        input_len as u32,
                        Some(4),
                        None,
                    )
                    .unwrap();
                    assert_ring_vrf_batch_parity(
                        ring_keys,
                        inputs_data,
                        input_len,
                        2,
                        &actual,
                        expected_gen,
                    );
                });
            }

            for _ in 0..4 {
                let barrier = Arc::clone(&barrier);
                let commitment_bytes = &commitment_bytes;
                let verify_data = &verify_data;
                let expected_verify = &expected_verify;
                s.spawn(move || {
                    barrier.wait();
                    let actual = crate::ffi::batch_verify_tickets_parallel(
                        RingSize::Tiny.size() as u32,
                        commitment_bytes,
                        verify_data,
                        verify_input_len as u32,
                        Some(4),
                        None,
                    )
                    .unwrap();
                    assert_eq!(&actual, expected_verify);
                });
            }
        });
    }
}
