#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use crate::{
        CoreError, RsShardsCollection, decode_indices_le, encode_indices_le, rs_decode, rs_encode,
    };

    const SHARD: usize = 64;

    fn test_data(recovery_count: usize) -> RsShardsCollection {
        let mut data = Vec::with_capacity(3 * SHARD);
        data.extend([1u8; SHARD]);
        data.extend([2u8; SHARD]);
        data.extend([3u8; SHARD]);

        let shards = RsShardsCollection::try_new(SHARD as u16, data, None).unwrap();
        rs_encode(recovery_count, &shards, None).unwrap()
    }

    #[test]
    fn should_encode_shards() {
        let recovery_count = 5;
        let encoded = test_data(recovery_count);

        assert_eq!(encoded.length, recovery_count);
        assert_eq!(encoded.shard_len, SHARD as u16);
        assert_eq!(encoded.chunk_index_at(0), 3);
        assert_eq!(encoded.chunk_index_at(1), 4);
        assert_eq!(encoded.chunk_index_at(2), 5);
        assert_eq!(encoded.chunk_index_at(3), 6);
        assert_eq!(encoded.chunk_index_at(4), 7);
        assert_eq!(
            encoded.chunk_at(0),
            &[
                156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 156,
                156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 156, 15,
                15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
                15, 15, 15, 15, 15, 15, 15, 15, 15, 15
            ]
        );
        assert_eq!(
            encoded.chunk_at(1),
            &[
                159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 159,
                159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 159, 12,
                12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
                12, 12, 12, 12, 12, 12, 12, 12, 12, 12
            ]
        );
        assert_eq!(
            encoded.chunk_at(2),
            &[
                158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 158,
                158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 158, 13,
                13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13,
                13, 13, 13, 13, 13, 13, 13, 13, 13, 13
            ]
        );
        assert_eq!(
            encoded.chunk_at(3),
            &[
                157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 157,
                157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 157, 14,
                14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14,
                14, 14, 14, 14, 14, 14, 14, 14, 14, 14
            ]
        );
        assert_eq!(
            encoded.chunk_at(4),
            &[
                175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175,
                175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 175, 8,
                8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
                8, 8, 8
            ]
        );
    }

    #[test]
    fn should_decode_shards() {
        let recovery_count = 6;
        let encoded = test_data(recovery_count);

        let mut data = Vec::with_capacity(3 * SHARD);
        data.extend(encoded.chunk_at(0));
        data.extend(&[2u8; SHARD]);
        data.extend(encoded.chunk_at(4));
        let to_decode = RsShardsCollection::try_new(
            encoded.shard_len,
            data,
            Some(vec![
                encoded.chunk_index_at(0),
                1,
                encoded.chunk_index_at(4),
            ]),
        )
        .unwrap();

        let decoded = rs_decode(3, recovery_count, &to_decode, None).unwrap();

        assert_eq!(decoded.length, 2);
        assert_eq!(decoded.shard_len, encoded.shard_len);
        assert_eq!(decoded.chunk_index_at(0), 0u16);
        assert_eq!(decoded.chunk_index_at(1), 2u16);
        assert_eq!(decoded.chunk_at(0), &[1u8; SHARD]);
        assert_eq!(decoded.chunk_at(1), &[3u8; SHARD]);
    }

    #[test]
    fn should_roundtrip_jam_full_validator_parameters() {
        // JAM full spec: 342 original shards -> 681 recovery shards (1023 total).
        const ORIG: usize = 342;
        const REC: usize = 681;
        const SHARD_LEN: usize = 684;

        let mut data = vec![0u8; ORIG * SHARD_LEN];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = ((i * 31 + 7) & 0xff) as u8;
        }
        let original = RsShardsCollection::try_new(SHARD_LEN as u16, data.clone(), None).unwrap();
        let parity = rs_encode(REC, &original, None).unwrap();
        assert_eq!(parity.length, REC);

        // Recover all 342 original shards strictly from 342 recovery shards.
        let mut recovery_subset = Vec::with_capacity(ORIG * SHARD_LEN);
        let mut indices = Vec::with_capacity(ORIG);
        for i in 0..ORIG {
            let pick = if i * 2 < REC { i * 2 } else { 1 }; // 342 distinct recovery shards in 0..681
            recovery_subset.extend_from_slice(parity.chunk_at(pick));
            indices.push(parity.chunk_index_at(pick));
        }
        let subset =
            RsShardsCollection::try_new(SHARD_LEN as u16, recovery_subset, Some(indices)).unwrap();
        let restored = rs_decode(ORIG, REC, &subset, None).unwrap();
        assert_eq!(restored.length, ORIG);
        assert_eq!(restored.data, data);
    }

    #[test]
    fn should_reject_invalid_inputs_without_panicking() {
        assert_eq!(
            RsShardsCollection::try_new(0, vec![1, 2], None),
            Err(CoreError::InvalidShardSize(0))
        );
        assert_eq!(
            RsShardsCollection::try_new(64, vec![1; 65], None),
            Err(CoreError::UnalignedData {
                data_len: 65,
                shard_len: 64
            })
        );
        assert_eq!(
            RsShardsCollection::try_new(64, vec![1; 128], Some(vec![0])),
            Err(CoreError::IndicesLengthMismatch {
                indices_len: 1,
                shards_len: 2
            })
        );
        assert_eq!(
            decode_indices_le(&[1, 2, 3]),
            Err(CoreError::UnalignedIndicesBytes { bytes_len: 3 })
        );

        let encoded = encode_indices_le(&[0, 342, 1022]);
        assert_eq!(decode_indices_le(&encoded).unwrap(), vec![0, 342, 1022]);

        let out_of_order = RsShardsCollection::try_new(64, vec![1; 128], Some(vec![1, 0])).unwrap();
        assert_eq!(
            rs_encode(2, &out_of_order, None),
            Err(CoreError::OutOfOrderShard {
                expected: 0,
                got: 1
            })
        );

        // Odd shard size is rejected by reed-solomon-simd without panicking.
        let odd_shard = RsShardsCollection::try_new(63, vec![1; 3 * 63], None).unwrap();
        assert!(matches!(
            rs_encode(2, &odd_shard, None),
            Err(CoreError::Codec(_))
        ));

        // Duplicate original shard index, out-of-range recovery index, and too few shards.
        let dup_indices =
            RsShardsCollection::try_new(64, vec![1; 3 * 64], Some(vec![0, 0, 1])).unwrap();
        assert!(matches!(
            rs_decode(3, 5, &dup_indices, None),
            Err(CoreError::Codec(_))
        ));

        let oob_index =
            RsShardsCollection::try_new(64, vec![1; 3 * 64], Some(vec![0, 1, 99])).unwrap();
        assert!(matches!(
            rs_decode(3, 5, &oob_index, None),
            Err(CoreError::Codec(_))
        ));

        let too_few = RsShardsCollection::try_new(64, vec![1; 2 * 64], Some(vec![0, 1])).unwrap();
        assert!(matches!(
            rs_decode(3, 5, &too_few, None),
            Err(CoreError::Codec(_))
        ));
    }

    #[test]
    fn should_decode_when_all_originals_present_and_with_mixed_shards() {
        let recovery_count = 5;
        let encoded = test_data(recovery_count);

        // All 3 original shards already present -> 0 missing shards restored.
        let mut all_orig = Vec::with_capacity(3 * SHARD);
        all_orig.extend([1u8; SHARD]);
        all_orig.extend([2u8; SHARD]);
        all_orig.extend([3u8; SHARD]);
        let all_orig_col = RsShardsCollection::try_new(SHARD as u16, all_orig, None).unwrap();
        let restored_none = rs_decode(3, recovery_count, &all_orig_col, None).unwrap();
        assert_eq!(restored_none.length, 0);
        assert!(restored_none.data.is_empty());

        // 2 original shards + 1 recovery shard -> restores only the single missing shard (index 1).
        let mut mixed_data = Vec::with_capacity(3 * SHARD);
        mixed_data.extend([1u8; SHARD]);
        mixed_data.extend([3u8; SHARD]);
        mixed_data.extend(encoded.chunk_at(2));
        let mixed_col = RsShardsCollection::try_new(
            SHARD as u16,
            mixed_data,
            Some(vec![0, 2, encoded.chunk_index_at(2)]),
        )
        .unwrap();
        let restored_one = rs_decode(3, recovery_count, &mixed_col, None).unwrap();
        assert_eq!(restored_one.length, 1);
        assert_eq!(restored_one.chunk_index_at(0), 1);
        assert_eq!(restored_one.chunk_at(0), &[2u8; SHARD]);
    }

    #[test]
    fn should_cancel_when_flag_is_set() {
        let cancelled = AtomicBool::new(true);
        let shards = RsShardsCollection::try_new(64, vec![1u8; 3 * 64], None).unwrap();
        assert_eq!(
            rs_encode(5, &shards, Some(&cancelled)),
            Err(CoreError::Cancelled)
        );
        assert_eq!(
            rs_decode(3, 5, &shards, Some(&cancelled)),
            Err(CoreError::Cancelled)
        );
    }
}
