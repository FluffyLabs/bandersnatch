use reed_solomon_core::{RsShardsCollection, rs_decode, rs_encode};
use wasm_bindgen::prelude::wasm_bindgen;

/// Collection of shards (either input or output).
///
/// To efficiently pass data between JS and WASM all of the shards
/// are passed as one big vector of bytes.
#[wasm_bindgen]
pub struct ShardsCollection {
    /// Number of shards within the collection.
    pub length: u32,
    /// The length of each shard.
    pub shard_len: u16,
    /// All shards concatenated.
    data: js_sys::Uint8Array,
    /// Optional indices for shards in the collection.
    indices: Option<js_sys::Uint16Array>,
}

#[wasm_bindgen]
impl ShardsCollection {
    #[wasm_bindgen(constructor)]
    pub fn new(
        shard_len: u16,
        data: js_sys::Uint8Array,
        indices: Option<js_sys::Uint16Array>,
    ) -> Result<Self, String> {
        if shard_len == 0 {
            return Err("Invalid shard length: 0".to_string());
        }
        let data_len = data.length();
        if !data_len.is_multiple_of(u32::from(shard_len)) {
            return Err(format!(
                "Data length ({data_len}) is not a multiple of shard length ({shard_len})"
            ));
        }
        let length = data_len / u32::from(shard_len);
        if let Some(ref indices) = indices
            && indices.length() != length
        {
            return Err("Mismatching indices and data length.".to_string());
        }

        Ok(Self {
            length,
            shard_len,
            indices,
            data,
        })
    }

    /// Extract the `indices` from this shards container.
    #[wasm_bindgen]
    pub fn take_indices(&mut self) -> Option<js_sys::Uint16Array> {
        self.indices.take()
    }

    /// Take the underlying `data` to the JS side.
    #[wasm_bindgen]
    pub fn take_data(self) -> js_sys::Uint8Array {
        self.data
    }
}

impl From<RsShardsCollection> for ShardsCollection {
    fn from(value: RsShardsCollection) -> Self {
        let RsShardsCollection {
            length,
            shard_len,
            data,
            indices,
        } = value;

        Self {
            length: length as u32,
            shard_len,
            data: data.as_slice().into(),
            indices: indices.map(|i| i.as_slice().into()),
        }
    }
}

impl TryFrom<ShardsCollection> for RsShardsCollection {
    type Error = String;

    fn try_from(value: ShardsCollection) -> Result<Self, Self::Error> {
        let ShardsCollection {
            shard_len,
            data,
            indices,
            ..
        } = value;

        RsShardsCollection::try_new(shard_len, data.to_vec(), indices.map(|v| v.to_vec()))
            .map_err(|e| e.to_string())
    }
}

#[wasm_bindgen]
pub fn encode(recovery_count: u16, shards: ShardsCollection) -> Result<ShardsCollection, String> {
    let core_shards = RsShardsCollection::try_from(shards)?;
    let result =
        rs_encode(usize::from(recovery_count), &core_shards, None).map_err(|e| e.to_string())?;
    Ok(result.into())
}

#[wasm_bindgen]
pub fn decode(
    original_count: u16,
    recovery_count: u16,
    shards: ShardsCollection,
) -> Result<ShardsCollection, String> {
    let core_shards = RsShardsCollection::try_from(shards)?;
    let result = rs_decode(
        usize::from(original_count),
        usize::from(recovery_count),
        &core_shards,
        None,
    )
    .map_err(|e| e.to_string())?;
    Ok(result.into())
}
