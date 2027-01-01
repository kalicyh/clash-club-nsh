use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use image::{ImageFormat, ImageReader, Limits};
use serde::{Deserialize, Serialize};
use std::{io::Cursor, sync::Arc};

const BYTE_LIMIT: usize = 512 * 1024;
pub(super) const URI_LIMIT: usize = "data:image/jpeg;base64,".len() + BYTE_LIMIT.div_ceil(3) * 4;

// Validate once on import or library load. Cloning a theme shares the encoded image.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Cover(Arc<str>);

impl Cover {
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub fn uri(&self) -> Arc<str> {
        self.0.clone()
    }
}

impl TryFrom<String> for Cover {
    type Error = anyhow::Error;

    fn try_from(uri: String) -> Result<Self> {
        ensure!(uri.len() <= URI_LIMIT, "封面图片超过 512 KiB");
        let (prefix, data) = uri.split_once(',').context("封面需要 Base64 Data URL")?;
        let format = match prefix {
            "data:image/png;base64" => ImageFormat::Png,
            "data:image/jpeg;base64" | "data:image/jpg;base64" => ImageFormat::Jpeg,
            "data:image/webp;base64" => ImageFormat::WebP,
            _ => bail!("封面仅支持内嵌 PNG、JPG 或 WebP 图片"),
        };
        let bytes = STANDARD.decode(data).context("封面 Base64 无效")?;
        ensure!(bytes.len() <= BYTE_LIMIT, "封面图片超过 512 KiB");
        let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
        let mut limits = Limits::default();
        limits.max_image_width = Some(2560);
        limits.max_image_height = Some(2560);
        limits.max_alloc = Some(48 * 1024 * 1024);
        reader.limits(limits);
        reader
            .decode()
            .context("封面格式不符、图片损坏或尺寸超过 2560 × 2560")?;
        Ok(Self(uri.into()))
    }
}
