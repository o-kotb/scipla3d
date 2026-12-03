//! Reading a sliced 3MF.
//!
//! A 3MF is a zip. A *sliced* one — what Bambu Studio and OrcaSlicer
//! export, and the only kind a printer can print — additionally holds,
//! per build plate:
//!
//! ```text
//! Metadata/plate_1.gcode        the toolpath the printer runs
//! Metadata/plate_1.png          the preview thumbnail
//! Metadata/slice_info.config    XML: time, weight and filaments per plate
//! ```
//!
//! We read it for three reasons: to refuse an unsliced file at upload
//! time rather than after somebody has walked to the machine, to show
//! what is on each plate, and to know which `Metadata/plate_N.gcode` to
//! name when starting the print.
//!
//! The XML is scanned rather than parsed. `slice_info.config` is
//! machine-generated with a flat, stable shape, and a scan keeps an XML
//! parser out of the dependency list; anything it fails to find is
//! reported as `None` and the plate still prints.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek};

/// The largest `slice_info.config` worth reading. It is a few kB in
/// practice; this only stops a hand-made zip from expanding into memory.
const MAX_SLICE_INFO: u64 = 4 * 1024 * 1024;
/// Thumbnails are ~100 kB.
const MAX_THUMBNAIL: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plate {
    /// 1-based, and the number in `Metadata/plate_N.gcode`.
    pub index: u32,
    /// Estimated print time in seconds, as the slicer predicted it.
    pub prediction_seconds: Option<u64>,
    /// Filament used, grams.
    pub weight_grams: Option<f64>,
    pub has_thumbnail: bool,
    pub filaments: Vec<Filament>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Filament {
    /// Slot number the slicer assigned, 1-based. This is what an AMS
    /// mapping maps *from*.
    pub id: u32,
    pub kind: Option<String>,
    /// `#RRGGBB`, straight from the slicer.
    pub colour: Option<String>,
    pub used_grams: Option<f64>,
}

/// What we keep about an uploaded file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inspection {
    pub plates: Vec<Plate>,
    /// Bambu's own code for the machine this was sliced for — `C12` for
    /// a P1S, `BL-P001` for an X1C, `N7` for a P2S. The printer checks
    /// it and refuses the job with `0500_4037` when it disagrees, which
    /// is a wasted upload and a trip to the machine to find out; see
    /// `Family::of_model_id`.
    #[serde(default)]
    pub printer_model_id: Option<String>,
}

/// Read the plates out of a 3MF, refusing anything that is not one.
///
/// Takes a reader, not a buffer: uploads are streamed to disk and
/// inspected from there, so a large file is never held in memory whole.
/// Blocking, because `zip` is — call it from `spawn_blocking`.
pub fn inspect<R: Read + Seek>(source: R) -> Result<Inspection> {
    let mut archive = zip::ZipArchive::new(source)
        .map_err(|e| anyhow::anyhow!("this is not a readable 3MF file ({e})"))?;

    // Which plates actually carry a toolpath. A file exported without
    // slicing has the model and no gcode, and the printer would accept
    // the job and then sit there.
    let mut sliced: Vec<u32> = archive
        .file_names()
        .filter_map(plate_number_of_gcode)
        .collect();
    sliced.sort_unstable();
    sliced.dedup();

    if sliced.is_empty() {
        bail!(
            "this 3MF has no sliced plate in it. Slice it in Bambu Studio or OrcaSlicer \
             and export the sliced file (\"File > Export > Export plate sliced file\")."
        );
    }

    let thumbnails: Vec<u32> = archive
        .file_names()
        .filter_map(plate_number_of_thumbnail)
        .collect();

    let info = read_entry(&mut archive, "Metadata/slice_info.config", MAX_SLICE_INFO)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();

    let described = parse_slice_info(&info);

    let plates = sliced
        .into_iter()
        .map(|index| {
            let mut plate = described
                .iter()
                .find(|p| p.index == index)
                .cloned()
                .unwrap_or(Plate {
                    index,
                    prediction_seconds: None,
                    weight_grams: None,
                    has_thumbnail: false,
                    filaments: Vec::new(),
                });
            plate.has_thumbnail = thumbnails.contains(&index);
            plate
        })
        .collect();

    Ok(Inspection {
        plates,
        printer_model_id: metadata(&info, "printer_model_id").map(str::to_owned),
    })
}

/// Just the `printer_model_id`, without reading the plates.
///
/// Used before an upload to catch a file sliced for another machine,
/// which the printer would otherwise accept, store, and then refuse
/// with `0500_4037` — after the transfer, and only visibly at the
/// machine. Blocking, like [`inspect`].
pub fn sliced_model_id<R: Read + Seek>(source: R) -> Option<String> {
    let mut archive = zip::ZipArchive::new(source).ok()?;
    let info = read_entry(&mut archive, "Metadata/slice_info.config", MAX_SLICE_INFO).ok()?;
    let info = String::from_utf8(info).ok()?;
    metadata(&info, "printer_model_id").map(str::to_owned)
}

/// The preview image for one plate, if the file carries one. Blocking,
/// like [`inspect`].
pub fn thumbnail<R: Read + Seek>(source: R, plate: u32) -> Option<Vec<u8>> {
    let mut archive = zip::ZipArchive::new(source).ok()?;
    read_entry(&mut archive, &format!("Metadata/plate_{plate}.png"), MAX_THUMBNAIL).ok()
}

/// The path inside the 3MF that `project_file` wants as its `param`.
pub fn gcode_path(plate: u32) -> String {
    format!("Metadata/plate_{plate}.gcode")
}

// ---------------------------------------------------------------------

fn read_entry<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    name: &str,
    limit: u64,
) -> Result<Vec<u8>> {
    let mut entry = archive.by_name(name)?;
    if entry.size() > limit {
        bail!("{name} is implausibly large ({} bytes)", entry.size());
    }
    let mut buffer = Vec::with_capacity(entry.size() as usize);
    entry.read_to_end(&mut buffer)?;
    Ok(buffer)
}

fn plate_number_of_gcode(name: &str) -> Option<u32> {
    // Plain "plate_1.gcode" — not "plate_1.gcode.md5".
    name.strip_prefix("Metadata/plate_")?
        .strip_suffix(".gcode")?
        .parse()
        .ok()
}

fn plate_number_of_thumbnail(name: &str) -> Option<u32> {
    name.strip_prefix("Metadata/plate_")?
        .strip_suffix(".png")?
        .parse()
        .ok()
}

/// Scan `slice_info.config` for the per-plate metadata.
fn parse_slice_info(xml: &str) -> Vec<Plate> {
    let mut plates = Vec::new();

    // Everything after the opening `<plate` tag and before the next one
    // belongs to that plate.
    for chunk in xml.split("<plate").skip(1) {
        let chunk = chunk.split("</plate>").next().unwrap_or(chunk);
        // Step over the opening tag itself, attributes and all.
        let Some(chunk) = chunk.find('>').map(|end| &chunk[end + 1..]) else {
            continue;
        };

        let Some(index) = metadata(chunk, "index").and_then(|v| v.parse().ok()) else {
            continue;
        };

        plates.push(Plate {
            index,
            prediction_seconds: metadata(chunk, "prediction").and_then(|v| v.parse().ok()),
            weight_grams: metadata(chunk, "weight").and_then(|v| v.parse().ok()),
            has_thumbnail: false,
            filaments: chunk
                .split("<filament")
                .skip(1)
                .filter_map(|f| {
                    let f = f.split('>').next().unwrap_or(f);
                    Some(Filament {
                        id: attribute(f, "id")?.parse().ok()?,
                        kind: attribute(f, "type").map(str::to_owned),
                        colour: attribute(f, "color").map(str::to_owned),
                        used_grams: attribute(f, "used_g").and_then(|v| v.parse().ok()),
                    })
                })
                .collect(),
        });
    }

    plates
}

/// `<metadata key="prediction" value="4552"/>` -> `"4552"`.
fn metadata<'a>(chunk: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("key=\"{key}\"");
    let tail = chunk.split(&needle).nth(1)?;
    // Stay inside the same tag: the next `>` ends it.
    let tag = tail.split('>').next()?;
    attribute(tag, "value")
}

/// The value of one XML attribute in a tag's text.
fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    let mut search = tag;
    loop {
        let at = search.find(&needle)?;
        // Guard against `used_g="…"` matching a search for `g="…"`: the
        // character before the name must not be part of a name itself.
        let preceded_ok = at == 0
            || !matches!(search.as_bytes()[at - 1], b'_' | b'-' | b'.')
                && !search.as_bytes()[at - 1].is_ascii_alphanumeric();
        if preceded_ok {
            let value = &search[at + needle.len()..];
            return value.split('"').next();
        }
        search = &search[at + needle.len()..];
    }
}

// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const SLICE_INFO: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<config>
  <header><header_item key="X-BBL-Client-Type" value="slicer"/></header>
  <plate>
    <metadata key="index" value="1"/>
    <metadata key="prediction" value="4552"/>
    <metadata key="weight" value="23.45"/>
    <filament id="1" tray_info_idx="GFA00" type="PLA" color="#FFFFFFFF" used_m="7.62" used_g="22.73"/>
    <filament id="4" tray_info_idx="GFA01" type="PETG" color="#000000FF" used_m="0.30" used_g="0.72"/>
  </plate>
  <plate>
    <metadata key="index" value="2"/>
    <metadata key="prediction" value="900"/>
  </plate>
</config>"##;

    #[test]
    fn slice_info_yields_one_entry_per_plate() {
        let plates = parse_slice_info(SLICE_INFO);
        assert_eq!(plates.len(), 2);

        assert_eq!(plates[0].index, 1);
        assert_eq!(plates[0].prediction_seconds, Some(4552));
        assert_eq!(plates[0].weight_grams, Some(23.45));
        assert_eq!(plates[0].filaments.len(), 2);
        assert_eq!(plates[0].filaments[1].id, 4);
        assert_eq!(plates[0].filaments[1].kind.as_deref(), Some("PETG"));

        assert_eq!(plates[1].index, 2);
        assert!(plates[1].filaments.is_empty());
        assert_eq!(plates[1].weight_grams, None);
    }

    #[test]
    fn used_g_does_not_answer_a_search_for_g() {
        let tag = r#"filament id="1" used_m="7.62" used_g="22.73""#;
        assert_eq!(attribute(tag, "id"), Some("1"));
        assert_eq!(attribute(tag, "used_g"), Some("22.73"));
        assert_eq!(attribute(tag, "g"), None);
    }

    #[test]
    fn only_real_toolpaths_count_as_sliced_plates() {
        assert_eq!(plate_number_of_gcode("Metadata/plate_3.gcode"), Some(3));
        assert_eq!(plate_number_of_gcode("Metadata/plate_3.gcode.md5"), None);
        assert_eq!(plate_number_of_gcode("3D/3dmodel.model"), None);
    }
}
