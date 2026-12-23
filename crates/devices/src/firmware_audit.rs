//! Offline router, NAS, camera, and IoT firmware CVE and End-of-Life correlation (`NK-1063`).
//!
//! Correlates fingerprinted or user-confirmed hardware assets against offline
//! Threat Radar CVE/KEV advisories and a reviewed End-of-Life (EOL) list using
//! an explicit `YYYY-MM-DD` date clock. Clearly separates confirmed version
//! matches from model-only possible matches when firmware version is absent.

use crate::fingerprint::IoTDeviceCategory;

/// Discovered or user-confirmed home hardware asset.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HardwareAsset {
    pub vendor: String,
    pub model: String,
    pub firmware_version: Option<String>,
    pub category: IoTDeviceCategory,
    pub user_confirmed: bool,
}

/// Offline hardware/firmware advisory record (e.g. CISA KEV or vendor CVE).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HardwareAdvisory {
    pub id: String,
    pub vendor: String,
    pub model_pattern: String,
    pub affected_versions: Vec<String>,
    pub fixed_version: Option<String>,
    pub kev: bool,
    pub severity: String,
    pub summary: String,
}

/// Reviewed hardware End-of-Life (EOL) entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HardwareEolRecord {
    pub vendor: String,
    pub model_pattern: String,
    pub eol_date: String,
    pub replacement_advice: String,
}

/// Confidence distinguishing exact firmware match from model-only match.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HardwareMatchConfidence {
    ConfirmedVersion,
    PossibleModelOnly,
}

impl HardwareMatchConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConfirmedVersion => "confirmed_version",
            Self::PossibleModelOnly => "possible_model_only",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::ConfirmedVersion => "Confirmed version match",
            Self::PossibleModelOnly => "Possible match (firmware version unknown)",
        }
    }
}

/// Kind of hardware audit finding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HardwareFindingKind {
    FirmwareAdvisory,
    EndOfLife,
}

/// Plain-language finding for a router, NAS, camera, or IoT device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HardwareAuditFinding {
    pub kind: HardwareFindingKind,
    pub advisory_id: Option<String>,
    pub vendor: String,
    pub model: String,
    pub firmware_version: Option<String>,
    pub kev: bool,
    pub severity: String,
    pub confidence: HardwareMatchConfidence,
    pub summary: String,
    pub advice: String,
}

/// Small reviewed baseline EOL catalog for common retired home hardware models.
/// Evaluated strictly offline.
pub fn default_hardware_eol_catalog() -> Vec<HardwareEolRecord> {
    vec![
        HardwareEolRecord {
            vendor: "TP-Link".to_owned(),
            model_pattern: "TL-WR841N".to_owned(),
            eol_date: "2020-12-31".to_owned(),
            replacement_advice: "Replace with a supported Wi-Fi 6 router receiving active security updates, or isolate on a guest VLAN.".to_owned(),
        },
        HardwareEolRecord {
            vendor: "Netgear".to_owned(),
            model_pattern: "R6250".to_owned(),
            eol_date: "2022-06-30".to_owned(),
            replacement_advice: "No further firmware fixes are expected; plan replacement or disable remote administration immediately.".to_owned(),
        },
        HardwareEolRecord {
            vendor: "D-Link".to_owned(),
            model_pattern: "DIR-815".to_owned(),
            eol_date: "2018-01-01".to_owned(),
            replacement_advice: "Retire this router or place it offline behind a supported firewall.".to_owned(),
        },
        HardwareEolRecord {
            vendor: "Synology".to_owned(),
            model_pattern: "DS213".to_owned(),
            eol_date: "2023-06-30".to_owned(),
            replacement_advice: "Restrict NAS access to LAN only (disable QuickConnect/port forwards) and plan hardware migration.".to_owned(),
        },
    ]
}

fn model_matches(model: &str, pattern: &str) -> bool {
    let m = model.trim().to_ascii_lowercase();
    let p = pattern.trim().to_ascii_lowercase();
    if p.is_empty() || m.is_empty() {
        return false;
    }
    if p == "*" {
        return true;
    }
    if let Some(prefix) = p.strip_suffix('*') {
        m.starts_with(prefix)
    } else {
        m == p || m.contains(&p)
    }
}

fn vendor_matches(asset_vendor: &str, rule_vendor: &str) -> bool {
    asset_vendor.trim().eq_ignore_ascii_case(rule_vendor.trim())
}

fn is_valid_ymd(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

/// Correlate hardware assets against offline advisories and EOL records using
/// an explicit `now_date_ymd` (`YYYY-MM-DD`).
pub fn correlate_hardware_assets(
    assets: &[HardwareAsset],
    advisories: &[HardwareAdvisory],
    eol_records: &[HardwareEolRecord],
    now_date_ymd: &str,
) -> Vec<HardwareAuditFinding> {
    let mut findings = Vec::new();

    for asset in assets {
        for adv in advisories {
            if !vendor_matches(&asset.vendor, &adv.vendor)
                || !model_matches(&asset.model, &adv.model_pattern)
            {
                continue;
            }

            let confidence = match asset.firmware_version.as_deref().map(str::trim) {
                Some(ver) if !ver.is_empty() => {
                    let matched = adv
                        .affected_versions
                        .iter()
                        .any(|v| v == "*" || v.trim().eq_ignore_ascii_case(ver));
                    if !matched {
                        continue;
                    }
                    HardwareMatchConfidence::ConfirmedVersion
                }
                _ => HardwareMatchConfidence::PossibleModelOnly,
            };

            let advice = match (confidence, &adv.fixed_version) {
                (HardwareMatchConfidence::ConfirmedVersion, Some(fixed)) => format!(
                    "Update {} {} firmware to {fixed} or newer. Keep admin pages off the internet.",
                    asset.vendor, asset.model
                ),
                (HardwareMatchConfidence::ConfirmedVersion, None) => format!(
                    "No fixed firmware recorded for {}. Isolate {} {} from the internet or enable LAN-Only mode until patched.",
                    adv.id, asset.vendor, asset.model
                ),
                (HardwareMatchConfidence::PossibleModelOnly, Some(fixed)) => format!(
                    "Check the installed firmware version on {} {}. If older than {fixed}, update immediately.",
                    asset.vendor, asset.model
                ),
                (HardwareMatchConfidence::PossibleModelOnly, None) => format!(
                    "Check the installed firmware version on {} {} and review advisory {}.",
                    asset.vendor, asset.model, adv.id
                ),
            };

            findings.push(HardwareAuditFinding {
                kind: HardwareFindingKind::FirmwareAdvisory,
                advisory_id: Some(adv.id.clone()),
                vendor: asset.vendor.clone(),
                model: asset.model.clone(),
                firmware_version: asset.firmware_version.clone(),
                kev: adv.kev,
                severity: adv.severity.clone(),
                confidence,
                summary: adv.summary.clone(),
                advice,
            });
        }

        for eol in eol_records {
            if !vendor_matches(&asset.vendor, &eol.vendor)
                || !model_matches(&asset.model, &eol.model_pattern)
            {
                continue;
            }
            if is_valid_ymd(now_date_ymd)
                && is_valid_ymd(&eol.eol_date)
                && now_date_ymd >= eol.eol_date.as_str()
            {
                findings.push(HardwareAuditFinding {
                    kind: HardwareFindingKind::EndOfLife,
                    advisory_id: None,
                    vendor: asset.vendor.clone(),
                    model: asset.model.clone(),
                    firmware_version: asset.firmware_version.clone(),
                    kev: false,
                    severity: "medium".to_owned(),
                    confidence: HardwareMatchConfidence::ConfirmedVersion,
                    summary: format!(
                        "{} {} reached end of security updates on {}.",
                        asset.vendor, asset.model, eol.eol_date
                    ),
                    advice: eol.replacement_advice.clone(),
                });
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_confirmed_version_possible_model_and_eol_matches() {
        let assets = vec![
            HardwareAsset {
                vendor: "TP-Link".to_owned(),
                model: "TL-WR841N".to_owned(),
                firmware_version: Some("3.16.9".to_owned()),
                category: IoTDeviceCategory::Router,
                user_confirmed: true,
            },
            HardwareAsset {
                vendor: "Reolink".to_owned(),
                model: "RLC-410".to_owned(),
                firmware_version: None,
                category: IoTDeviceCategory::Camera,
                user_confirmed: false,
            },
            HardwareAsset {
                vendor: "Synology".to_owned(),
                model: "DS923+".to_owned(),
                firmware_version: Some("7.2.2".to_owned()),
                category: IoTDeviceCategory::Nas,
                user_confirmed: true,
            },
        ];

        let advisories = vec![
            HardwareAdvisory {
                id: "CVE-2026-4001".to_owned(),
                vendor: "TP-Link".to_owned(),
                model_pattern: "TL-WR841N".to_owned(),
                affected_versions: vec!["3.16.9".to_owned()],
                fixed_version: Some("3.16.10".to_owned()),
                kev: true,
                severity: "critical".to_owned(),
                summary: "Command injection in web interface".to_owned(),
            },
            HardwareAdvisory {
                id: "CVE-2026-4002".to_owned(),
                vendor: "Reolink".to_owned(),
                model_pattern: "RLC-*".to_owned(),
                affected_versions: vec!["3.0.0".to_owned()],
                fixed_version: Some("3.1.0".to_owned()),
                kev: false,
                severity: "high".to_owned(),
                summary: "Authentication bypass on RTSP endpoint".to_owned(),
            },
            HardwareAdvisory {
                id: "CVE-2026-4003".to_owned(),
                vendor: "Synology".to_owned(),
                model_pattern: "DS923+".to_owned(),
                affected_versions: vec!["7.2.1".to_owned()],
                fixed_version: Some("7.2.2".to_owned()),
                kev: true,
                severity: "high".to_owned(),
                summary: "Patched DSM issue".to_owned(),
            },
        ];

        let eol = default_hardware_eol_catalog();
        let findings = correlate_hardware_assets(&assets, &advisories, &eol, "2026-12-23");

        // Patched Synology DS923+ 7.2.2 must produce zero findings.
        assert!(!findings.iter().any(|f| f.vendor == "Synology"));

        // TP-Link router produces both confirmed CVE/KEV match and EOL finding.
        let router_cve = findings
            .iter()
            .find(|f| f.advisory_id.as_deref() == Some("CVE-2026-4001"))
            .expect("router cve");
        assert_eq!(
            router_cve.confidence,
            HardwareMatchConfidence::ConfirmedVersion
        );
        assert!(router_cve.kev);
        assert!(router_cve.advice.contains("3.16.10"));

        assert!(findings
            .iter()
            .any(|f| f.kind == HardwareFindingKind::EndOfLife && f.vendor == "TP-Link"));

        // Reolink camera without firmware version produces possible model-only match.
        let cam_cve = findings
            .iter()
            .find(|f| f.advisory_id.as_deref() == Some("CVE-2026-4002"))
            .expect("camera possible cve");
        assert_eq!(
            cam_cve.confidence,
            HardwareMatchConfidence::PossibleModelOnly
        );
        assert!(cam_cve
            .advice
            .contains("Check the installed firmware version"));

        // Before the EOL date, no EOL finding is emitted.
        let pre_eol = correlate_hardware_assets(&assets, &[], &eol, "2019-01-01");
        assert!(pre_eol.is_empty());
    }
}
