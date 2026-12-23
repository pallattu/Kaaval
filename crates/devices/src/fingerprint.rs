//! Passive, offline IoT and smart-home device fingerprinting (`NK-1062`).
//!
//! Combines a bundled IEEE MAC OUI vendor table with pure parsers for passive
//! mDNS/Bonjour service records and SSDP headers. Never performs cloud lookups,
//! preserves user-assigned names verbatim, and labels uncertainty explicitly
//! when MAC randomization or missing signals prevent identification.

use std::fmt;

use crate::scanner::lookup_vendor;
use crate::MacAddr;

/// Coarse household device classification inferred from passive local signals.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum IoTDeviceCategory {
    Router,
    Camera,
    Printer,
    SmartTv,
    Speaker,
    SmartHub,
    Nas,
    ComputerOrPhone,
    #[default]
    Unknown,
}

impl IoTDeviceCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Router => "router",
            Self::Camera => "camera",
            Self::Printer => "printer",
            Self::SmartTv => "smart_tv",
            Self::Speaker => "speaker",
            Self::SmartHub => "smart_hub",
            Self::Nas => "nas",
            Self::ComputerOrPhone => "computer_or_phone",
            Self::Unknown => "unknown",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::Router => "Router",
            Self::Camera => "Camera",
            Self::Printer => "Printer",
            Self::SmartTv => "Smart TV",
            Self::Speaker => "Speaker",
            Self::SmartHub => "Smart Hub",
            Self::Nas => "NAS",
            Self::ComputerOrPhone => "Computer or Phone",
            Self::Unknown => "Unknown",
        }
    }
}

impl fmt::Display for IoTDeviceCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_label())
    }
}

/// Confidence level attached to a passive device fingerprint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FingerprintConfidence {
    High,
    Medium,
    Low,
    UncertainRandomizedMac,
}

impl FingerprintConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::UncertainRandomizedMac => "uncertain_randomized_mac",
        }
    }
}

/// Bundled offline IEEE OUI match with vendor name and typical category hint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OuiMatch {
    pub vendor: &'static str,
    pub category_hint: IoTDeviceCategory,
}

/// Look up vendor and typical device category from a bundled offline OUI table.
/// Always returns `None` for locally administered (randomized) MAC addresses.
pub fn lookup_iot_vendor(mac: MacAddr) -> Option<OuiMatch> {
    if mac.is_locally_administered() {
        return None;
    }
    let b = mac.octets();
    let prefix = [b[0], b[1], b[2]];
    let extended = match prefix {
        // Synology (NAS)
        [0x00, 0x11, 0x32] | [0x90, 0x09, 0xd0] => Some(OuiMatch {
            vendor: "Synology",
            category_hint: IoTDeviceCategory::Nas,
        }),
        // QNAP (NAS)
        [0x00, 0x08, 0x9b] | [0x24, 0x5e, 0xbe] => Some(OuiMatch {
            vendor: "QNAP",
            category_hint: IoTDeviceCategory::Nas,
        }),
        // Reolink (Camera)
        [0xec, 0x71, 0xdb] | [0x9c, 0x8e, 0xcd] => Some(OuiMatch {
            vendor: "Reolink",
            category_hint: IoTDeviceCategory::Camera,
        }),
        // Wyze (Camera)
        [0x2c, 0xaa, 0x8e] | [0xd0, 0x3f, 0x27] => Some(OuiMatch {
            vendor: "Wyze",
            category_hint: IoTDeviceCategory::Camera,
        }),
        // Hikvision (Camera)
        [0x28, 0x57, 0xbe] | [0x44, 0x19, 0xb6] | [0xc4, 0x2f, 0x90] => Some(OuiMatch {
            vendor: "Hikvision",
            category_hint: IoTDeviceCategory::Camera,
        }),
        // Ring (Camera / Doorbell)
        [0x00, 0x4b, 0xf3] | [0x34, 0x3e, 0xa4] | [0x50, 0xf5, 0xda] => Some(OuiMatch {
            vendor: "Ring",
            category_hint: IoTDeviceCategory::Camera,
        }),
        // Brother (Printer)
        [0x00, 0x1b, 0xa9] | [0x30, 0x05, 0x5c] | [0xd8, 0x9e, 0xf3] => Some(OuiMatch {
            vendor: "Brother",
            category_hint: IoTDeviceCategory::Printer,
        }),
        // HP (Printer)
        [0x00, 0x1f, 0x29] | [0x10, 0x60, 0x4b] | [0x3c, 0xd9, 0x2b] | [0x94, 0x57, 0xa5] => {
            Some(OuiMatch {
                vendor: "HP",
                category_hint: IoTDeviceCategory::Printer,
            })
        }
        // Epson (Printer)
        [0x00, 0x00, 0x48] | [0x00, 0x26, 0xab] | [0x64, 0xeb, 0x8c] => Some(OuiMatch {
            vendor: "Epson",
            category_hint: IoTDeviceCategory::Printer,
        }),
        // Canon (Printer)
        [0x00, 0x1e, 0x8f] | [0x18, 0x0c, 0xac] | [0x88, 0x87, 0x17] => Some(OuiMatch {
            vendor: "Canon",
            category_hint: IoTDeviceCategory::Printer,
        }),
        // Philips Hue (Smart Hub)
        [0x00, 0x17, 0x88] | [0xec, 0xb5, 0xfa] => Some(OuiMatch {
            vendor: "Philips Hue",
            category_hint: IoTDeviceCategory::SmartHub,
        }),
        // ASUS (Router)
        [0x04, 0x92, 0x26] | [0x2c, 0x4d, 0x54] | [0xac, 0x9e, 0x17] | [0xf0, 0x79, 0x59] => {
            Some(OuiMatch {
                vendor: "ASUS",
                category_hint: IoTDeviceCategory::Router,
            })
        }
        _ => None,
    };
    if extended.is_some() {
        return extended;
    }

    lookup_vendor(mac).map(|vendor| {
        let category_hint = match vendor {
            "Sonos" => IoTDeviceCategory::Speaker,
            "Roku" => IoTDeviceCategory::SmartTv,
            "TP-Link" | "Netgear" | "Ubiquiti" => IoTDeviceCategory::Router,
            "Smart Home (IoT)" => IoTDeviceCategory::SmartHub,
            "Apple" | "Intel" | "Microsoft" => IoTDeviceCategory::ComputerOrPhone,
            "Samsung" | "LG" => IoTDeviceCategory::SmartTv,
            "Google / Nest" | "Amazon" => IoTDeviceCategory::Speaker,
            _ => IoTDeviceCategory::Unknown,
        };
        OuiMatch {
            vendor,
            category_hint,
        }
    })
}

/// Passive mDNS/Bonjour service announcement parsed locally.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MdnsServiceRecord {
    pub instance_name: String,
    pub service_type: String,
    pub category_hint: IoTDeviceCategory,
    pub txt_model: Option<String>,
}

/// Parse a single mDNS service line such as:
/// `Living Room TV._googlecast._tcp.local. md=SHIELD Android TV`
pub fn parse_mdns_service_line(line: &str) -> Option<MdnsServiceRecord> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let service_patterns: &[(&str, IoTDeviceCategory)] = &[
        ("_hap._tcp", IoTDeviceCategory::SmartHub),
        ("_matter._tcp", IoTDeviceCategory::SmartHub),
        ("_googlecast._tcp", IoTDeviceCategory::SmartTv),
        ("_airplay._tcp", IoTDeviceCategory::SmartTv),
        ("_raop._tcp", IoTDeviceCategory::Speaker),
        ("_ipp._tcp", IoTDeviceCategory::Printer),
        ("_printer._tcp", IoTDeviceCategory::Printer),
        ("_smb._tcp", IoTDeviceCategory::Nas),
        ("_rtsp._tcp", IoTDeviceCategory::Camera),
    ];

    let lower = trimmed.to_ascii_lowercase();
    for (svc, cat) in service_patterns {
        if let Some(pos) = lower.find(svc) {
            let instance_raw = trimmed[..pos].trim().trim_end_matches('.');
            let instance_name = if instance_raw.is_empty() {
                "Unnamed service".to_owned()
            } else {
                instance_raw.to_owned()
            };
            let txt_model = extract_txt_kv(trimmed, "md=")
                .or_else(|| extract_txt_kv(trimmed, "model="))
                .or_else(|| extract_txt_kv(trimmed, "ty="));
            return Some(MdnsServiceRecord {
                instance_name,
                service_type: (*svc).to_owned(),
                category_hint: *cat,
                txt_model,
            });
        }
    }
    None
}

fn extract_txt_kv(line: &str, key: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let pos = lower.find(key)?;
    let val_start = pos + key.len();
    let rest = &line[val_start..];
    let val = rest.split([';', '\t']).next().unwrap_or(rest).trim();
    (!val.is_empty()).then(|| val.to_owned())
}

/// Passive SSDP `NOTIFY` or `M-SEARCH` HTTP header block.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SsdpAnnouncement {
    pub server: Option<String>,
    pub st: Option<String>,
    pub usn: Option<String>,
    pub location: Option<String>,
    pub category_hint: IoTDeviceCategory,
}

/// Parse raw SSDP headers offline into structured metadata and a category hint.
pub fn parse_ssdp_headers(raw: &str) -> SsdpAnnouncement {
    let mut ann = SsdpAnnouncement {
        server: None,
        st: None,
        usn: None,
        location: None,
        category_hint: IoTDeviceCategory::Unknown,
    };
    for line in raw.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key_up = key.trim().to_ascii_uppercase();
        let value = val.trim();
        if value.is_empty() {
            continue;
        }
        match key_up.as_str() {
            "SERVER" => ann.server = Some(value.to_owned()),
            "ST" | "NT" => ann.st = Some(value.to_owned()),
            "USN" => ann.usn = Some(value.to_owned()),
            "LOCATION" => ann.location = Some(value.to_owned()),
            _ => {}
        }
    }

    let combined = format!(
        "{} {} {}",
        ann.server.as_deref().unwrap_or(""),
        ann.st.as_deref().unwrap_or(""),
        ann.usn.as_deref().unwrap_or("")
    )
    .to_ascii_lowercase();

    ann.category_hint = if combined.contains("internetgatewaydevice")
        || combined.contains("wandevice")
        || combined.contains("router")
    {
        IoTDeviceCategory::Router
    } else if combined.contains("mediarenderer")
        || combined.contains("smarttv")
        || combined.contains("roku")
        || combined.contains("webos")
        || combined.contains("tizen")
    {
        IoTDeviceCategory::SmartTv
    } else if combined.contains("printer") || combined.contains("ipp") {
        IoTDeviceCategory::Printer
    } else if combined.contains("ipcamera")
        || combined.contains("networkcamera")
        || combined.contains("onvif")
    {
        IoTDeviceCategory::Camera
    } else if combined.contains("sonos") || combined.contains("speaker") {
        IoTDeviceCategory::Speaker
    } else if combined.contains("synology")
        || combined.contains("qnap")
        || combined.contains("mediaserver")
    {
        IoTDeviceCategory::Nas
    } else if combined.contains("hue")
        || combined.contains("bridge")
        || combined.contains("smarthub")
    {
        IoTDeviceCategory::SmartHub
    } else {
        IoTDeviceCategory::Unknown
    };
    ann
}

/// Passive fingerprint summary combining OUI, mDNS, SSDP, and optional user name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceFingerprint {
    /// Preserves the manual user-assigned name verbatim whenever provided.
    pub display_name: String,
    pub preserved_manual_name: bool,
    pub vendor: Option<&'static str>,
    pub model_hint: Option<String>,
    pub category: IoTDeviceCategory,
    pub confidence: FingerprintConfidence,
    pub is_randomized_mac: bool,
    pub signals: Vec<String>,
    pub note: String,
}

/// Combine passive local OUI, mDNS, and SSDP observations without cloud lookups.
pub fn fingerprint_device(
    mac: Option<MacAddr>,
    manual_name: Option<&str>,
    mdns_records: &[MdnsServiceRecord],
    ssdp_headers: &[SsdpAnnouncement],
) -> DeviceFingerprint {
    let is_randomized_mac = mac.is_some_and(|m| m.is_locally_administered());
    let oui = mac.and_then(lookup_iot_vendor);

    let mut signals = Vec::new();
    let mut category_from_service: Option<IoTDeviceCategory> = None;
    let mut model_hint: Option<String> = None;

    if let Some(m) = oui {
        signals.push(format!("OUI: {} ({})", m.vendor, m.category_hint));
    } else if is_randomized_mac {
        signals.push("MAC: locally administered (randomized)".to_owned());
    }

    for rec in mdns_records {
        signals.push(format!("mDNS: {}", rec.service_type));
        if category_from_service.is_none() && rec.category_hint != IoTDeviceCategory::Unknown {
            category_from_service = Some(rec.category_hint);
        }
        if model_hint.is_none() {
            model_hint = rec.txt_model.clone();
        }
    }

    for ssdp in ssdp_headers {
        if let Some(ref st) = ssdp.st {
            signals.push(format!("SSDP: {st}"));
        } else if let Some(ref srv) = ssdp.server {
            signals.push(format!("SSDP: {srv}"));
        }
        if category_from_service.is_none() && ssdp.category_hint != IoTDeviceCategory::Unknown {
            category_from_service = Some(ssdp.category_hint);
        }
        if model_hint.is_none() {
            model_hint = ssdp.server.clone();
        }
    }

    let category = category_from_service
        .or_else(|| oui.map(|o| o.category_hint))
        .unwrap_or(IoTDeviceCategory::Unknown);

    let has_service_signal = !mdns_records.is_empty() || !ssdp_headers.is_empty();
    let (confidence, note) = if is_randomized_mac && !has_service_signal {
        (
            FingerprintConfidence::UncertainRandomizedMac,
            "Randomized/private MAC address with no passive mDNS or SSDP records.".to_owned(),
        )
    } else if is_randomized_mac {
        (
            FingerprintConfidence::Low,
            "Randomized/private MAC address; classification relies on passive service hints only."
                .to_owned(),
        )
    } else if oui.is_some() && category_from_service.is_some() {
        (
            FingerprintConfidence::High,
            "Matched both offline OUI vendor prefix and passive local service record.".to_owned(),
        )
    } else if category_from_service.is_some() {
        (
            FingerprintConfidence::Medium,
            "Matched passive local mDNS or SSDP service record.".to_owned(),
        )
    } else if oui.is_some() {
        (
            FingerprintConfidence::Low,
            "Matched offline OUI prefix only; no mDNS or SSDP details observed.".to_owned(),
        )
    } else {
        (
            FingerprintConfidence::Low,
            "Insufficient passive signals to identify device vendor or type.".to_owned(),
        )
    };

    let manual_trimmed = manual_name.map(str::trim).filter(|s| !s.is_empty());
    let (display_name, preserved_manual_name) = if let Some(custom) = manual_trimmed {
        (custom.to_owned(), true)
    } else if let Some(o) = oui {
        if category != IoTDeviceCategory::Unknown {
            (format!("{} {}", o.vendor, category.display_label()), false)
        } else {
            (format!("{} device", o.vendor), false)
        }
    } else if let Some(rec) = mdns_records.first() {
        (rec.instance_name.clone(), false)
    } else if category != IoTDeviceCategory::Unknown {
        (category.display_label().to_owned(), false)
    } else {
        ("Unknown device".to_owned(), false)
    };

    DeviceFingerprint {
        display_name,
        preserved_manual_name,
        vendor: oui.map(|o| o.vendor),
        model_hint,
        category,
        confidence,
        is_randomized_mac,
        signals,
        note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_nas_printer_camera_tv_and_router_offline() {
        let syn_mac = MacAddr::parse("00:11:32:aa:bb:cc").unwrap();
        let mdns = [parse_mdns_service_line("HomeNAS._smb._tcp.local. model=DS923+").unwrap()];
        let fp = fingerprint_device(Some(syn_mac), None, &mdns, &[]);
        assert_eq!(fp.vendor, Some("Synology"));
        assert_eq!(fp.category, IoTDeviceCategory::Nas);
        assert_eq!(fp.confidence, FingerprintConfidence::High);
        assert_eq!(fp.model_hint.as_deref(), Some("DS923+"));
        assert!(!fp.preserved_manual_name);

        let printer_mdns =
            [
                parse_mdns_service_line("Office Laser._ipp._tcp.local. ty=Brother HL-L2350DW")
                    .unwrap(),
            ];
        let br_mac = MacAddr::parse("00:1b:a9:11:22:33").unwrap();
        let p_fp = fingerprint_device(Some(br_mac), None, &printer_mdns, &[]);
        assert_eq!(p_fp.vendor, Some("Brother"));
        assert_eq!(p_fp.category, IoTDeviceCategory::Printer);
        assert_eq!(p_fp.model_hint.as_deref(), Some("Brother HL-L2350DW"));

        let cam_mac = MacAddr::parse("ec:71:db:01:02:03").unwrap();
        let cam_mdns = [parse_mdns_service_line("PorchCam._rtsp._tcp.local.").unwrap()];
        let c_fp = fingerprint_device(Some(cam_mac), None, &cam_mdns, &[]);
        assert_eq!(c_fp.category, IoTDeviceCategory::Camera);
        assert_eq!(c_fp.vendor, Some("Reolink"));

        let ssdp = parse_ssdp_headers(
            "NOTIFY * HTTP/1.1\r\n\
             SERVER: Linux/4.19 UPnP/1.0 RouterOS/7.0\r\n\
             ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
             USN: uuid:1234::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
             LOCATION: http://192.0.2.1:5000/rootDesc.xml\r\n",
        );
        assert_eq!(ssdp.category_hint, IoTDeviceCategory::Router);
        let r_fp = fingerprint_device(None, Some("Hallway Main Router"), &[], &[ssdp]);
        assert_eq!(r_fp.display_name, "Hallway Main Router");
        assert!(r_fp.preserved_manual_name);
        assert_eq!(r_fp.category, IoTDeviceCategory::Router);
        assert_eq!(r_fp.confidence, FingerprintConfidence::Medium);
    }

    #[test]
    fn flags_randomized_mac_and_missing_signals_honestly() {
        let rand_mac = MacAddr::parse("da:11:22:33:44:55").unwrap();
        assert!(rand_mac.is_locally_administered());
        assert!(lookup_iot_vendor(rand_mac).is_none());

        let fp = fingerprint_device(Some(rand_mac), None, &[], &[]);
        assert_eq!(fp.confidence, FingerprintConfidence::UncertainRandomizedMac);
        assert!(fp.is_randomized_mac);
        assert_eq!(fp.category, IoTDeviceCategory::Unknown);
        assert!(fp.note.contains("Randomized"));

        let fp_with_cast = fingerprint_device(
            Some(rand_mac),
            Some("Guest TV"),
            &[parse_mdns_service_line("TV._googlecast._tcp.local.").unwrap()],
            &[],
        );
        assert_eq!(fp_with_cast.display_name, "Guest TV");
        assert!(fp_with_cast.preserved_manual_name);
        assert_eq!(fp_with_cast.category, IoTDeviceCategory::SmartTv);
        assert_eq!(fp_with_cast.confidence, FingerprintConfidence::Low);

        let unknown_fp = fingerprint_device(None, None, &[], &[]);
        assert_eq!(unknown_fp.category, IoTDeviceCategory::Unknown);
        assert_eq!(unknown_fp.confidence, FingerprintConfidence::Low);
    }
}
