//! Local guided household Wi-Fi and account hygiene checklist (`NK-1069`).
//!
//! Persists checked item IDs locally in SQLite (`household_hygiene_checklist_v1`)
//! with zero telemetry or cloud accounts.

use std::collections::BTreeSet;

/// SQLite settings key storing completed checklist item IDs.
pub const HYGIENE_CHECKLIST_SETTING: &str = "household_hygiene_checklist_v1";

/// Static description of one household security hygiene practice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HygieneChecklistItem {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
}

/// Rendered row for `/privacy`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HygieneChecklistViewItem {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub checked: bool,
}

/// Curated household Wi-Fi and account hygiene checklist items (`NK-1069`).
pub const HOUSEHOLD_CHECKLIST_ITEMS: &[HygieneChecklistItem] = &[
    HygieneChecklistItem {
        id: "router_admin_password",
        title: "Rotate router admin password",
        description: "Replace any default ISP or manufacturer router password with a unique password stored safely offline.",
    },
    HygieneChecklistItem {
        id: "wifi_wpa3_wpa2_aes",
        title: "Use WPA3 or WPA2-AES Wi-Fi security",
        description: "Disable legacy WEP, TKIP, and WPS push-button setup on your home router.",
    },
    HygieneChecklistItem {
        id: "guest_wifi_separation",
        title: "Separate guest and IoT Wi-Fi networks",
        description: "Keep visitor phones and smart-home gadgets off the same LAN segment as family computers and NAS drives.",
    },
    HygieneChecklistItem {
        id: "auto_os_updates",
        title: "Enable automatic OS and browser updates",
        description: "Keep phones, laptops, tablets, and routers patching security flaws automatically.",
    },
    HygieneChecklistItem {
        id: "offline_backups",
        title: "Maintain an offline backup",
        description: "Back up important family photos and Kaaval settings to an encrypted external drive stored unplugged.",
    },
    HygieneChecklistItem {
        id: "mfa_primary_accounts",
        title: "Turn on MFA for email and financial accounts",
        description: "Use an authenticator app or hardware security key on primary email, banking, and password-manager logins.",
    },
];

/// Parse comma-separated checked item IDs, keeping only known IDs.
pub fn parse_checked_ids(raw: &str) -> BTreeSet<String> {
    let valid: BTreeSet<&str> = HOUSEHOLD_CHECKLIST_ITEMS.iter().map(|i| i.id).collect();
    raw.split(',')
        .map(str::trim)
        .filter(|id| valid.contains(id))
        .map(ToOwned::to_owned)
        .collect()
}

/// Serialize known checked item IDs deterministically.
pub fn serialize_checked_ids(ids: &BTreeSet<String>) -> String {
    HOUSEHOLD_CHECKLIST_ITEMS
        .iter()
        .filter(|item| ids.contains(item.id))
        .map(|item| item.id)
        .collect::<Vec<_>>()
        .join(",")
}

/// Build display rows and `(completed_count, total_count)`.
pub fn build_checklist_view(raw: &str) -> (Vec<HygieneChecklistViewItem>, usize, usize) {
    let checked = parse_checked_ids(raw);
    let rows: Vec<HygieneChecklistViewItem> = HOUSEHOLD_CHECKLIST_ITEMS
        .iter()
        .map(|item| HygieneChecklistViewItem {
            id: item.id,
            title: item.title,
            description: item.description,
            checked: checked.contains(item.id),
        })
        .collect();
    let done = rows.iter().filter(|r| r.checked).count();
    let total = rows.len();
    (rows, done, total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_known_checklist_items_and_ignores_unknown_ids() {
        let parsed = parse_checked_ids("router_admin_password,bogus_id,mfa_primary_accounts");
        assert_eq!(parsed.len(), 2);
        let serialized = serialize_checked_ids(&parsed);
        assert_eq!(serialized, "router_admin_password,mfa_primary_accounts");

        let (rows, done, total) = build_checklist_view(&serialized);
        assert_eq!(done, 2);
        assert_eq!(total, 6);
        assert!(
            rows.iter()
                .find(|r| r.id == "router_admin_password")
                .unwrap()
                .checked
        );
        assert!(
            !rows
                .iter()
                .find(|r| r.id == "offline_backups")
                .unwrap()
                .checked
        );

        // Reset clears all items cleanly.
        let (_, reset_done, _) = build_checklist_view("");
        assert_eq!(reset_done, 0);
    }
}
