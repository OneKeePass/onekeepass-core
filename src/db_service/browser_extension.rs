// Browser extension credential lookup helpers (desktop only).
//
// Passkey types and functions have moved to [`super::passkey`] which is
// compiled on all platforms.  This module re-exports the types that existing
// desktop callers referenced via `browser_extension::`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::constants::entry_keyvalue_key::PASSWORD;
use crate::constants::entry_keyvalue_key::USER_NAME;
use crate::db_content::KeepassFile;
use crate::db_service::{call_kdbx_context_mut_action, call_main_content_action, KdbxContext};
use crate::error::Error;
use crate::error::Result;
use crate::form_data::EntrySummary;
use crate::util;

use super::autofill::EntryMatchFilter;
use uuid::Uuid;

// NOTE: To use these macros in this module, we need to import all fns used
// inside the macro expansion as well.
use crate::main_content_action;

// Re-export passkey types for backward compatibility with desktop callers that
// previously imported them from this module.
pub use super::passkey::{
    create_and_store_passkey, find_matching_passkeys, get_db_groups, get_db_name,
    get_group_entries, get_passkey_for_assertion, store_passkey_entry, EntryBasicInfo, GroupInfo,
    PasskeyEntry, PasskeyStorageInfo, PasskeyStoreOutcome, PasskeySummary,
};

// ─────────────────────────────────────────────────────────────────────────────
// Browser credential lookup (URL-based, non-passkey)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Default, Serialize, Debug)]
pub struct MatchedDbEntries {
    db_name: String,
    db_key: String,
    entry_summaries: Vec<EntrySummary>,
}

struct RankedDbEntries {
    db_name: String,
    db_key: String,
    entries: Vec<super::autofill::RankedEntrySummary>,
}

#[derive(Default, Serialize, Debug)]
pub struct BrowserExtensionCustomIcon {
    custom_icon_uuid: String,
    data_base64: String,
    mime_type: String,
}

#[derive(Default, Serialize, Debug)]
pub struct BasicEntryCredentialInfo {
    username: Option<String>,
    password: Option<String>,
}

// Which of the URL matches the browser extension is offered. The user picks this in
// the desktop app settings; mobile autofill does not use it.
#[derive(Clone, Copy, Default, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UrlMatchRule {
    // Only exact host matches when any enabled database has one, otherwise the
    // matches that share the registrable domain
    #[default]
    PreferExactHost,
    // Every match that shares the registrable domain, exact host matches first
    WholeDomain,
}

// Which list the browser extension asks for: the password list for a login form, or
// the 2FA code list for a code field
#[derive(Clone, Copy, Default, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BrowserEntryListKind {
    // Matched entries except passkey-only ones
    #[default]
    Login,
    // Matched entries that have a TOTP code to fill
    Otp,
}

impl BrowserEntryListKind {
    fn match_filter(self) -> EntryMatchFilter {
        match self {
            BrowserEntryListKind::Login => EntryMatchFilter::BrowserLogin,
            BrowserEntryListKind::Otp => EntryMatchFilter::BrowserOtp,
        }
    }
}

// The current TOTP code of an entry as sent to the browser extension. The otp url and
// its secret are never part of it
#[derive(Serialize, Debug)]
pub struct BrowserOtpCode {
    token: String,
    ttl: u64,
    period: u64,
}

pub fn find_matching_in_enabled_db_entries(
    enabled_db_keys: &Vec<String>,
    input_url: &str,
    match_rule: UrlMatchRule,
    list_kind: BrowserEntryListKind,
) -> Result<Vec<MatchedDbEntries>> {
    let filter = list_kind.match_filter();
    let databases: Vec<_> = enabled_db_keys
        .iter()
        .filter_map(|db_key| find_matching_entries_in_db(db_key, input_url, filter).ok())
        .collect();

    // Prefer exact hosts across the whole request, not independently per vault.
    // Keep related-domain fallback only when no enabled vault has an exact match,
    // so SSO flows with a different login host still work. Field source breaks ties
    // within a vault but must not discard explicit Additional URLs matches.
    // With WholeDomain nothing is dropped; each vault's list stays ordered by rank.
    let best_host_strength = match match_rule {
        UrlMatchRule::PreferExactHost => databases
            .iter()
            .flat_map(|db| db.entries.iter().map(|(rank, _)| rank.0))
            .min(),
        UrlMatchRule::WholeDomain => None,
    };

    Ok(databases
        .into_iter()
        .map(|db| MatchedDbEntries {
            db_name: db.db_name,
            db_key: db.db_key,
            entry_summaries: db
                .entries
                .into_iter()
                .filter(|(rank, _)| best_host_strength.map_or(true, |best| rank.0 == best))
                .map(|(_, summary)| summary)
                .collect(),
        })
        .collect())
}

// For now we retreive only the username and password for browser extension use
pub fn basic_entry_credential_info(
    db_key: &str,
    entry_uuid: &Uuid,
) -> Result<BasicEntryCredentialInfo> {
    let action = |k: &KeepassFile| match k.root.entry_by_id(entry_uuid) {
        Some(e) => {
            let info = BasicEntryCredentialInfo {
                username: e.find_kv_field_value(USER_NAME).clone(),
                password: e.find_kv_field_value(PASSWORD).clone(),
            };
            Ok(info)
        }
        None => Err(Error::NotFound(format!(
            "No entry is found for the id {}",
            entry_uuid
        ))),
    };

    main_content_action!(db_key, action)
}

// The entry's current TOTP code for a 2FA code fill. The code comes from the same otp
// field the entry list shows (Entry::list_otp_token_data). An error when the entry has
// no such field, so the extension never fills an empty or guessed code
pub fn browser_entry_current_otp(db_key: &str, entry_uuid: &Uuid) -> Result<BrowserOtpCode> {
    let action = |k: &KeepassFile| {
        let entry = k.root.entry_by_id(entry_uuid).ok_or_else(|| {
            Error::NotFound(format!("No entry is found for the id {}", entry_uuid))
        })?;

        let (_field_name, data) = entry.list_otp_token_data().ok_or_else(|| {
            Error::NotFound(format!("No one-time password is found for the entry id {}", entry_uuid))
        })?;

        Ok(BrowserOtpCode {
            token: data.token,
            ttl: data.ttl,
            period: data.period,
        })
    };

    main_content_action!(db_key, action)
}

pub fn custom_icon_for_browser_extension(
    db_key: &str,
    custom_icon_uuid: &str,
) -> Result<BrowserExtensionCustomIcon> {
    let custom_icon_uuid = custom_icon_uuid.to_string();
    let action = move |k: &KeepassFile| {
        let icon = crate::custom_icons::get_custom_icon(k, &custom_icon_uuid)?;
        Ok(BrowserExtensionCustomIcon {
            custom_icon_uuid: custom_icon_uuid.clone(),
            data_base64: STANDARD.encode(&icon.data),
            mime_type: "image/png".to_string(),
        })
    };

    main_content_action!(db_key, action)
}

// Retain the shared matcher's ranks until all enabled databases are collected.
// The browser then chooses the strongest host matches across those databases.
fn find_matching_entries_in_db(
    db_key: &str,
    input_url: &str,
    filter: EntryMatchFilter,
) -> Result<RankedDbEntries> {
    let entries = super::autofill::find_ranked_matching_entries(db_key, input_url, filter)?;
    Ok(RankedDbEntries {
        db_name: get_db_name(db_key)?,
        db_key: db_key.to_string(),
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::entry_keyvalue_key::{
        ADDITIONAL_URLS, KPEX_PASSKEY_CREDENTIAL_ID, OTP, TITLE, URL,
    };
    use crate::db::KdbxFile;
    use crate::db_content::{Entry, Group, KeyValue};

    // Populate only the in-memory content used by matching. No passwords or disk IO.
    struct TestDb(String);

    impl TestDb {
        fn new(entries: &[(&str, &str, &str)]) -> Self {
            let entries: Vec<Vec<(&str, &str)>> = entries
                .iter()
                .map(|(title, url, additional)| {
                    vec![(TITLE, *title), (URL, *url), (ADDITIONAL_URLS, *additional)]
                })
                .collect();
            Self::with_fields(&entries)
        }

        // One Login entry per item, each with the given field values set
        fn with_fields(entries: &[Vec<(&str, &str)>]) -> Self {
            let key = format!("autofill-test-{}", Uuid::new_v4());
            let mut content = KeepassFile::new();
            let group = Group::new_with_id();
            let root = group.uuid;
            content.root.set_root_uuid(root);
            content.root.insert_to_all_groups(group);
            for fields in entries {
                let mut entry = Entry::new_login_entry(Some(&root));
                for (name, value) in fields {
                    entry
                        .entry_field
                        .insert_key_value(KeyValue::from((*name).into(), (*value).into(), false));
                }
                content.insert_entry(entry).unwrap();
            }
            crate::db_service::insert_kdbx_for_test(KdbxFile {
                database_file_name: key.clone(),
                keepass_main_content: Some(content),
                ..KdbxFile::default()
            });
            Self(key)
        }
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            crate::db_service::main_store()
                .lock()
                .unwrap()
                .remove(&self.0);
        }
    }

    fn titles(dbs: &[&TestDb], url: &str) -> Vec<String> {
        titles_with_rule(dbs, url, UrlMatchRule::PreferExactHost)
    }

    fn titles_with_rule(dbs: &[&TestDb], url: &str, rule: UrlMatchRule) -> Vec<String> {
        titles_of_kind(dbs, url, rule, BrowserEntryListKind::Login)
    }

    fn titles_of_kind(
        dbs: &[&TestDb],
        url: &str,
        rule: UrlMatchRule,
        kind: BrowserEntryListKind,
    ) -> Vec<String> {
        let keys = dbs.iter().map(|db| db.0.clone()).collect();
        let mut titles: Vec<_> = find_matching_in_enabled_db_entries(&keys, url, rule, kind)
            .unwrap()
            .into_iter()
            .flat_map(|db| db.entry_summaries)
            .filter_map(|entry| entry.title)
            .collect();
        titles.sort();
        titles
    }

    #[test]
    fn exact_host_suggestions_distinguish_apex_and_sibling_subdomains() {
        let db = TestDb::new(&[
            ("apex", "https://example.com/", ""),
            ("mail", "https://mail.example.com/", ""),
            ("admin", "https://admin.example.com/", ""),
        ]);
        assert_eq!(titles(&[&db], "https://example.com/login"), ["apex"]);
        assert_eq!(titles(&[&db], "https://mail.example.com/auth"), ["mail"]);
        assert_eq!(titles(&[&db], "https://admin.example.com/"), ["admin"]);
    }

    #[test]
    fn exact_host_preference_applies_across_all_enabled_databases() {
        let broad = TestDb::new(&[("apex", "https://example.com/", "")]);
        let exact = TestDb::new(&[("mail", "https://mail.example.com/", "")]);
        assert_eq!(
            titles(&[&broad, &exact], "https://mail.example.com/"),
            ["mail"]
        );
        assert_eq!(
            titles(&[&exact, &broad], "https://mail.example.com/"),
            ["mail"]
        );
    }

    #[test]
    fn explicit_additional_host_is_kept_alongside_exact_primary_urls() {
        let db = TestDb::new(&[
            (
                "explicit",
                "https://example.com/",
                "https://mail.example.com/login",
            ),
            ("primary", "https://mail.example.com/", ""),
            ("sibling", "https://admin.example.com/", ""),
        ]);
        assert_eq!(
            titles(&[&db], "https://mail.example.com/"),
            ["explicit", "primary"]
        );
    }

    #[test]
    fn related_domain_fallback_preserves_sso_when_no_exact_host_is_saved() {
        let first = TestDb::new(&[("www", "https://www.example.com/", "")]);
        let second = TestDb::new(&[("account", "https://account.example.com/", "")]);
        assert_eq!(
            titles(&[&first, &second], "https://login.example.com/transient"),
            ["account", "www"]
        );
        assert!(titles(&[&first, &second], "http://login.example.com/").is_empty());
        assert!(titles(&[&first, &second], "https://example.com.evil.test/").is_empty());
    }

    #[test]
    fn www_and_bare_host_count_as_exact_match() {
        let db = TestDb::new(&[
            ("www", "https://www.example.com/", ""),
            ("bare", "https://example.com/", ""),
            ("mail", "https://mail.example.com/", ""),
        ]);
        assert_eq!(titles(&[&db], "https://example.com/login"), ["bare", "www"]);
        assert_eq!(titles(&[&db], "https://www.example.com/"), ["bare", "www"]);
        // www is only stripped as a whole leading label
        assert_eq!(titles(&[&db], "https://mail.example.com/"), ["mail"]);
    }

    #[test]
    fn www_rule_keeps_scheme_and_lookalike_checks() {
        let db = TestDb::new(&[("www", "https://www.example.com/", "")]);
        assert!(titles(&[&db], "http://example.com/").is_empty());
        assert!(titles(&[&db], "https://www.example.com.evil.test/").is_empty());
        assert!(titles(&[&db], "https://wwwexample.com/").is_empty());
    }

    #[test]
    fn whole_domain_rule_keeps_every_related_match() {
        let db = TestDb::new(&[
            ("apex", "https://example.com/", ""),
            ("mail", "https://mail.example.com/", ""),
            ("admin", "https://admin.example.com/", ""),
        ]);
        assert_eq!(
            titles_with_rule(&[&db], "https://mail.example.com/", UrlMatchRule::WholeDomain),
            ["admin", "apex", "mail"]
        );
    }

    #[test]
    fn whole_domain_rule_orders_exact_host_first() {
        let db = TestDb::new(&[
            ("apex", "https://example.com/", ""),
            ("mail", "https://mail.example.com/", ""),
        ]);
        let keys = vec![db.0.clone()];
        let ordered: Vec<_> = find_matching_in_enabled_db_entries(
            &keys,
            "https://mail.example.com/",
            UrlMatchRule::WholeDomain,
            BrowserEntryListKind::Login,
        )
        .unwrap()
        .into_iter()
        .flat_map(|db| db.entry_summaries)
        .filter_map(|entry| entry.title)
        .collect();
        assert_eq!(ordered, ["mail", "apex"]);
    }

    #[test]
    fn url_match_rule_serializes_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&UrlMatchRule::PreferExactHost).unwrap(),
            "\"prefer_exact_host\""
        );
        assert_eq!(
            serde_json::from_str::<UrlMatchRule>("\"whole_domain\"").unwrap(),
            UrlMatchRule::WholeDomain
        );
    }

    // A passkey entry the user deleted (moved to the recycle bin) must not be offered
    // for sign in. Covers the bin created by the first delete, and an entry deleted
    // together with its group
    #[test]
    fn passkey_list_leaves_out_deleted_entries() {
        use crate::constants::entry_keyvalue_key::KPEX_PASSKEY_RELYING_PARTY;

        let passkey = |title: &'static str, cred: &'static str| {
            vec![
                (TITLE, title),
                (KPEX_PASSKEY_RELYING_PARTY, "webauthn.io"),
                (KPEX_PASSKEY_CREDENTIAL_ID, cred),
            ]
        };
        let db = TestDb::with_fields(&[passkey("kept", "cred-1"), passkey("deleted", "cred-2")]);
        let keys = vec![db.0.clone()];
        let listed = |keys: &Vec<String>| -> Vec<String> {
            let mut ids: Vec<String> = find_matching_passkeys(keys, "webauthn.io", &[])
                .unwrap()
                .into_iter()
                .map(|p| p.credential_id_b64url)
                .collect();
            ids.sort();
            ids
        };
        assert_eq!(listed(&keys), vec!["cred-1", "cred-2"]);

        let deleted_uuid = find_matching_passkeys(&keys, "webauthn.io", &[])
            .unwrap()
            .into_iter()
            .find(|p| p.credential_id_b64url == "cred-2")
            .map(|p| Uuid::parse_str(&p.entry_uuid).unwrap())
            .unwrap();
        {
            let mut store = crate::db_service::main_store().lock().unwrap();
            let kdbx = store.get_mut(&db.0).unwrap();
            kdbx.kdbx_file.keepass_main_content
                .as_mut()
                .unwrap()
                .root
                .move_entry_to_recycle_bin(deleted_uuid)
                .unwrap();
        }
        assert_eq!(listed(&keys), vec!["cred-1"]);
    }

    // The passkey list shows an entry as the password list does: its own title and
    // icon, under its database's name
    #[test]
    fn passkey_list_carries_entry_title_icon_and_db_name() {
        use crate::constants::entry_keyvalue_key::KPEX_PASSKEY_RELYING_PARTY;

        let db = TestDb::with_fields(&[vec![
            (TITLE, "My webauthn login"),
            (KPEX_PASSKEY_RELYING_PARTY, "webauthn.io"),
            (KPEX_PASSKEY_CREDENTIAL_ID, "cred-1"),
        ]]);
        let icon = Uuid::new_v4();
        {
            let mut store = crate::db_service::main_store().lock().unwrap();
            let content = store
                .get_mut(&db.0)
                .unwrap()
                .kdbx_file
                .keepass_main_content
                .as_mut()
                .unwrap();
            content.meta.database_name = "Passkey test db".into();
            let entry_uuid = *content.root.all_entries().keys().next().unwrap();
            let entry = content.root.entry_by_id_mut(&entry_uuid).unwrap();
            entry.icon_id = 12;
            entry.custom_icon_uuid = Some(icon);
        }
        let summaries = find_matching_passkeys(&[db.0.clone()], "webauthn.io", &[]).unwrap();
        assert_eq!(summaries.len(), 1);
        let summary = &summaries[0];
        assert_eq!(summary.title, "My webauthn login");
        assert_eq!(summary.icon_id, 12);
        assert_eq!(summary.custom_icon_uuid, Some(icon.to_string()));
        assert_eq!(summary.db_name, "Passkey test db");
    }

    const SITE: &str = "https://example.com/";
    const TEST_OTP_URL: &str =
        "otpauth://totp/OkpTest:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=OkpTest";

    // Entries covering the passkey and otp combinations, all for SITE
    fn passkey_and_otp_db() -> TestDb {
        TestDb::with_fields(&[
            vec![
                (TITLE, "passkey only"),
                (URL, SITE),
                ("UserName", "alice"),
                (KPEX_PASSKEY_CREDENTIAL_ID, "cred-1"),
            ],
            vec![
                (TITLE, "passkey and password"),
                (URL, SITE),
                (PASSWORD, "secret"),
                (KPEX_PASSKEY_CREDENTIAL_ID, "cred-2"),
            ],
            vec![(TITLE, "username only"), (URL, SITE), ("UserName", "bob")],
            vec![
                (TITLE, "password and otp"),
                (URL, SITE),
                (PASSWORD, "secret"),
                (OTP, TEST_OTP_URL),
            ],
        ])
    }

    fn entry_uuid_by_title(db: &TestDb, title: &str) -> Uuid {
        let keys = vec![db.0.clone()];
        find_matching_in_enabled_db_entries(
            &keys,
            SITE,
            UrlMatchRule::WholeDomain,
            BrowserEntryListKind::Login,
        )
        .unwrap()
        .into_iter()
        .flat_map(|db| db.entry_summaries)
        .find(|e| e.title.as_deref() == Some(title))
        .map(|e| Uuid::parse_str(&e.uuid).unwrap())
        .unwrap()
    }

    #[test]
    fn login_list_leaves_out_passkey_only_entries() {
        let db = passkey_and_otp_db();
        assert_eq!(
            titles(&[&db], SITE),
            ["passkey and password", "password and otp", "username only"]
        );
    }

    #[test]
    fn otp_list_has_only_entries_with_a_code() {
        let db = passkey_and_otp_db();
        assert_eq!(
            titles_of_kind(
                &[&db],
                SITE,
                UrlMatchRule::PreferExactHost,
                BrowserEntryListKind::Otp
            ),
            ["password and otp"]
        );
    }

    #[test]
    fn mobile_matching_still_lists_passkey_only_entries() {
        let db = passkey_and_otp_db();
        let mut titles: Vec<_> = crate::db_service::autofill::find_matching_entries(&db.0, SITE, false)
            .unwrap()
            .into_iter()
            .filter_map(|e| e.title)
            .collect();
        titles.sort();
        assert_eq!(
            titles,
            [
                "passkey and password",
                "passkey only",
                "password and otp",
                "username only"
            ]
        );
    }

    #[test]
    fn current_otp_is_returned_without_the_secret() {
        let db = passkey_and_otp_db();
        let uuid = entry_uuid_by_title(&db, "password and otp");
        let code = browser_entry_current_otp(&db.0, &uuid).unwrap();
        assert_eq!(code.token.len(), 6);
        assert!(code.token.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(code.period, 30);
        assert!(code.ttl >= 1 && code.ttl <= 30);

        let json = serde_json::to_string(&code).unwrap();
        assert!(!json.contains("JBSWY3DPEHPK3PXP"));
        assert!(!json.contains("otpauth"));
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let mut keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["period", "token", "ttl"]);
    }

    #[test]
    fn current_otp_is_an_error_without_an_otp_field() {
        let db = passkey_and_otp_db();
        let uuid = entry_uuid_by_title(&db, "username only");
        assert!(browser_entry_current_otp(&db.0, &uuid).is_err());
        assert!(browser_entry_current_otp(&db.0, &Uuid::new_v4()).is_err());
    }

    #[test]
    fn list_kind_defaults_to_login_and_serializes_as_snake_case() {
        assert_eq!(BrowserEntryListKind::default(), BrowserEntryListKind::Login);
        assert_eq!(
            serde_json::from_str::<BrowserEntryListKind>("\"otp\"").unwrap(),
            BrowserEntryListKind::Otp
        );
    }

    #[test]
    fn login_card_and_bank_types_are_autofill_eligible() {
        use crate::constants::entry_type_uuid;
        use crate::db_service::is_autofill_eligible_type;

        let login = crate::build_uuid!(entry_type_uuid::LOGIN);
        let card = crate::build_uuid!(entry_type_uuid::CREDIT_DEBIT_CARD);
        let bank = crate::build_uuid!(entry_type_uuid::BANK_ACCOUNT);

        // All three carry a Login Details section, so all are autofill candidates.
        assert!(is_autofill_eligible_type(&login));
        assert!(is_autofill_eligible_type(&card));
        assert!(is_autofill_eligible_type(&bank));

        // A non-credential type stays ineligible.
        let passport = crate::build_uuid!(entry_type_uuid::PASSPORT);
        assert!(!is_autofill_eligible_type(&passport));
    }
}
