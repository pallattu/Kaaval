//! Regression tests for sessions, paired phones, enrollment and backup restore
//! (`NK-1119`, `NK-1120`, `NK-1121`, `NK-1123`, `NK-1125` to `NK-1131`, `NK-1134`, `NK-1145`, `NK-1146`), and for changes that
//! cannot take effect (`NK-1150`, `NK-1158`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kaaval_cluster::enrollment::{EnrolledRole, EnrollmentRegistry};
use kaaval_cluster::pairing::{AdminPairingRegistry, PairingClaim};
use kaaval_cluster::NodeId;
use kaaval_storage::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::{
    auth, build_router, hash_session_token, mobile_api, peer_api, restore_backup, WebState,
    DEFAULT_SESSION_TTL,
};

const PASSWORD: &str = "valid-admin-pass-123";
const PEER_TOKEN: &str = "synthetic-peer-token";

/// Monotonic and wall clocks that can be advanced separately, as when a host sleeps.
struct TestClock {
    mono: Mutex<Instant>,
    wall: AtomicI64,
}

impl TestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            mono: Mutex::new(Instant::now() + Duration::from_secs(30 * 24 * 3600)),
            wall: AtomicI64::new(1_800_000_000),
        })
    }
    fn sleep_host(&self, minutes: u64) {
        self.wall.fetch_add(minutes as i64 * 60, Ordering::SeqCst);
    }
    fn advance(&self, minutes: u64) {
        *self.mono.lock().unwrap() += Duration::from_secs(minutes * 60);
        self.sleep_host(minutes);
    }
}

impl kaaval_dns::Clock for TestClock {
    fn now(&self) -> Instant {
        *self.mono.lock().unwrap()
    }
}

impl kaaval_dns::WallClock for TestClock {
    fn unix_secs(&self) -> i64 {
        self.wall.load(Ordering::SeqCst)
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("kaaval-access-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self, file: &str) -> PathBuf {
        self.0.join(file)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Start a dashboard on loopback. Calling it again with the same database simulates a restart.
async fn serve(store: Store, clock: &Arc<TestClock>) -> (Arc<WebState>, SocketAddr) {
    let state = Arc::new(
        WebState::with_dependencies(store, DEFAULT_SESSION_TTL, false, clock.clone(), None)
            .with_wall_clock(clock.clone())
            .with_peer_token(Some(PEER_TOKEN.to_owned())),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = crate::serve_listener(listener, app).await;
    });
    (state, addr)
}

async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_header: &str,
    body: &str,
) -> String {
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{extra_header}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    String::from_utf8_lossy(&resp).into_owned()
}

fn status(resp: &str) -> &str {
    resp.split(' ').nth(1).unwrap_or("")
}

fn cookie(resp: &str) -> String {
    let start = resp.find("nk_session=").expect("session cookie");
    let value = resp[start..].split(';').next().unwrap();
    format!("Cookie: {value}")
}

async fn login(addr: SocketAddr) -> String {
    let resp = request(
        addr,
        "POST",
        "/login",
        "Accept: */*",
        &format!("password={PASSWORD}"),
    )
    .await;
    assert_eq!(status(&resp), "303", "{resp}");
    cookie(&resp)
}

async fn signed_in(addr: SocketAddr, cookie: &str) -> bool {
    let resp = request(addr, "GET", "/rules", cookie, "").await;
    match status(&resp) {
        "200" => true,
        "303" => false,
        _ => panic!("{resp}"),
    }
}

fn stored_csrf(state: &WebState) -> String {
    let raw = state
        .store
        .lock()
        .unwrap()
        .get_setting(auth::SESSIONS_SETTING)
        .unwrap()
        .unwrap();
    raw.lines()
        .last()
        .unwrap()
        .split('\t')
        .nth(1)
        .unwrap()
        .to_owned()
}

fn pair_phone(state: &WebState, clock: &TestClock, id: &str, token: &str) {
    use kaaval_dns::WallClock as _;
    let now = clock.unix_secs() as u64;
    let mut reg = mobile_api::load_pairing_registry(state);
    reg.issue_invite("CODE", NodeId::new("host").unwrap(), "fp", now, 600);
    reg.redeem_pending_invite(
        "CODE",
        "fp",
        PairingClaim {
            device_id: id.to_owned(),
            label: id.to_owned(),
            credential_fingerprint: hash_session_token(token),
        },
        now,
    )
    .unwrap();
    reg.prune_expired_invites(now);
    mobile_api::save_pairing_registry(state, &reg);
}

fn revoke_phone(state: &WebState, id: &str) {
    let mut reg = mobile_api::load_pairing_registry(state);
    assert!(reg.revoke(id));
    mobile_api::save_pairing_registry(state, &reg);
}

async fn phone_api_status(addr: SocketAddr, token: &str) -> String {
    let auth = format!("Authorization: Bearer {token}");
    let resp = request(addr, "GET", "/api/mobile/summary", &auth, "").await;
    status(&resp).to_owned()
}

#[tokio::test]
async fn idle_login_ends_after_two_hours_and_stays_ended() {
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open_in_memory().unwrap(), &clock).await;
    state.reset_admin_password(PASSWORD).unwrap();

    let sess = login(addr).await;
    for _ in 0..3 {
        clock.advance(90);
        assert!(signed_in(addr, &sess).await, "activity keeps it alive");
    }
    clock.advance(121);
    assert!(!signed_in(addr, &sess).await);
    assert!(!signed_in(addr, &sess).await, "must not come back on retry");

    // Time the host spent asleep counts as idle, though its monotonic clock stood still.
    let sess = login(addr).await;
    clock.sleep_host(121);
    assert!(!signed_in(addr, &sess).await);
}

#[tokio::test]
async fn restart_keeps_active_session_without_extending_idle_or_step_up() {
    let dir = TempDir::new("restart");
    let db = dir.path("kaaval.db");
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open(&db).unwrap(), &clock).await;
    state.reset_admin_password(PASSWORD).unwrap();
    let sess = login(addr).await;
    let form = format!("csrf_token={}", stored_csrf(&state));

    // Ten minutes after sign-in, a restart must not start a new 15-minute step-up window.
    clock.advance(10);
    let (_, addr) = serve(Store::open(&db).unwrap(), &clock).await;
    let ok = request(addr, "POST", "/status/recovery-code", &sess, &form).await;
    assert_eq!(status(&ok), "200", "{ok}");
    clock.advance(10);
    let denied = request(addr, "POST", "/status/recovery-code", &sess, &form).await;
    assert_eq!(status(&denied), "403", "{denied}");

    // Recent activity survives a restart; two idle hours do not.
    clock.advance(100);
    assert!(signed_in(addr, &sess).await);
    clock.advance(100);
    let (_, addr) = serve(Store::open(&db).unwrap(), &clock).await;
    assert!(signed_in(addr, &sess).await);
    clock.advance(121);
    let (_, addr) = serve(Store::open(&db).unwrap(), &clock).await;
    assert!(!signed_in(addr, &sess).await);
}

#[test]
fn session_rows_from_older_releases_need_a_new_sign_in() {
    let hash = hash_session_token("token");
    let legacy = format!("{hash}\tcsrf\t9999\t100\n");
    assert!(auth::deserialize_persisted_sessions(&legacy, 200).is_empty());
    let current = format!("{hash}\tcsrf\t9999\t100\t150\t\n");
    let entries = auth::deserialize_persisted_sessions(&current, 200);
    assert_eq!(entries.len(), 1);
    assert_eq!(auth::serialize_persisted_sessions(&entries), current);
}

#[tokio::test]
async fn phone_session_has_no_step_up_and_ends_on_revocation() {
    let dir = TempDir::new("phone");
    let db = dir.path("kaaval.db");
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open(&db).unwrap(), &clock).await;
    state.reset_admin_password(PASSWORD).unwrap();
    pair_phone(&state, &clock, "phone-1", "tok-1");
    pair_phone(&state, &clock, "phone-2", "tok-2");

    let open = |token: &'static str| async move {
        let auth = format!("Authorization: Bearer {token}");
        let resp = request(addr, "POST", "/api/mobile/session", &auth, "").await;
        assert_eq!(status(&resp), "200", "{resp}");
        cookie(&resp)
    };
    let other = open("tok-2").await;
    let phone = open("tok-1").await;
    let csrf = stored_csrf(&state);
    let admin = login(addr).await;
    let admin_csrf = stored_csrf(&state);
    assert!(signed_in(addr, &phone).await);

    // Issuing admin credentials needs a recent password sign-in, otherwise a phone could pair
    // a second device and keep access after being revoked.
    for (path, fields) in [
        ("/status/recovery-code", ""),
        ("/status/mobile-pair/issue", ""),
        ("/enroll/issue", "&role=admin"),
    ] {
        let form = format!("csrf_token={csrf}{fields}");
        let denied = request(addr, "POST", path, &phone, &form).await;
        assert_eq!(status(&denied), "403", "{path}: {denied}");
        assert!(denied.contains("sign in again"), "{path}: {denied}");
        let form = format!("csrf_token={admin_csrf}{fields}");
        let allowed = request(addr, "POST", path, &admin, &form).await;
        assert_eq!(status(&allowed), "200", "{path}: {allowed}");
    }

    // The restriction survives a restart, and revocation then ends only that phone's session.
    let (state, addr) = serve(Store::open(&db).unwrap(), &clock).await;
    assert!(signed_in(addr, &phone).await);
    let form = format!("csrf_token={csrf}");
    let denied = request(addr, "POST", "/status/recovery-code", &phone, &form).await;
    assert_eq!(status(&denied), "403", "{denied}");

    revoke_phone(&state, "phone-1");
    assert!(!signed_in(addr, &phone).await);
    assert!(signed_in(addr, &other).await);
    assert!(signed_in(addr, &admin).await);
    let (_, addr) = serve(Store::open(&db).unwrap(), &clock).await;
    assert!(!signed_in(addr, &phone).await);
}

#[tokio::test]
async fn restore_keeps_revocations_and_newer_pairings() {
    let dir = TempDir::new("restore");
    let backup = dir.path("backup.db");
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open(&dir.path("kaaval.db")).unwrap(), &clock).await;
    state.reset_admin_password(PASSWORD).unwrap();
    pair_phone(&state, &clock, "old-phone", "tok-old");
    let mut reg = EnrollmentRegistry::new(1);
    reg.issue_token("EP", EnrolledRole::HouseholdAdmin, u64::MAX);
    reg.enroll_with_credential("EP", "laptop", "0.0.6", Some("cred".to_owned()), 1)
        .unwrap();
    peer_api::save_enrollment_registry(&state, &reg);
    state.store.lock().unwrap().backup_to(&backup).unwrap();

    revoke_phone(&state, "old-phone");
    pair_phone(&state, &clock, "new-phone", "tok-new");
    assert!(reg.revoke("laptop"));
    peer_api::save_enrollment_registry(&state, &reg);

    let sess = login(addr).await;
    let form = format!(
        "csrf_token={}&backup_path={}",
        stored_csrf(&state),
        backup.display()
    );
    let restored = request(addr, "POST", "/backup/restore", &sess, &form).await;
    assert_eq!(status(&restored), "303", "{restored}");

    assert!(!signed_in(addr, &sess).await);
    assert_eq!(phone_api_status(addr, "tok-old").await, "401");
    assert_eq!(phone_api_status(addr, "tok-new").await, "200");
    assert!(peer_api::load_enrollment_registry(&state)
        .find_authorized_by_credential("cred")
        .is_none());

    // Restoring from another process, as `kaaval restore` does, also ends live sessions.
    let sess = login(addr).await;
    let mut cli_store = Store::open(&dir.path("kaaval.db")).unwrap();
    restore_backup(&mut cli_store, &backup).unwrap();
    assert!(!signed_in(addr, &sess).await);
    assert_eq!(phone_api_status(addr, "tok-old").await, "401");

    // A replacement host has no records of its own, so it takes them from the backup.
    let mut fresh = Store::open_in_memory().unwrap();
    restore_backup(&mut fresh, &backup).unwrap();
    let raw = fresh
        .get_setting(mobile_api::PAIRED_ADMINS_SETTING)
        .unwrap()
        .unwrap();
    assert!(AdminPairingRegistry::deserialize(&raw)
        .find_authorized_by_credential(&hash_session_token("tok-old"))
        .is_some());
}

#[tokio::test]
async fn enrollment_fields_cannot_inject_an_admin_code() {
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open_in_memory().unwrap(), &clock).await;
    let mut reg = EnrollmentRegistry::new(0);
    reg.issue_token("EP", EnrolledRole::EndpointOnly, u64::MAX);
    peer_api::save_enrollment_registry(&state, &reg);
    let auth = format!("Authorization: Bearer {PEER_TOKEN}");
    let tail = "%090%090%09false%09%0ATOK%09EVIL%09admin%0999999999999%09false%0AX";

    for form in [
        format!("code=EP&device_id=laptop&software_version=1{tail}"),
        format!("code=EP&device_id=laptop%09endpoint%091{tail}&software_version=1"),
    ] {
        let resp = request(addr, "POST", "/api/peer/enroll", &auth, &form).await;
        assert_eq!(status(&resp), "400", "{resp}");
    }
    let evil = "code=EVIL&device_id=evil&software_version=1";
    let resp = request(addr, "POST", "/api/peer/enroll", &auth, evil).await;
    assert_eq!(status(&resp), "403", "{resp}");

    // The real code was not consumed by the rejected attempts.
    let good = "code=EP&device_id=laptop&software_version=0.0.6";
    let resp = request(addr, "POST", "/api/peer/enroll", &auth, good).await;
    assert_eq!(status(&resp), "200", "{resp}");
    assert!(resp.contains("\"role\":\"endpoint\""), "{resp}");
}

#[tokio::test]
async fn a_saved_change_that_cannot_be_loaded_is_reported() {
    use kaaval_core::{Action, ProfileId};
    use kaaval_scheduler::{DaySet, ScheduleRule, TimeWindow};
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open_in_memory().unwrap(), &clock).await;
    state.reset_admin_password(PASSWORD).unwrap();
    let sess = login(addr).await;
    let form = format!("csrf_token={}&policy=block_all", stored_csrf(&state));
    let path = "/devices/unknown-policy";
    assert_eq!(
        status(&request(addr, "POST", path, &sess, &form).await),
        "303"
    );

    // A zero-length window can be stored but never loads.
    let profile_id = ProfileId::new("kids").unwrap();
    {
        let mut store = state.store.lock().unwrap();
        store
            .upsert_profile(kaaval_policy::ProfilePolicy {
                id: profile_id.clone(),
                default_action: Action::Allow,
            })
            .unwrap();
        store
            .upsert_schedule(&ScheduleRule {
                id: "broken".to_owned(),
                profile_id,
                action: Action::Block,
                window: TimeWindow {
                    days: DaySet::Daily,
                    start_minute: 60,
                    end_minute: 60,
                },
            })
            .unwrap();
    }
    let resp = request(addr, "POST", path, &sess, &form).await;
    assert_eq!(status(&resp), "500", "{resp}");
    assert!(resp.contains("saved but is not active"));
    let home = request(addr, "GET", "/", &sess, "").await;
    assert!(home.contains("Recent changes are not active."));

    state
        .store
        .lock()
        .unwrap()
        .delete_schedule("broken")
        .unwrap();
    assert_eq!(
        status(&request(addr, "POST", path, &sess, &form).await),
        "303"
    );
    let home = request(addr, "GET", "/", &sess, "").await;
    assert!(!home.contains("Recent changes are not active."));
}

#[test]
fn the_malware_pack_blocks_subdomains_of_listed_names() {
    use kaaval_policy::lists::{ListCategory, ListMetadata, ManagedList, ValidatedList};
    let list = |id: &str, domains: &str| {
        let metadata = ListMetadata {
            id: id.to_owned(),
            category: ListCategory::Malware,
            source_name: "fixture".to_owned(),
            license: "CC0-1.0".to_owned(),
            version: 1,
            updated_at_unix: 0,
            max_age_secs: 60,
        };
        let mut managed = ManagedList::default();
        managed.apply(ValidatedList::parse(metadata, domains, []).unwrap());
        (id.to_owned(), managed)
    };
    let lists = [
        list("malware-urlhaus", "wide.example\n"),
        list("phishing-army", "exact.example\n"),
        list("my-own-feed", "own.example\n"),
    ]
    .into();
    let snap = crate::routes_v2::collect_security_snapshot(&lists, &[]);
    let blocked = |raw: &str| {
        snap.evaluate(&kaaval_core::DomainName::parse(raw).unwrap(), 0)
            .is_some()
    };
    assert!(blocked("wide.example") && blocked("www.wide.example"));
    // This publisher lists every host by name.
    assert!(blocked("exact.example") && !blocked("www.exact.example"));
    assert!(blocked("www.own.example") && !blocked("notown.example"));
}

#[tokio::test]
async fn editing_a_rule_keeps_who_it_applies_to() {
    use kaaval_core::{Action, DomainPattern, ProfileId, Rule, RuleId, RuleScope};
    use kaaval_policy::ProfilePolicy;
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open_in_memory().unwrap(), &clock).await;
    state.reset_admin_password(PASSWORD).unwrap();
    let kids = ProfileId::new("kids").unwrap();
    {
        let mut store = state.store.lock().unwrap();
        store
            .upsert_profile(ProfilePolicy {
                id: kids.clone(),
                default_action: Action::Allow,
            })
            .unwrap();
        store
            .upsert_rule(Rule {
                id: RuleId::new("kids-video").unwrap(),
                scope: RuleScope::Profile(kids.clone()),
                pattern: DomainPattern::parse("video.example").unwrap(),
                action: Action::Block,
                note: None,
            })
            .unwrap();
    }
    let sess = login(addr).await;
    let form = format!(
        "csrf_token={}&pattern=games.example&action=block&note=changed",
        stored_csrf(&state)
    );
    let resp = request(addr, "POST", "/rules/kids-video/edit", &sess, &form).await;
    assert_eq!(status(&resp), "200", "{resp}");
    let snapshot = state.store.lock().unwrap().load_active_snapshot().unwrap();
    assert_eq!(snapshot.rules().len(), 1);
    assert_eq!(snapshot.rules()[0].scope, RuleScope::Profile(kids));
    assert_eq!(snapshot.rules()[0].pattern.to_string(), "games.example");

    // Editing a rule that was deleted meanwhile does not bring it back.
    let resp = request(addr, "POST", "/rules/gone/edit", &sess, &form).await;
    assert_eq!(status(&resp), "404", "{resp}");
    let snapshot = state.store.lock().unwrap().load_active_snapshot().unwrap();
    assert_eq!(snapshot.rules().len(), 1);
}

#[tokio::test]
async fn backup_download_needs_a_recent_sign_in_and_csrf_token() {
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open_in_memory().unwrap(), &clock).await;
    state.reset_admin_password(PASSWORD).unwrap();
    let sess = login(addr).await;
    let form = format!("csrf_token={}", stored_csrf(&state));
    let path = "/backup/download";

    assert_eq!(status(&request(addr, "GET", path, &sess, "").await), "405");
    let forged = request(addr, "POST", path, &sess, "csrf_token=wrong").await;
    assert_eq!(status(&forged), "403");
    let ok = request(addr, "POST", path, &sess, &form).await;
    assert_eq!(status(&ok), "200");
    assert!(ok.contains("SQLite format 3"));

    clock.advance(16);
    let stale = request(addr, "POST", path, &sess, &form).await;
    assert_eq!(status(&stale), "403", "{stale}");
}

#[tokio::test]
async fn wrong_enrollment_codes_cancel_the_pending_one_and_are_limited() {
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open_in_memory().unwrap(), &clock).await;
    let mut reg = EnrollmentRegistry::new(0);
    reg.issue_token("RIGHT", EnrolledRole::HouseholdAdmin, u64::MAX);
    peer_api::save_enrollment_registry(&state, &reg);
    let auth = format!("Authorization: Bearer {PEER_TOKEN}");
    let path = "/api/peer/enroll";
    let wrong = "code=WRONG&device_id=laptop&software_version=1";
    let right = "code=RIGHT&device_id=laptop&software_version=1";

    for _ in 0..5 {
        let resp = request(addr, "POST", path, &auth, wrong).await;
        assert_eq!(status(&resp), "403", "{resp}");
    }
    let resp = request(addr, "POST", path, &auth, right).await;
    assert_eq!(status(&resp), "429", "{resp}");
    clock.advance(15);
    let resp = request(addr, "POST", path, &auth, right).await;
    assert_eq!(status(&resp), "403", "{resp}");
    assert!(resp.contains("TokenAlreadyUsed"), "{resp}");
}

#[tokio::test]
async fn another_device_cannot_lock_the_administrator_out() {
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open_in_memory().unwrap(), &clock).await;
    state.reset_admin_password(PASSWORD).unwrap();
    let attacker = crate::client::ClientAddr(Some("192.0.2.66:5000".parse().unwrap()));
    let now = kaaval_dns::WallClock::unix_secs(&*clock);
    {
        let mut limiter = state.login_failures.lock().unwrap();
        while limiter.begin_attempt(attacker, now) {}
    }
    assert!(signed_in(addr, &login(addr).await).await);

    // This device is still limited by its own wrong guesses.
    for expected in ["401", "401", "401", "401", "401", "429"] {
        let resp = request(addr, "POST", "/login", "Accept: */*", "password=wrong").await;
        assert_eq!(status(&resp), expected);
    }
}

/// Send the same request several times at once.
async fn race(addr: SocketAddr, path: &'static str, header: &str, body: &str) -> Vec<String> {
    let tasks: Vec<_> = (0..6)
        .map(|_| {
            let (header, body) = (header.to_owned(), body.to_owned());
            tokio::spawn(async move { request(addr, "POST", path, &header, &body).await })
        })
        .collect();
    let mut out = Vec::new();
    for task in tasks {
        out.push(task.await.unwrap());
    }
    out
}

fn successes(responses: &[String], marker: &str) -> usize {
    responses.iter().filter(|r| r.contains(marker)).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn setup_recovery_and_enrollment_codes_work_only_once() {
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open_in_memory().unwrap(), &clock).await;

    let form = format!("password={PASSWORD}&confirm_password={PASSWORD}");
    let setups = race(addr, "/setup", "Accept: */*", &form).await;
    assert_eq!(successes(&setups, "nk_session="), 1, "{setups:?}");

    let hash = auth::hash_password(&auth::normalize_recovery_code("SYNTH-CODE-0001")).unwrap();
    let set_code = |hash: &str| {
        let mut store = state.store.lock().unwrap();
        store
            .set_setting(auth::RECOVERY_CODE_HASH_SETTING, hash)
            .unwrap();
    };
    set_code(&hash);
    // A password that is refused does not use up the code.
    let short = "recovery_code=SYNTH-CODE-0001&new_password=x";
    let resp = request(addr, "POST", "/login/recover", "Accept: */*", short).await;
    assert_eq!(status(&resp), "400", "{resp}");
    let form = "recovery_code=SYNTH-CODE-0001&new_password=another-valid-pass-1";
    let resets = race(addr, "/login/recover", "Accept: */*", form).await;
    assert_eq!(successes(&resets, "/login?reset=ok"), 1, "{resets:?}");
    // The code that was checked is no longer the stored one.
    set_code("replaced");
    assert!(state
        .replace_admin_password(PASSWORD, Some(hash.as_str()))
        .is_err());

    peer_api::update_enrollment_registry(&state, |reg| {
        reg.issue_token("ONCE", EnrolledRole::HouseholdAdmin, u64::MAX);
    })
    .unwrap();
    let auth = format!("Authorization: Bearer {PEER_TOKEN}");
    let form = "code=ONCE&device_id=laptop&software_version=1";
    let enrolled = race(addr, "/api/peer/enroll", &auth, form).await;
    assert_eq!(successes(&enrolled, "HTTP/1.1 200"), 1, "{enrolled:?}");
}

#[test]
fn registry_changes_made_at_once_are_all_kept() {
    let clock = TestClock::new();
    let store = Store::open_in_memory().unwrap();
    let state = WebState::with_dependencies(store, DEFAULT_SESSION_TTL, false, clock, None);
    std::thread::scope(|scope| {
        for i in 0..16 {
            let state = &state;
            scope.spawn(move || {
                peer_api::update_enrollment_registry(state, |reg| {
                    reg.issue_token(&format!("CODE{i}"), EnrolledRole::HouseholdAdmin, u64::MAX);
                })
            });
        }
    });
    for i in 0..16 {
        let enrolled = peer_api::update_enrollment_registry(&state, |reg| {
            reg.enroll_with_credential(&format!("CODE{i}"), &format!("pc{i}"), "1", None, 0)
                .is_ok()
        });
        assert_eq!(enrolled, Ok(true), "{i}");
    }
}

#[tokio::test]
async fn endpoint_actions_check_the_origin_and_need_a_recent_sign_in() {
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open_in_memory().unwrap(), &clock).await;
    state.reset_admin_password(PASSWORD).unwrap();
    let sess = login(addr).await;
    let csrf = stored_csrf(&state);
    let isolate = format!("csrf_token={csrf}&path=/nonexistent/file&rule_id=test");
    let by_id = format!("csrf_token={csrf}&id=none");
    let plain = format!("csrf_token={csrf}");
    let sensitive = [
        ("/endpoint/quarantine/isolate", &isolate),
        ("/endpoint/quarantine/restore", &by_id),
        ("/endpoint/quarantine/delete", &by_id),
        ("/endpoint/defs/rollback", &plain),
    ];

    let foreign = format!("{sess}\r\nOrigin: http://other.example");
    for (path, body) in sensitive
        .into_iter()
        .chain([("/endpoint/scan/cancel", &plain)])
    {
        let resp = request(addr, "POST", path, &foreign, body).await;
        assert_eq!(status(&resp), "403", "{path}: {resp}");
        let resp = request(addr, "POST", path, &sess, body).await;
        assert_ne!(status(&resp), "403", "{path}: {resp}");
    }
    clock.advance(16);
    for (path, body) in sensitive {
        let resp = request(addr, "POST", path, &sess, body).await;
        assert_eq!(status(&resp), "403", "{path}: {resp}");
    }
    let resp = request(addr, "POST", "/endpoint/scan/cancel", &sess, &plain).await;
    assert_ne!(status(&resp), "403", "{resp}");
}

#[tokio::test]
async fn schedules_keep_an_old_offset_until_a_time_zone_is_chosen() {
    use crate::routes_v2::{load_time_zone, TIME_ZONE_SETTING, UTC_OFFSET_SETTING};
    let clock = TestClock::new();
    let (state, addr) = serve(Store::open_in_memory().unwrap(), &clock).await;
    state.reset_admin_password(PASSWORD).unwrap();
    let old = state
        .store
        .lock()
        .unwrap()
        .set_setting(UTC_OFFSET_SETTING, "-21600");
    old.unwrap();
    let sess = login(addr).await;
    let csrf = stored_csrf(&state);
    let offset = || load_time_zone(&state.store.lock().unwrap()).utc_offset_secs(1_784_169_000);

    let page = request(addr, "GET", "/schedules", &sess, "").await;
    assert!(page.contains("Choose your time zone"), "{page}");
    assert_eq!(offset(), -6 * 3_600);

    let post = |zone: &str| format!("csrf_token={csrf}&time_zone={zone}");
    let path = "/schedules/timezone";
    let bad = request(addr, "POST", path, &sess, &post("Mars/Base")).await;
    assert_eq!(status(&bad), "400");
    let ok = request(addr, "POST", path, &sess, &post("America/Chicago")).await;
    assert_eq!(status(&ok), "303");
    // July is daylight saving time.
    assert_eq!(offset(), -5 * 3_600);
    let page = request(addr, "GET", "/schedules", &sess, "").await;
    assert!(
        page.contains("value=\"America/Chicago\" selected"),
        "{page}"
    );
    assert!(!page.contains("Choose your time zone"));
    let saved = state.store.lock().unwrap().get_setting(TIME_ZONE_SETTING);
    assert_eq!(saved.unwrap().as_deref(), Some("America/Chicago"));
}
