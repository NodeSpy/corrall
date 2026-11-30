//! The dashboard driven key by key against a server's own state, with no
//! terminal: what the account keys, the remove question and the settings
//! screen do to the running fleet and to the config file.

use std::sync::Arc;

use corrall::config::{AccountConfig, AccountType, Config, DistributeBy, DEFAULT_POOL};
use corrall::pools::Pools;
use corrall::prober::Prober;
use corrall::proxy::server::{Ctx, CtxInner, Metrics};
use corrall::tui::{Backend, Tui};
use crossterm::event::KeyCode;

fn account(name: &str, priority: i32) -> AccountConfig {
    AccountConfig {
        name: name.into(),
        kind: AccountType::Oauth,
        access_token: Some(format!("tok-{name}")),
        expires_at: Some(chrono::Utc::now().timestamp_millis() + 3_600_000),
        priority,
        ..Default::default()
    }
}

/// A dashboard on a server that is this process: the config file is a
/// temporary one, seeded with two accounts.
fn dashboard() -> (Tui, Ctx) {
    let dir = std::env::temp_dir().join(format!("corrall-dashboard-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("CORRALL_CONFIG", dir.join("corrall.json"));
    let mut seed = Config::default();
    seed.proxy.api_key = "tc-dashboard-0123456789abcdef".into();
    seed.pool_mut(DEFAULT_POOL).unwrap().accounts = vec![account("a@x.com", 0), account("b@x.com", 1)];
    seed.ensure_account_ids();
    let cfg = Config::update(|c| {
        *c = seed.clone();
        Ok(())
    })
    .unwrap();
    let pools = Pools::new(&cfg);
    let (activity, _) = tokio::sync::broadcast::channel(64);
    let ctx = Ctx(Arc::new(CtxInner {
        pools: pools.clone(),
        config: parking_lot::RwLock::new(Arc::new(cfg.clone())),
        logger: None,
        activity,
        reload: None,
        prober: None,
        metrics: Metrics::default(),
        tls: parking_lot::RwLock::new(None),
        titles: corrall::titles::Titles::new(&cfg.session_titles),
        oauth_flows: Default::default(),
        history: Default::default(),
    }));
    (Tui::new(Backend::Local { ctx: ctx.clone(), prober: Prober::new(pools) }, None), ctx)
}

fn on_disk(name: &str) -> Option<AccountConfig> {
    Config::load().unwrap().unwrap().pool(DEFAULT_POOL).unwrap().accounts.iter().find(|a| a.name == name).cloned()
}

async fn keys(tui: &mut Tui, keys: &[KeyCode]) {
    for k in keys {
        assert!(!tui.press(*k).await, "{k:?} should not quit");
    }
}

/// The screen once `needle` is on it. What a login says arrives from the
/// task holding it, and is taken up at the next key.
async fn shows(tui: &mut Tui, needle: &str) -> String {
    for _ in 0..200 {
        keys(tui, &[KeyCode::Null]).await;
        // A long address is wrapped at the edge of the screen.
        let screen = tui.screen_text(150, 30);
        if screen.replace('\n', "").contains(needle) {
            return screen;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("{needle:?} never showed:\n{}", tui.screen_text(150, 30));
}

fn typed(text: &str) -> Vec<KeyCode> {
    text.chars().map(KeyCode::Char).collect()
}

/// One test: the config file is one per process.
#[tokio::test]
async fn the_dashboard_manages_accounts_and_settings() {
    let (mut tui, ctx) = dashboard();
    const W: u16 = 150;
    let line =
        |screen: &str, needle: &str| screen.lines().find(|l| l.contains(needle)).unwrap_or_else(|| panic!("no line with {needle:?} in\n{screen}")).to_string();

    // ── the cursor and the account keys ──
    let screen = tui.screen_text(W, 30);
    assert!(screen.contains("a@x.com") && screen.contains("b@x.com"), "{screen}");
    assert!(screen.contains("Enter detail") && screen.contains("g settings"), "the footer lists the keys:\n{screen}");

    keys(&mut tui, &[KeyCode::Down, KeyCode::Char('d')]).await;
    assert!(on_disk("b@x.com").unwrap().disabled, "d disables the account under the cursor");
    assert!(!on_disk("a@x.com").unwrap().disabled);
    assert!(line(&tui.screen_text(W, 30), "b@x.com").contains("disabled"), "and the table shows it");
    assert!(tui.screen_text(W, 30).contains("disabled b@x.com"));

    keys(&mut tui, &[KeyCode::Char('d'), KeyCode::Char('-'), KeyCode::Char('-'), KeyCode::Char('+')]).await;
    let b = on_disk("b@x.com").unwrap();
    assert_eq!((b.disabled, b.priority), (false, 0), "enabled again; 1 - 1 - 1 + 1");

    // s switches the running fleet to it.
    keys(&mut tui, &[KeyCode::Char('s')]).await;
    assert_eq!(ctx.pools.default().status(false)["current"], "b@x.com");
    assert!(tui.screen_text(W, 30).contains("switched to b@x.com"));

    // ── detail, and the question before a removal ──
    keys(&mut tui, &[KeyCode::Enter]).await;
    let screen = tui.screen_text(W, 40);
    assert!(screen.contains("┌ b@x.com ") && screen.contains("state                 ready, current"), "{screen}");
    assert!(screen.contains("kind                  oauth"), "{screen}");

    keys(&mut tui, &[KeyCode::Char('x')]).await;
    let screen = tui.screen_text(W, 40);
    assert!(screen.contains("Remove b@x.com from pool default?"), "{screen}");
    keys(&mut tui, &[KeyCode::Char('n')]).await;
    assert!(on_disk("b@x.com").is_some(), "n keeps it");
    assert!(tui.screen_text(W, 40).contains("┌ b@x.com "), "and stays on its screen");

    keys(&mut tui, &[KeyCode::Char('x'), KeyCode::Char('y')]).await;
    assert!(on_disk("b@x.com").is_none(), "y removes it from the config file");
    assert!(on_disk("a@x.com").is_some());
    let screen = tui.screen_text(W, 30);
    assert!(screen.contains("removed b@x.com from pool default") && screen.contains("┌ accounts "), "back on the dashboard, saying so:\n{screen}");

    // ── logging in ──
    // Each way of coming back has its own sign-in address: a listener on
    // this machine, or Anthropic's page that shows a code.
    const HERE: &str = "redirect_uri=http%3A%2F%2Flocalhost%3A";
    const BY_CODE: &str = "redirect_uri=https%3A%2F%2Fconsole.anthropic.com";
    keys(&mut tui, &[KeyCode::Char('a')]).await;
    let screen = shows(&mut tui, "https://claude.ai/oauth/authorize?").await;
    assert!(screen.contains(" add an account ") && screen.contains("Sign in with the account to add"), "{screen}");
    // Which it starts with depends on whether this machine has a desktop;
    // Tab is the other, and Tab again is back.
    let flat = screen.replace('\n', "");
    let (first, other) = if flat.contains(HERE) { (HERE, BY_CODE) } else { (BY_CODE, HERE) };
    assert!(flat.contains(first) && !flat.contains(other), "{screen}");
    keys(&mut tui, &[KeyCode::Tab]).await;
    shows(&mut tui, other).await;
    if other == HERE {
        keys(&mut tui, &[KeyCode::Tab]).await;
    }
    let screen = shows(&mut tui, BY_CODE).await;
    assert!(screen.contains("The page then shows a code: paste it here and press Enter") && screen.contains("waiting for the code…"), "{screen}");
    assert!(screen.contains("Tab the browser is on this machine"), "the footer has the way back:\n{screen}");

    // What is pasted is checked before anything is sent, and a refusal
    // leaves the sign-in open for another try.
    keys(&mut tui, &typed("not a code!")).await;
    assert!(tui.screen_text(W, 30).contains("> not a code!▏"));
    keys(&mut tui, &[KeyCode::Enter]).await;
    let screen = shows(&mut tui, "that does not look like an authorization code (paste it again, or Esc to give up)").await;
    assert!(screen.contains("> ▏"), "the line is empty again:\n{screen}");
    keys(&mut tui, &typed("a-code#from-another-sign-in")).await;
    keys(&mut tui, &[KeyCode::Enter]).await;
    shows(&mut tui, "OAuth state mismatch").await;
    assert_eq!(Config::load().unwrap().unwrap().pool(DEFAULT_POOL).unwrap().accounts.len(), 1, "nothing was added");
    keys(&mut tui, &[KeyCode::Esc]).await;
    assert!(tui.screen_text(W, 30).contains("┌ accounts "));

    // L is the same screen for the account under the cursor, and says whom
    // to sign in as.
    keys(&mut tui, &[KeyCode::Up, KeyCode::Char('L')]).await;
    let screen = shows(&mut tui, "https://claude.ai/oauth/authorize?").await;
    assert!(screen.contains(" log in again: a@x.com ") && screen.contains("Sign in as a@x.com."), "{screen}");
    assert!(screen.contains("Whichever account the browser signs in as is the one whose login is saved"), "{screen}");
    keys(&mut tui, &[KeyCode::Esc]).await;
    assert!(tui.screen_text(W, 30).contains("┌ accounts "));

    // ── settings ──
    keys(&mut tui, &[KeyCode::Char('g')]).await;
    let screen = tui.screen_text(W, 30);
    assert!(screen.contains("┌ settings: ") && screen.contains("corrall.json"), "{screen}");
    assert!(line(&screen, "Spread new sessions").contains("  off  "), "{screen}");

    // Row 2 steps: off, by sessions, by usage.
    keys(&mut tui, &[KeyCode::Down, KeyCode::Down, KeyCode::Enter, KeyCode::Enter]).await;
    let pool = Config::load().unwrap().unwrap().pool(DEFAULT_POOL).unwrap().clone();
    assert_eq!((pool.distribute_sessions, pool.distribute_by), (true, DistributeBy::Usage));
    assert!(line(&tui.screen_text(W, 30), "Spread new sessions").contains("on (by usage)"));

    // Row 3 is typed: the probe interval. A value under the floor is refused
    // and stays open; a good one is saved.
    keys(&mut tui, &[KeyCode::Down, KeyCode::Enter]).await;
    assert!(line(&tui.screen_text(W, 30), "Quota probe interval").contains("> off▏"), "opens on the current value");
    keys(&mut tui, &[KeyCode::Backspace, KeyCode::Backspace, KeyCode::Backspace]).await;
    keys(&mut tui, &typed("5")).await;
    keys(&mut tui, &[KeyCode::Enter]).await;
    let screen = tui.screen_text(W, 30);
    assert!(screen.contains("minimum probe interval is 30 seconds") && line(&screen, "Quota probe interval").contains("> 5▏"), "{screen}");
    assert_eq!(Config::load().unwrap().unwrap().pool(DEFAULT_POOL).unwrap().quota_probe_seconds, 0, "nothing written");
    keys(&mut tui, &typed("00")).await;
    keys(&mut tui, &[KeyCode::Enter]).await;
    assert_eq!(Config::load().unwrap().unwrap().pool(DEFAULT_POOL).unwrap().quota_probe_seconds, 500);
    let screen = tui.screen_text(W, 30);
    assert!(line(&screen, "Quota probe interval").contains("500s") && screen.contains("saved"), "{screen}");

    // Esc on an edit leaves the value alone.
    keys(&mut tui, &[KeyCode::Enter]).await;
    keys(&mut tui, &typed("9")).await;
    keys(&mut tui, &[KeyCode::Esc]).await;
    assert_eq!(Config::load().unwrap().unwrap().pool(DEFAULT_POOL).unwrap().quota_probe_seconds, 500);

    // Session names: a toggle further down, outside the pool.
    keys(&mut tui, &[KeyCode::Down, KeyCode::Down, KeyCode::Down, KeyCode::Down, KeyCode::Enter]).await;
    assert!(Config::load().unwrap().unwrap().session_titles.enabled);

    // The identity line for other apps: on by default, Enter turns it off.
    keys(&mut tui, &[KeyCode::Down, KeyCode::Down, KeyCode::Enter]).await;
    assert!(!Config::load().unwrap().unwrap().proxy.inject_claude_code_identity);
    assert!(line(&tui.screen_text(W, 30), "identity line").contains("off"));

    // A row that runs something asks first, and `n` does nothing.
    // The weekly column order is a choice too, kept in the config.
    keys(&mut tui, &[KeyCode::Down, KeyCode::Down, KeyCode::Enter]).await;
    assert!(Config::load().unwrap().unwrap().fable_column_first);
    assert!(line(&tui.screen_text(W, 30), "Weekly window shown first").contains("7d fable"));

    keys(&mut tui, &[KeyCode::Down, KeyCode::Enter]).await;
    let screen = tui.screen_text(W, 30);
    assert!(screen.contains("Point Claude Code at http://127.0.0.1:") && screen.contains("y yes"), "{screen}");
    keys(&mut tui, &[KeyCode::Esc]).await;
    assert!(tui.screen_text(W, 30).contains("┌ settings: "), "still on settings, nothing run");

    keys(&mut tui, &[KeyCode::Esc]).await;
    assert!(tui.screen_text(W, 30).contains("┌ accounts "));
    assert!(tui.press(KeyCode::Char('q')).await, "q on the dashboard quits");
}
