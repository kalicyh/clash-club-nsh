pub mod config;
pub mod engine;
pub mod login;
pub mod storage;
pub mod themes;

pub const APP_NAME: &str = env!("CLASH_CLUB_APP_NAME");
pub const APP_ID: &str = env!("CLASH_CLUB_APP_ID");
pub const APP_VERSION: &str = env!("CLASH_CLUB_VERSION");
pub const APP_BUILD: &str = env!("CLASH_CLUB_BUILD");
pub const DISPLAY_VERSION: &str = concat!(
    env!("CLASH_CLUB_VERSION"),
    " Build ",
    env!("CLASH_CLUB_BUILD")
);
