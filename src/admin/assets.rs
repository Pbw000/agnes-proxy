//! Console assets, embedded at compile time (`include_str!`): the release
//! binary needs no resource files at runtime.

pub const INDEX: &str = include_str!("../../web/index.html");

/// `(body, content-type)` for one console asset.
pub fn asset(name: &str) -> Option<(&'static str, &'static str)> {
    match name {
        "app.js" => Some((
            include_str!("../../web/app.js"),
            "application/javascript; charset=utf-8",
        )),
        "style.css" => Some((
            include_str!("../../web/style.css"),
            "text/css; charset=utf-8",
        )),
        _ => None,
    }
}
