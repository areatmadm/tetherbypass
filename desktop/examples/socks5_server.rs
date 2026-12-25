//! Stand-in for the phone app: a local SOCKS5 server (CONNECT + UDP ASSOCIATE)
//! to try `tb probe` against.
//!
//!   cargo run --example socks5_server -- 127.0.0.1:13080 [per-assoc|unspec|shared]
//!   tb probe --phone 127.0.0.1 --port 13080

#[path = "../tests/support/mod.rs"]
mod support;

use support::RelayStyle;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let bind = args.next().unwrap_or_else(|| "127.0.0.1:13080".to_string());
    let style = match args.next().as_deref() {
        None | Some("per-assoc") => RelayStyle::PerAssociation,
        Some("unspec") => RelayStyle::UnspecifiedBnd,
        Some("shared") => RelayStyle::SharedPort,
        Some(other) => {
            eprintln!("unknown relay style {other:?} (per-assoc | unspec | shared)");
            std::process::exit(2);
        }
    };
    let bind = bind.parse().map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let server = support::start(bind, style, true).await?;
    eprintln!("test SOCKS5 server listening on {} ({style:?}); Ctrl-C to stop", server.addr);
    tokio::signal::ctrl_c().await?;
    Ok(())
}
