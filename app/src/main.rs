//! YaJarvis API 1. Serialize settings changes with stop/start. An invalid
//! replacement closes all existing sessions and never activates a fallback.
use jarvis_plugin_sdk::process::{API, read_frame, write_frame};
use jarvis_vpn::LocalBridge;
use serde_json::{Value, json};
use std::io;
use zeroize::Zeroizing;

type State = Result<LocalBridge, &'static str>;
fn secret(settings: &mut Value, key: &str) -> Zeroizing<String> {
    Zeroizing::new(match settings.get_mut(key).map(Value::take) {
        Some(Value::String(s)) => s,
        _ => String::new(),
    })
}
async fn apply(settings: &mut Value) -> State {
    let raw = secret(settings, "link");
    let pass = secret(settings, "password");
    LocalBridge::start(&raw, &pass).await
}
async fn stop(state: State) {
    if let Ok(local) = state {
        local.close().await
    }
}
async fn run() -> io::Result<()> {
    let mut input = tokio::io::stdin();
    let mut output = tokio::io::stdout();
    let mut init = read_frame(&mut input).await?;
    if init["method"] != "init" || init["params"]["api"] != API {
        return Err(io::Error::other("API mismatch"));
    }
    let mut state = apply(&mut init["params"]["settings"]).await;
    drop(init);
    write_frame(&mut output, &json!({"result":{"api":API,"tools":[]}})).await?;
    loop {
        let mut call = read_frame(&mut input).await?;
        let reply = match call["method"].as_str() {
            Some("shutdown") => break,
            Some("configure") => {
                stop(state).await;
                state = apply(&mut call["params"]).await;
                json!({"result":null})
            }
            Some("panel.action") if call["params"]["action"] == "status" => {
                let msg = match &state {
                    Ok(local) => local.status(),
                    Err(msg) => msg.to_string(),
                };
                json!({"result":{"message":msg}})
            }
            _ => json!({"error":"Метод не поддерживается"}),
        };
        write_frame(&mut output, &reply).await?;
    }
    stop(state).await;
    Ok(())
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    // Keep host logs free of sensitive link data, including malformed input.
    std::panic::set_hook(Box::new(|_| eprintln!("Red Bridge stopped unexpectedly")));
    if run().await.is_err() {
        std::process::exit(1);
    }
}
