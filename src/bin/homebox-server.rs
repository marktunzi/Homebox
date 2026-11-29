//! HomeBox server: runs on your UniFi NAS (or another always-on computer at home)
//! and keeps everyone's HomeBox files there. People sign up and sign in from the
//! HomeBox app with a user name and password; the first account becomes the owner,
//! who approves the others in the app.
//!
//!   homebox-server init --root /volume1/HomeBox [--port 8443] [--public-host my.ddns.net] [--name "UNAS Pro"]
//!   homebox-server run                      serve (no open ports needed)
//!   homebox-server id                       show the Server ID to type in the app
//!   homebox-server setup-code               the code for creating the first (owner) account
//!   homebox-server users                    list accounts
//!   homebox-server approve --user anna      approve a waiting account
//!   homebox-server remove --user anna       remove an account (files stay)
//!   homebox-server smtp --host smtp.example.com --port 465 --user me --pass secret --from me@example.com
//!
//! Settings live in --data (default ~/.homebox-server).

use std::path::PathBuf;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = arg(&args, "--data").map(PathBuf::from).unwrap_or_else(|| dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".homebox-server"));
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    let result: Result<(), String> = match cmd {
        "init" => {
            let mut c = homebox::server::load_config(&data);
            if let Some(r) = arg(&args, "--root") {
                c.root = r;
            }
            if let Some(p) = arg(&args, "--port").and_then(|p| p.parse().ok()) {
                c.port = p;
            }
            if let Some(h) = arg(&args, "--public-host") {
                c.public_host = h;
            }
            if let Some(n) = arg(&args, "--name") {
                c.name = n;
            }
            if c.root.is_empty() {
                Err("--root <folder> is needed".into())
            } else {
                homebox::server::save_config(&data, &c)
                    .map_err(|e| e.to_string())
                    .and_then(|_| homebox::server::load_or_make_cert(&data).map(|_| ()))
                    .map(|_| {
                        println!("Ready. Files will be kept in {} (one folder per account).", c.root);
                        println!("Start it with: homebox-server run");
                        if let Ok(id) = homebox::server::server_id(&data) {
                            println!("Server ID: {id}");
                        }
                    })
            }
        }
        "id" => homebox::server::server_id(&data).map(|id| println!("{id}")),
        "setup-code" => {
            println!("{}", homebox::server::setup_code(&data));
            Ok(())
        }
        "users" => {
            for u in homebox::server::list_users(&data) {
                let state = if u.owner { "owner" } else if u.approved { "approved" } else { "waiting for approval" };
                println!("{}\t{state}", u.name);
            }
            Ok(())
        }
        "approve" => {
            let name = arg(&args, "--user").unwrap_or_default();
            if homebox::server::approve_user(&data, &name) {
                println!("{name} can sign in now (restart the server if it is running)");
                Ok(())
            } else {
                Err(format!("no account called {name}"))
            }
        }
        "remove" => {
            let name = arg(&args, "--user").unwrap_or_default();
            if homebox::server::remove_user(&data, &name) {
                println!("Removed {name} (restart the server if it is running); their files stay on the NAS");
                Ok(())
            } else {
                Err(format!("no account called {name} (the owner can't be removed)"))
            }
        }
        "smtp" => {
            let mut c = homebox::server::load_config(&data);
            c.smtp.host = arg(&args, "--host").unwrap_or_default();
            c.smtp.port = arg(&args, "--port").and_then(|p| p.parse().ok()).unwrap_or(465);
            c.smtp.user = arg(&args, "--user").unwrap_or_default();
            c.smtp.pass = arg(&args, "--pass").unwrap_or_default();
            c.smtp.from = arg(&args, "--from").unwrap_or_default();
            homebox::server::save_config(&data, &c).map_err(|e| e.to_string())
        }
        "run" => tokio::runtime::Runtime::new().map_err(|e| e.to_string()).and_then(|rt| rt.block_on(homebox::server::run(data))),
        _ => {
            let help: Vec<String> = include_str!("homebox-server.rs").lines().take(15).map(|l| l.trim_start_matches("//!").to_string()).collect();
            println!("{}", help.join("\n"));
            Ok(())
        }
    };
    if let Err(e) = result {
        eprintln!("homebox-server: {e}");
        std::process::exit(1);
    }
}
