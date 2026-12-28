use std::{
    fs,
    net::{TcpListener, TcpStream},
    process::Command,
};
fn main() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let err =
        TcpStream::connect(listener.local_addr().unwrap()).expect_err("network denial required");
    assert_eq!(err.raw_os_error(), Some(10013));
    println!("PASS network denial confirmed WSAEACCES 10013");
    let temp = std::env::current_dir()
        .unwrap()
        .join(format!("target/offline-{}", std::process::id()));
    fs::create_dir(&temp).unwrap();
    let exe = "target/release/singularity.exe";
    let run = |args: &[&str], token: Option<&str>| {
        let mut child = Command::new(exe);
        child
            .env_clear()
            .env("SystemRoot", std::env::var("SystemRoot").unwrap())
            .env("TEMP", &temp)
            .env("TMP", &temp);
        if let Some(t) = token {
            child.env("SINGULARITY_TOKEN", t);
        }
        let out = child.arg("--root").arg(&temp).args(args).output().unwrap();
        assert!(out.status.success(), "CLI failure {}", args[0]);
        String::from_utf8(out.stdout).unwrap()
    };
    let init = run(&["init"], None);
    let owner = Some(init.lines().last().unwrap());
    run(&["agent", "register", "--name", "offline"], owner);
    run(
        &[
            "permission",
            "grant",
            "--agent",
            "offline",
            "--capability",
            "resource.resolve",
            "--scope",
            "tool:local",
        ],
        owner,
    );
    let report = run(&["audit", "verify"], None);
    assert!(report.contains("VALID") && report.contains("\"entries_checked\": 4"));
    println!("PASS offline release CLI init, register, grant, audit");
    let out = Command::new("cargo")
        .args([
            "test",
            "--offline",
            "--locked",
            "--lib",
            "--all-features",
            "gateway::offline_handler_lifecycle",
            "--",
            "--exact",
        ])
        .env("TEMP", &temp)
        .env("TMP", &temp)
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&out.stdout);
    println!("{log}");
    assert!(out.status.success() && log.contains("test gateway::offline_handler_lifecycle ... ok"));
}
