use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_netkaaval"))
        .args(args)
        .output()
        .expect("run the workspace binary")
}

#[test]
fn prints_help_by_default() {
    let output = run(&[]);
    assert!(output.status.success());
    assert_eq!(output.stdout, run(&["--help"]).stdout);
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage: netkaaval"));
}

#[test]
fn reports_the_package_version() {
    let output = run(&["--version"]);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        format!("netkaaval {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn rejects_unknown_options_and_extra_arguments() {
    assert!(!run(&["--unknown"]).status.success());
    assert!(!run(&["--version", "extra"]).status.success());
}
