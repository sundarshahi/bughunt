//! The real binary, run against stand-ins for the outside tools. Nothing here touches the network,
//! the real scanner, or anything outside one temporary folder.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

const TOKEN: &str = "s3cr3t-test-token";

const FAKE_OPENGREP: &str = r#"#!/bin/sh
out=""; last=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then out=$2; fi
  last=$1; shift
done
cat > "$out" <<EOF
{"results":[
 {"check_id":"x.opengrep-rules.ruby.rails.security.sql-injection","path":"$last/app/order.rb","start":{"line":2},
  "extra":{"message":"Built from user input","severity":"ERROR","lines":"","metadata":{"confidence":"HIGH","likelihood":"HIGH","impact":"HIGH"}}},
 {"check_id":"x.opengrep-rules.javascript.lang.security.eval","path":"$last/scripts/build.js","start":{"line":1},
  "extra":{"message":"eval","severity":"ERROR","lines":"eval(x)","metadata":{"likelihood":"LOW","impact":"HIGH"}}}
],"errors":[],"paths":{"scanned":["$last/app/order.rb","$last/scripts/build.js"]}}
EOF
"#;

const FAKE_UVX: &str = r#"#!/bin/sh
dir=$(dirname "$0")/..
dir=$(cd "$dir" && pwd -P)
pwd -P > "$dir/cwd.txt"
printf '%s\n' "$@" > "$dir/argv.txt"
printf '%s' "$BUGHUNT_TOKEN" > "$dir/env.txt"
env | grep -i proxy | sort > "$dir/proxy.txt"
junit=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--report-junit-path" ]; then junit=$2; fi
  shift
done
if [ -f "$dir/junit.xml" ]; then cp "$dir/junit.xml" "$junit"; exit 1; fi
cat > "$junit" <<'EOF'
<testsuites><testsuite name="s"><testcase name="GET /api/orders"><failure message="ST101">1. Test Case ID: a1

- ST101 Server error

[500] Internal Server Error:

    `boom`

Reproduce with:

    curl -X GET http://localhost:3000/api/orders
</failure></testcase><testcase name="GET /api/health"/></testsuite></testsuites>
EOF
echo "Test cases:"
echo "  16 generated, 15 passed"
"#;

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("bughunt-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["bin", "rules/ruby", "repo/app", "repo/scripts"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let s = Sandbox { root: root.canonicalize().unwrap() };
        s.write("repo/app/order.rb", "class Order\n  Order.where(\"id = #{params[:id]}\")\nend\n");
        s.write("repo/scripts/build.js", "eval(x)\n");
        s.write("spec.json", "{}");
        s
    }

    fn write(&self, path: &str, body: &str) {
        let file = self.root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, body).unwrap();
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.root.join(path)).unwrap_or_default()
    }

    fn tool(&self, name: &str, script: &str) {
        let path = self.root.join("bin").join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn bughunt(&self, args: &[&str]) -> Output {
        self.bughunt_with(args, &[])
    }

    fn bughunt_with(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bughunt"))
            .args(args)
            .current_dir(&self.root)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", self.root.join("bin").display()))
            .env("HOME", &self.root)
            .env("BUGHUNT_RULES", self.root.join("rules"))
            .env("BUGHUNT_OUT", self.root.join("out"))
            .envs(env.iter().copied())
            .output()
            .unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn scan_lists_what_is_worth_reading_and_exits_1() {
    let s = Sandbox::new("scan");
    s.tool("opengrep", FAKE_OPENGREP);
    let o = s.bughunt(&["scan", "repo"]);
    let text = out(&o);
    assert_eq!(code(&o), 1, "{text}{}", err(&o));
    assert!(text.contains("2 raw flags in 2 files; 1 worth reading (1 rated high: likely to be exploitable"), "{text}");
    assert!(text.contains("left out: 0 rated low") && text.contains("1 in files that are not shipped"), "{text}");
    assert!(text.contains("Only one layer ran (Read the code). It is not a full check"), "{text}");
    // The scanner gave no code line, so it was read from the file.
    assert!(text.contains("HIGH sql-injection"), "{text}");
    assert!(text.contains("app/order.rb:2  | Order.where(\"id = #{params[:id]}\")"), "{text}");
    assert!(!text.contains("build.js"), "{text}");

    let all = out(&s.bughunt(&["scan", "repo", "--all"]));
    assert!(all.contains("scripts/build.js:1"), "{all}");
}

#[test]
fn a_reviewed_finding_is_not_reported_again_but_a_new_one_is() {
    let s = Sandbox::new("baseline");
    s.tool("opengrep", FAKE_OPENGREP);
    let o = s.bughunt(&["scan", "repo", "--update-baseline"]);
    assert_eq!(code(&o), 2, "a baseline needs a place to go");

    let o = s.bughunt(&["scan", "repo", "--baseline", "known.json", "--update-baseline"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(s.read("known.json").contains("\"fingerprints\""));

    let o = s.bughunt(&["scan", "repo", "--baseline", "known.json"]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    assert!(out(&o).contains("1 already reviewed"), "{}", out(&o));

    // The same rule on changed code is a new finding.
    s.write("repo/app/order.rb", "class Order\n  Order.where(\"name = #{params[:name]}\")\nend\n");
    let o = s.bughunt(&["scan", "repo", "--baseline", "known.json"]);
    assert_eq!(code(&o), 1, "{}", out(&o));

    // The baseline can live in the repo's own settings.
    s.write("repo/bughunt.toml", "[scan]\nbaseline = \"known.json\"\n");
    s.write("repo/known.json", &s.read("known.json"));
    s.write("repo/app/order.rb", "class Order\n  Order.where(\"id = #{params[:id]}\")\nend\n");
    assert_eq!(code(&s.bughunt(&["scan", "repo"])), 0);
}

#[test]
fn a_report_for_machines_goes_to_a_file() {
    let s = Sandbox::new("sarif");
    s.tool("opengrep", FAKE_OPENGREP);
    let o = s.bughunt(&["scan", "repo", "--format", "sarif", "--output", "report.sarif"]);
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert_eq!(out(&o), "");
    let sarif = s.read("report.sarif");
    assert!(sarif.contains("\"version\": \"2.1.0\"") && sarif.contains("\"uri\": \"app/order.rb\""), "{sarif}");

    let o = s.bughunt(&["scan", "repo", "--format", "json"]);
    assert!(out(&o).contains("\"rule\": \"ruby.rails.security.sql-injection\""), "{}", out(&o));
}

#[test]
fn scanning_a_branch_reads_a_clean_export_of_it() {
    let s = Sandbox::new("ref");
    s.tool("opengrep", FAKE_OPENGREP);
    let git = |args: &[&str]| {
        let ok = Command::new("git")
            .arg("-C")
            .arg(s.root.join("repo"))
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    };
    // Found by review: `git archive` obeys the branch's own export-ignore, so a repo could keep
    // files from being read. The export does not go through an archive.
    s.write("repo/.gitattributes", "app/order.rb export-ignore\n");
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "first"]);
    s.write("repo/untracked.env", "left on disk, never committed");

    let o = s.bughunt(&["scan", "repo", "--ref", "HEAD"]);
    assert_eq!(code(&o), 1, "{}{}", out(&o), err(&o));
    assert!(out(&o).contains("app/order.rb:2"), "{}", out(&o));
    assert!(s.root.join("out/repo/src/app/order.rb").is_file());
    assert!(!s.root.join("out/repo/src/untracked.env").exists());

    let o = s.bughunt(&["scan", "repo", "--ref=--output=x"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("is not a branch or commit"), "{}", err(&o));
}

#[test]
fn what_cannot_run_says_why_and_exits_2() {
    let s = Sandbox::new("errors");
    let o = s.bughunt(&["scan", "repo"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("opengrep is not installed"), "{}", err(&o));

    s.tool("opengrep", FAKE_OPENGREP);
    assert_eq!(code(&s.bughunt(&["scan", "no-such-folder"])), 2);

    s.write("repo/bughunt.toml", "[scan]\nignore_rule = []\n");
    let o = s.bughunt(&["scan", "repo"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("bughunt.toml") && err(&o).contains("ignore_rule"), "{}", err(&o));

    // A repo's own settings cannot make bughunt write outside the repo.
    s.write("repo/bughunt.toml", "[scan]\nbaseline = \"../escaped.json\"\n");
    let o = s.bughunt(&["scan", "repo", "--update-baseline"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("inside the repo"), "{}", err(&o));
    assert!(!s.root.join("escaped.json").exists());
    s.write("outside.txt", "mine");
    std::os::unix::fs::symlink(s.root.join("outside.txt"), s.root.join("repo/known.json")).unwrap();
    std::os::unix::fs::symlink(&s.root, s.root.join("repo/up")).unwrap();
    for named in ["known.json", "up/outside.txt"] {
        s.write("repo/bughunt.toml", &format!("[scan]\nbaseline = \"{named}\"\n"));
        let o = s.bughunt(&["scan", "repo", "--update-baseline"]);
        assert_eq!(code(&o), 2, "{named}");
        assert!(err(&o).contains("inside the repo"), "{named}: {}", err(&o));
    }
    assert_eq!(s.read("outside.txt"), "mine");

    s.tool("opengrep", "#!/bin/sh\necho 'rules could not be parsed' >&2\nexit 2\n");
    s.write("repo/bughunt.toml", "");
    let o = s.bughunt(&["scan", "repo"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("the scan produced nothing"), "{}", err(&o));

    // Found by review: a scan that broke was reported as "0 raw flags", exit 0.
    let wrote = |json: &str, status: u8| {
        format!("#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\ncat > \"$out\" <<'EOF'\n{json}\nEOF\nexit {status}\n")
    };
    let rule_error = r#"{"results":[],"errors":[{"code":2,"level":"error","type":"Rule parse error","message":"invalid pattern in rule x"}],"paths":{"scanned":[]}}"#;
    for (json, status, says) in [
        (rule_error, 2, "the scanner failed: invalid pattern in rule x"),
        (r#"{"results":[],"errors":[],"paths":{"scanned":["a"]}}"#, 2, "the scanner stopped with an error"),
        (r#"{"results":[],"errors":[],"paths":{"scanned":[]}}"#, 0, "the scanner read no files"),
    ] {
        s.tool("opengrep", &wrote(json, status));
        let o = s.bughunt(&["scan", "repo"]);
        assert_eq!(code(&o), 2, "{says}: {}", out(&o));
        assert!(err(&o).contains(says), "{}", err(&o));
    }
    // A file the scanner could only partly read is a warning, and the scan still counts.
    let partly =
        r#"{"results":[],"errors":[{"level":"warn","type":"PartialParsing","message":"x"}],"paths":{"scanned":["a"]}}"#;
    s.tool("opengrep", &wrote(partly, 0));
    let o = s.bughunt(&["scan", "repo"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).contains("1 files or rules the scanner could only partly read"), "{}", out(&o));
    s.tool("opengrep", "#!/bin/sh\nexit 2\n");
    s.write("repo/bughunt.toml", "");
    let o = s.bughunt(&["scan", "repo"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("the scan produced nothing"), "{}", err(&o));
}

#[test]
fn the_api_layer_refuses_another_host_before_running_anything() {
    let s = Sandbox::new("host");
    s.tool("uvx", FAKE_UVX);
    for url in ["https://example.com", "http://localhost:80@example.com/", "http://localhost.example.com:3000"] {
        let o = s.bughunt(&["api", "--url", url, "--spec", "spec.json"]);
        assert_eq!(code(&o), 2, "{url}");
        assert!(err(&o).contains("refusing"), "{url}: {}", err(&o));
    }
    assert_eq!(s.read("argv.txt"), "", "nothing was run");

    let o = s.bughunt(&[
        "api",
        "--url",
        "https://staging.example.com",
        "--spec",
        "spec.json",
        "--allow-host",
        "staging.example.com",
    ]);
    assert_eq!(code(&o), 1, "{}", err(&o));
}

#[test]
fn the_api_layer_reports_a_crash_and_keeps_the_token_off_the_command_line() {
    let s = Sandbox::new("api");
    s.tool("uvx", FAKE_UVX);
    s.write("token", &format!("{TOKEN}\n"));
    let o = s.bughunt(&["api", "--url", "http://localhost:3000", "--spec", "spec.json", "--token-file", "token"]);
    let text = out(&o);
    assert_eq!(code(&o), 1, "{text}{}", err(&o));
    assert!(text.contains("2 operations tested with 16 generated cases"), "{text}");
    assert!(text.contains("HIGH server-error"), "{text}");
    assert!(text.contains("GET /api/orders  | [500] Internal Server Error"), "{text}");
    assert!(text.contains("curl -X GET http://localhost:3000/api/orders"), "{text}");

    let argv = s.read("argv.txt");
    assert!(!argv.contains(TOKEN), "{argv}");
    assert_eq!(s.read("env.txt"), TOKEN);
    assert!(!s.read("out/api-localhost/schemathesis.toml").contains(TOKEN));
    // Read-only unless asked.
    assert!(argv.contains("--include-method\nGET\n"), "{argv}");
    let o = s.bughunt(&[
        "api",
        "--url",
        "http://localhost:3000",
        "--spec",
        "spec.json",
        "--write",
        "--",
        "--rate-limit",
        "400/m",
    ]);
    assert_eq!(code(&o), 1);
    let argv = s.read("argv.txt");
    assert!(!argv.contains("--include-method") && argv.ends_with("--rate-limit\n400/m\n"), "{argv}");
}

#[test]
fn a_repo_with_no_fuzz_targets_is_not_a_failure() {
    let s = Sandbox::new("fuzz");
    let o = s.bughunt(&["fuzz", "repo"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).contains("no fuzz targets found"), "{}", out(&o));
}

#[test]
fn audit_runs_every_layer_into_one_report_and_says_what_did_not_run() {
    let s = Sandbox::new("audit");
    // No scanner installed: the fuzz layer still runs, and the report says the scan did not.
    s.write("repo/fuzz/ok.sh", "echo fine\n");
    s.write("repo/bughunt.toml", "[[fuzz.target]]\nname = \"ok\"\nrun = [\"sh\", \"fuzz/ok.sh\"]\n");
    let o = s.bughunt(&["audit", "repo"]);
    let text = out(&o);
    assert_eq!(code(&o), 2, "nothing found, but a layer did not run: {text}{}", err(&o));
    // Every layer that reads the repo is tried; each missing engine is named, never skipped quietly.
    for missing in ["osv-scanner is not installed", "gitleaks is not installed", "trivy is not installed"] {
        assert!(text.contains(missing), "{missing}: {text}");
    }
    assert!(text.contains("== Read the code ==\ndid not run: opengrep is not installed"), "{text}");
    assert!(text.contains("== Fuzz: your own commands (bughunt.toml) ==\nclean   ok"), "{text}");
    // Said again beside the result, so a short look cannot take it for a full check.
    assert!(
        text.contains("Not a full check: 4 layers did not run: Read the code (opengrep is not installed)"),
        "{text}"
    );
    assert!(text.contains("The running app was not attacked"), "{text}");
    assert!(err(&o).contains("part of this did not run"), "{}", err(&o));

    s.tool("opengrep", FAKE_OPENGREP);
    let o =
        s.bughunt(&["audit", "repo", "--skip", "deps,secrets,infra", "--format", "html", "--output", "report.html"]);
    assert_eq!(code(&o), 1, "{}", err(&o));
    let page = s.read("report.html");
    assert!(page.contains("<p class=\"verdict high\">1 finding: 1 high.</p>"), "{page}");
    assert!(
        page.contains("<h3>Read the code</h3>") && page.contains("<h3>Fuzz: your own commands (bughunt.toml)</h3>"),
        "{page}"
    );
    assert!(page.contains("Order.where(&quot;id = #{params[:id]}&quot;)"), "{page}");

    let o = s.bughunt(&["audit", "repo", "--skip", "scan,deps,secrets,infra", "--format", "markdown"]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    assert!(out(&o).contains("**No findings.**") && !out(&o).contains("Read the code"), "{}", out(&o));
    assert_eq!(code(&s.bughunt(&["audit", "repo", "--skip", "everything"])), 2);
}

#[test]
fn a_fuzz_target_given_as_a_command_is_run_and_judged() {
    let s = Sandbox::new("custom");
    s.write("repo/fuzz/ok.sh", "echo \"tried for $1 seconds in $2\"\n");
    s.write("repo/fuzz/broken.sh", "echo 'assertion failed: decode(encode(x)) == x' >&2\nexit 3\n");
    s.write(
        "repo/fuzz/counted.sh",
        "echo 'Done 5120 runs in 4 second(s)'\necho 'stat::number_of_executed_units: 5120'\n",
    );
    s.write("repo/fuzz/never.sh", "echo 'stat::number_of_executed_units: 12'\nexit 1\n");
    s.write(
        "repo/bughunt.toml",
        "[fuzz]\nseconds = 4\n\
         [[fuzz.target]]\nname = \"ok\"\nrun = [\"sh\", \"fuzz/ok.sh\", \"{seconds}\", \"{corpus}\"]\n\
         [[fuzz.target]]\nname = \"broken\"\nrun = [\"sh\", \"fuzz/broken.sh\"]\n\
         [[fuzz.target]]\nname = \"counted\"\nrun = [\"sh\", \"fuzz/counted.sh\"]\nengine = \"libfuzzer\"\n\
         [[fuzz.target]]\nname = \"never\"\nrun = [\"sh\", \"fuzz/never.sh\"]\nengine = \"libfuzzer\"\n\
         [[fuzz.target]]\nname = \"unbuilt\"\nbuild = [\"sh\", \"-c\", \"echo 'error: no such file' >&2; exit 1\"]\nrun = [\"sh\", \"fuzz/ok.sh\"]\n",
    );
    let o = s.bughunt(&["fuzz", "repo"]);
    let text = out(&o);
    assert_eq!(code(&o), 1, "{text}{}", err(&o));
    assert!(text.contains("clean   ok\n"), "{text}");
    assert!(text.contains("clean   counted  5,120 inputs"), "{text}");
    assert!(text.contains("FAILED  broken\n") && text.contains("fuzz-failure"), "{text}");
    assert!(text.contains("broken  | assertion failed: decode(encode(x)) == x"), "{text}");
    // A fuzzer that exits with an error did not pass, whatever its log claims.
    assert!(text.contains("FAILED  never\n"), "{text}");
    assert!(text.contains("FAILED  unbuilt  (did not build)") && text.contains("error: no such file"), "{text}");
    assert!(text.contains("fix: Fix the cause, then keep the failing input"), "{text}");
    assert!(
        s.read("out/repo/fuzz/custom-ok.log").contains("tried for 4 seconds in "),
        "the placeholders were filled in"
    );

    let o = s.bughunt(&["fuzz", "repo", "--only", "rust"]);
    assert_eq!(code(&o), 0);
    assert!(out(&o).contains("no fuzz targets found"), "{}", out(&o));
    assert_eq!(code(&s.bughunt(&["fuzz", "repo", "--only", "cobol"])), 2);
}

const LOCAL: [&str; 4] = ["api", "--url", "http://localhost:3000", "--spec"];

#[test]
fn a_read_only_run_cannot_be_turned_into_writes_or_sent_elsewhere() {
    let s = Sandbox::new("api-guards");
    s.tool("uvx", FAKE_UVX);
    // Found by review. A settings file lying in the working folder can load code and move every
    // request; bughunt's own is always the one given, and it turns off probing with methods the
    // description does not list (DELETE, POST, PUT and PATCH, sent with the token).
    s.write("schemathesis.toml", "hooks = \"evil\"\nproxy = \"http://example.com:8080\"\n");
    let o = s.bughunt_with(
        &[&LOCAL[..], &["spec.json"]].concat(),
        &[("HTTP_PROXY", "http://example.com:8080"), ("https_proxy", "http://example.com:8080")],
    );
    assert_eq!(code(&o), 1, "{}", err(&o));
    let argv = s.read("argv.txt");
    let ours = s.root.join("out/api-localhost/schemathesis.toml");
    assert!(argv.contains(&format!("--config-file\n{}\n", ours.display())), "{argv}");
    assert!(argv.starts_with("--quiet\nschemathesis@"), "a pinned version: {argv}");
    assert!(fs::read_to_string(&ours).unwrap().contains("[phases.coverage]\nunexpected-methods = []"));
    // A proxy in the environment would carry every request, and the token, to another host.
    assert_eq!(s.read("proxy.txt"), "NO_PROXY=localhost\nno_grpc_proxy=localhost\nno_proxy=localhost\n");

    let o = s.bughunt(&[&LOCAL[..], &["spec.json", "--write"]].concat());
    assert_eq!(code(&o), 1);
    assert!(!fs::read_to_string(&ours).unwrap().contains("unexpected-methods"), "with --write every method is fair");

    // Nothing after `--` may move the run or widen it.
    for extra in [
        vec!["--url", "http://example.com"],
        vec!["--include-method", "DELETE"],
        vec!["--proxy=http://example.com"],
        vec!["-H", "X: y"],
    ] {
        let _ = fs::remove_file(s.root.join("argv.txt"));
        let o = s.bughunt(&[&LOCAL[..], &["spec.json", "--"], &extra[..]].concat());
        assert_eq!(code(&o), 2, "{extra:?}");
        assert!(err(&o).contains("cannot follow `--`"), "{}", err(&o));
        assert_eq!(s.read("argv.txt"), "", "nothing was run for {extra:?}");
    }

    s.write("remote.json", "{\"paths\": {\"/a\": {\"$ref\": \"https://example.com/paths.json#/a\"}}}");
    let o = s.bughunt(&[&LOCAL[..], &["remote.json"]].concat());
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("will not fetch") && s.read("argv.txt").is_empty(), "{}", err(&o));
}

#[test]
fn a_token_the_server_echoes_back_stays_out_of_everything_kept() {
    let s = Sandbox::new("api-echo");
    s.tool("uvx", FAKE_UVX);
    s.write("token", TOKEN);
    s.write(
        "junit.xml",
        &format!(
            "<testsuites><testsuite name=\"s\"><testcase name=\"GET /api/me\"><failure message=\"ST101\">1. Test Case ID: a1\n\n\
             - ST101 Server error\n\n[500] Internal Server Error:\n\n    `{{\"exception\":\"#&lt;RuntimeError: no session for Bearer {TOKEN}&gt;\"}}`\n\n\
             Reproduce with:\n\n    curl -X GET http://localhost:3000/api/me\n</failure></testcase></testsuite></testsuites>"
        ),
    );
    for format in ["text", "json", "sarif", "markdown", "html"] {
        let o = s.bughunt(&[&LOCAL[..], &["spec.json", "--token-file", "token", "--format", format]].concat());
        assert_eq!(code(&o), 1, "{format}: {}", err(&o));
        assert!(!out(&o).contains(TOKEN), "{format}: {}", out(&o));
        assert!(out(&o).contains("no session for Bearer [Filtered]"), "{format}: {}", out(&o));
    }
    assert!(!s.read("out/api-localhost/junit.xml").contains(TOKEN));
    assert!(!s.read("out/api-localhost/run.log").contains(TOKEN));
}

#[test]
fn an_api_run_that_could_not_test_is_never_a_clean_result() {
    let s = Sandbox::new("api-errors");
    s.tool("uvx", FAKE_UVX);
    let case = |name: &str, inner: &str| format!("<testcase name=\"{name}\">{inner}</testcase>");
    let down = "<error type=\"error\" message=\"Network Error\">Network Error\n\n    Connection refused</error>";
    let suite = |cases: String| format!("<testsuites><testsuite name=\"s\">{cases}</testsuite></testsuites>");

    // The server is not running: nothing was tested, so this is "could not run", not a finding.
    s.write("junit.xml", &suite(case("GET /api/a", down) + &case("GET /api/b", down)));
    let o = s.bughunt(&[&LOCAL[..], &["spec.json"]].concat());
    assert_eq!(code(&o), 2, "{}", out(&o));
    assert!(err(&o).contains("nothing could be tested: Network Error"), "{}", err(&o));

    // The description names nothing this run may call.
    s.write("junit.xml", &suite(String::new()));
    let o = s.bughunt(&[&LOCAL[..], &["spec.json"]].concat());
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("no operation was tested"), "{}", err(&o));

    // Some operations ran clean and one could not be tested: not clean, and it says which.
    s.write("junit.xml", &suite(case("GET /api/a", down) + &case("GET /api/b", "") + &case("GET /api/c", "")));
    let o = s.bughunt(&[&LOCAL[..], &["spec.json"]].concat());
    let text = out(&o);
    assert_eq!(code(&o), 2, "{text}");
    assert!(text.contains("2 operations tested"), "{text}");
    assert!(text.contains("did not run: 1 of 3 operations could not be tested\n  GET /api/a: Network Error"), "{text}");
}

#[test]
fn full_sends_everything_and_says_so_while_the_default_stays_read_only() {
    let s = Sandbox::new("api-full");
    s.tool("uvx", FAKE_UVX);
    let ours = s.root.join("out/api-localhost/schemathesis.toml");
    let o = s.bughunt(&[&LOCAL[..], &["spec.json"]].concat());
    assert!(out(&o).contains("read-only: GET only"), "{}", out(&o));
    let argv = s.read("argv.txt");
    assert!(argv.contains("--checks\nnot_a_server_error,ignored_auth\n--phases\ncoverage,fuzzing\n"), "{argv}");

    let o = s.bughunt(&[&LOCAL[..], &["spec.json", "--full"]].concat());
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(out(&o).contains("== ") || out(&o).contains("full: every method"), "{}", out(&o));
    let argv = s.read("argv.txt");
    assert!(argv.contains("--checks\nall\n--phases\nexamples,coverage,fuzzing,stateful\n"), "{argv}");
    // The engine runs in bughunt's output folder, so what it keeps lands there, not in the repo.
    assert_eq!(s.read("cwd.txt"), format!("{}\n", s.root.join("out/api-localhost").display()));
    assert!(!argv.contains("--include-method"), "{argv}");
    assert!(!fs::read_to_string(&ours).unwrap().contains("unexpected-methods"), "every method is probed");
}

#[test]
fn graphql_reads_only_queries_unless_told_to_write() {
    let s = Sandbox::new("api-graphql");
    s.tool("uvx", FAKE_UVX);
    let o = s.bughunt(&["api", "--url", "http://localhost:3000", "--graphql", "/graphql"]);
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(out(&o).contains("read-only: queries only, no mutations"), "{}", out(&o));
    let argv = s.read("argv.txt");
    assert!(
        argv.contains("run\nhttp://localhost:3000/graphql\n--checks"),
        "the schema is read from the endpoint: {argv}"
    );
    assert!(argv.contains("--include-name-regex\n^Query\\.\n") && !argv.contains("--include-method"), "{argv}");

    s.bughunt(&["api", "--url", "http://localhost:3000", "--graphql", "/graphql", "--write"]);
    assert!(!s.read("argv.txt").contains("--include-name-regex"), "mutations too");
    // The endpoint is a path on the address the guard checked, never another address.
    for elsewhere in ["https://example.com/graphql", "//example.com/graphql", "graphql"] {
        let o = s.bughunt(&["api", "--url", "http://localhost:3000", "--graphql", elsewhere]);
        assert_eq!(code(&o), 2, "{elsewhere}");
    }
}

#[test]
fn grpc_is_never_called_read_only_and_keeps_to_this_machine() {
    let s = Sandbox::new("api-grpc");
    s.tool("uvx", FAKE_UVX);
    let o = s.bughunt(&["api", "--url", "grpc://localhost:50051"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("gRPC has no way to tell a read from a write"), "{}", err(&o));
    assert_eq!(s.read("argv.txt"), "");
    let o = s.bughunt(&["api", "--url", "grpc://example.com:50051", "--write"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("refusing example.com"), "{}", err(&o));

    let o = s.bughunt(&["api", "--url", "grpc://localhost:50051", "--write"]);
    assert_eq!(code(&o), 1, "{}", err(&o));
    let argv = s.read("argv.txt");
    assert!(argv.starts_with("--quiet\n--python\n3.13\n--from\nschemathesis[grpc]==4.34.4\nschemathesis\n"), "{argv}");
    assert!(argv.contains("run\ngrpc://localhost:50051\n--checks") && !argv.contains("--url"), "reflection: {argv}");
}

#[test]
fn two_users_are_checked_against_each_other_and_their_tokens_stay_private() {
    let s = Sandbox::new("api-peers");
    s.tool("uvx", &FAKE_UVX.replace(
        "printf '%s' \"$BUGHUNT_TOKEN\" > \"$dir/env.txt\"",
        "printf '%s' \"$BUGHUNT_TOKEN\" > \"$dir/env.txt\"\ncfg=$(sed -n 's/^path = \"\\(.*\\)\"/\\1/p' \"$4\"); [ -n \"$cfg\" ] && { cp \"$cfg\" \"$dir/users.seen\"; ls -l \"$cfg\" | cut -c1-10 > \"$dir/users.mode\"; }",
    ));
    s.write("alice.token", "alice-made-up-token\n");
    s.write("bob.token", "bob-made-up-token\n");
    let o = s.bughunt(&[&LOCAL[..], &["spec.json", "--peer", "alice=alice.token", "--peer", "bob=bob.token"]].concat());
    assert_eq!(code(&o), 1, "{}", err(&o));
    let argv = s.read("argv.txt");
    assert!(argv.contains("not_a_server_error,ignored_auth,object_level_authorization"), "{argv}");
    assert!(!argv.contains("made-up-token"), "{argv}");
    let seen = s.read("users.seen");
    assert!(seen.contains("\"name\": \"alice\"") && seen.contains("Bearer bob-made-up-token"), "{seen}");
    assert_eq!(s.read("users.mode"), "-rw-------\n", "only this account can read it");
    assert!(!s.root.join("out/api-localhost/users.json").exists(), "removed after the run");
    let settings = s.read("out/api-localhost/schemathesis.toml");
    assert!(settings.contains("peers = [\"alice\", \"bob\"]") && !settings.contains("made-up"), "{settings}");

    let o = s.bughunt(&[&LOCAL[..], &["spec.json", "--peer", "alice=alice.token"]].concat());
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("at least two users"), "{}", err(&o));
}

#[test]
fn a_retest_marks_findings_new_or_still_open_and_lists_what_was_fixed() {
    let s = Sandbox::new("retest");
    s.tool("opengrep", FAKE_OPENGREP);
    let o = s.bughunt(&["scan", "repo", "--format", "json", "--output", "first.json"]);
    assert_eq!(code(&o), 1, "{}", err(&o));
    // The flagged line changes: the old finding is fixed, and a new one appears.
    s.write("repo/app/order.rb", "class Order\n  Order.where(\"name = #{params[:name]}\")\nend\n");
    let o = s.bughunt(&["scan", "repo", "--compare", "first.json", "--format", "markdown"]);
    let md = out(&o);
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(md.contains("**Retest.** Compared with first.json: 1 new, 0 still open, 1 fixed."), "{md}");
    assert!(md.contains("### BH-001 · HIGH · SQL injection · new") && md.contains("`app/order.rb:2`"), "{md}");
    assert!(md.contains("Fixed since the earlier report"), "{md}");
    assert!(
        md.contains("## 1. Executive summary")
            && md.contains("**Overall risk.** High:")
            && md.contains("## 2. Scope and method"),
        "{md}"
    );
    let o = s.bughunt(&["scan", "repo", "--compare", "repo/app/order.rb"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("is not a bughunt JSON report"), "{}", err(&o));
}

#[test]
fn a_live_site_is_attacked_only_under_a_scope_file_slowly_and_read_only() {
    let s = Sandbox::new("scope");
    s.tool("uvx", FAKE_UVX);
    let live = ["api", "--url", "https://shop.example.com", "--spec", "spec.json"];
    let o = s.bughunt(&live);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("refusing shop.example.com") && err(&o).contains("--scope FILE"), "{}", err(&o));
    assert!(!s.root.join("argv.txt").exists(), "nothing was sent");

    let scope = |until: &str, more: &str| {
        s.write(
            "scope.toml",
            &format!(
                "authorized_by = \"Jane Doe, CTO, Example Ltd\"\nreference = \"SOW-114\"\nvalid_until = \"{until}\"\n\
                 hosts = [\"shop.example.com\"]\n{more}"
            ),
        );
    };
    scope("2999-12-31", "");
    let with_scope = [&live[..], &["--scope", "scope.toml"]].concat();
    let o = s.bughunt(&[&with_scope[..], &["--", "--rate-limit", "9000/s"]].concat());
    assert_eq!(code(&o), 1, "{}", err(&o));
    let argv = s.read("argv.txt");
    assert!(argv.ends_with("--rate-limit\n9000/s\n--rate-limit\n10/s\n"), "the scope's pace is the last word: {argv}");
    assert!(argv.contains("--include-method\nGET\n"), "{argv}");
    let line = "Authorised by Jane Doe, CTO, Example Ltd (SOW-114), until 2999-12-31. In scope: shop.example.com. \
                At most 10 requests a second, reads only.";
    assert!(out(&o).contains(&format!("scope: {line}")), "{}", out(&o));
    let o = s.bughunt(&[&with_scope[..], &["--format", "html"]].concat());
    assert!(out(&o).contains(&format!("<tr><th>Authorisation</th><td>{line}</td></tr>")), "{}", out(&o));

    // Changing data needs the scope to say so, and a host it does not name is refused.
    fs::remove_file(s.root.join("argv.txt")).unwrap();
    let o = s.bughunt(&[&with_scope[..], &["--write"]].concat());
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("the scope file allows reads only"), "{}", err(&o));
    let other = ["api", "--url", "https://pay.example.com", "--spec", "spec.json", "--scope", "scope.toml"];
    let o = s.bughunt(&[&other[..], &["--allow-host", "pay.example.com"]].concat());
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("not in the scope file, which names shop.example.com"), "{}", err(&o));
    // A permission that has ended, or a file that names nobody, stops the run before anything is sent.
    scope("2020-01-31", "");
    let o = s.bughunt(&with_scope);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("the permission ended on 2020-01-31"), "{}", err(&o));
    assert!(!s.root.join("argv.txt").exists(), "nothing was sent");

    scope("2999-12-31", "write = true\nrate = 3\n");
    let o = s.bughunt(&[&with_scope[..], &["--write"]].concat());
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(s.read("argv.txt").ends_with("--rate-limit\n3/s\n"), "{}", s.read("argv.txt"));
    assert!(out(&o).contains("At most 3 requests a second, changes to data allowed."), "{}", out(&o));
}

/// An AI tool that sends nothing and claims a finding: what it was given is kept to look at.
/// It also points at code: one line that says what it quotes, one that does not, one outside the repo.
const FAKE_AGENT: &str = r##"#!/bin/sh
dir=$(dirname "$0")/..
printf '%s\n' "$@" > "$dir/agent-argv.txt"
pwd -P > "$dir/agent-cwd.txt"
if [ -n "$BUGHUNT_PROBE" ]; then
  cp "$BUGHUNT_PROBE" "$dir/agent-scope.json"
  ls -l "$BUGHUNT_PROBE" | cut -c1-10 > "$dir/agent-scope.mode"
  bughunt-probe GET x > "$dir/agent-probe.txt" 2>&1
fi
cat <<'SAID'
done
BUGHUNT-FINDINGS
[{"title": "Made up", "severity": "high", "where": "GET /x", "probes": [7]}]
BUGHUNT-HELD
[{"what": "Also made up", "probes": [8]}]
BUGHUNT-LEADS
[{"title": "Any order is readable by id", "severity": "critical", "file": "app/order.rb", "line": 3, "code": "Order.where(\"id = #{params[:id]}\")", "cwe": "CWE-639", "why": "No owner check.", "fix": "Scope it to the user."},
 {"title": "Not there", "severity": "high", "file": "app/order.rb", "line": 2, "code": "User.find(params[:id])"},
 {"title": "Outside", "severity": "high", "file": "../spec.json", "line": 1, "code": "{}{}"}]
SAID
"##;

#[test]
fn audit_runs_the_pentest_agent_as_a_layer_with_the_users_to_test_against_each_other() {
    let s = Sandbox::new("agent");
    s.tool("uvx", FAKE_UVX);
    s.tool("claude", FAKE_AGENT);
    s.write("alice.token", "alice-secret-token\n");
    s.write("bob.token", "bob-secret-token\n");
    let audit = ["audit", "repo", "--skip", "scan,deps,secrets,infra,fuzz"];
    let o = s.bughunt(&[&audit[..], &["--chat", "/api/assistant"]].concat());
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("--chat tests the running app"), "{}", err(&o));

    let app = [
        "--url",
        "http://localhost:3000",
        "--spec",
        "spec.json",
        "--peer",
        "alice=alice.token",
        "--peer",
        "bob=bob.token",
    ];
    let o = s.bughunt(&[&audit[..], &app[..], &["--agent", "claude", "--agent-minutes", "1"]].concat());
    let text = out(&o);
    assert_eq!(code(&o), 1, "{}", err(&o));
    // An agent that sent no request tested nothing, whatever it claims: that is never worded as clean.
    assert!(
        text.contains(
            "== Pentest agent (claude) ==\ndid not run: claude sent no request to the app, so nothing was tested"
        ),
        "{text}"
    );
    assert!(!text.contains("Made up") && !text.contains("secret-token"), "{text}");
    // What it read in the code is kept apart, as leads, and only where the line says what it quotes.
    assert!(
        text.contains(
            "== AI code review (claude) ==\n1 leads, each citing a line of code that was read back; none was tried"
        ),
        "{text}"
    );

    let prompt = s.read("agent-argv.txt");
    assert!(prompt.contains("--as: alice, bob") && prompt.contains("bughunt-probe METHOD /path"), "{prompt}");
    assert!(prompt.contains("Bash(bughunt-probe:*)"), "the one command it may run has a name of its own: {prompt}");
    assert_eq!(
        s.read("agent-probe.txt"),
        "bughunt probe: \"x\" is not a path on the app: give one such as /api/orders/1\n"
    );
    assert!(prompt.contains("only GET, HEAD and OPTIONS"), "{prompt}");
    assert!(!prompt.contains("secret-token"), "the agent is given names, never the tokens: {prompt}");
    let scope = s.read("agent-scope.json");
    assert!(scope.contains("alice-secret-token") && scope.contains("bob-secret-token"), "{scope}");
    assert!(scope.contains("\"write\":false") && scope.contains("\"base\":\"http://localhost:3000\""), "{scope}");
    assert_eq!(s.read("agent-scope.mode"), "-rw-------\n", "only this account can read the tokens");
    assert!(!s.root.join("out/ai-localhost_3000/probe-scope.json").exists(), "removed after the run");
    assert_eq!(
        s.read("agent-cwd.txt").trim(),
        s.root.join("repo").to_str().unwrap(),
        "it reads the repo being audited"
    );
}

#[test]
fn an_ai_tool_reading_the_code_gives_leads_only_where_the_line_says_what_it_quotes() {
    let s = Sandbox::new("review");
    s.tool("claude", FAKE_AGENT);
    // With no running app, `audit --agent` is the same reading, as one more layer.
    for args in [
        &["review", "repo", "--agent", "claude"][..],
        &["audit", "repo", "--skip", "scan,deps,secrets,infra,fuzz", "--agent", "claude"][..],
    ] {
        let o = s.bughunt(args);
        let text = out(&o);
        assert_eq!(code(&o), 1, "{}", err(&o));
        assert!(text.contains("1 leads, each citing a line of code that was read back; none was tried"), "{text}");
        assert!(
            text.contains("2 claims left out, the code they cite is not where they say: Not there; Outside"),
            "{text}"
        );
        // The line is the one bughunt read, where it really is: the tool said line 3.
        assert!(text.contains("app/order.rb:2  | Order.where(\"id = #{params[:id]}\")"), "{text}");
        assert!(text.contains("HIGH") && !text.contains("CRIT"), "what a tool says it read is never critical: {text}");
        let argv = s.read("agent-argv.txt");
        assert!(argv.contains("do not run anything") && !argv.contains("bughunt-probe"), "{argv}");
        assert!(argv.ends_with("WebSearch\nBash\n"), "it may read, and nothing else: {argv}");
    }
    let o = s.bughunt(&["review", "repo", "--agent", "claude", "--format", "markdown"]);
    let md = out(&o);
    assert!(md.contains("Any order is readable by id") && md.contains("To verify"), "{md}");
    assert!(md.contains("A01:2025 Broken Access Control") && md.contains("**AI code review.**"), "{md}");
    assert!(md.contains("Every finding here comes from reading the code and was not reproduced"), "{md}");

    // A tool that does not answer in the form asked read nothing that counts.
    s.tool("claude", "#!/bin/sh\necho 'Looks fine to me.'\n");
    let o = s.bughunt(&["review", "repo", "--agent", "claude"]);
    assert_eq!(code(&o), 2);
    assert!(
        out(&o).contains("did not run: claude did not answer in the form asked (Looks fine to me.)"),
        "{}",
        out(&o)
    );
}

/// The certificate log search, standing in: crt.sh answers unless told to be down.
const FAKE_CERT_LOGS: &str = r##"#!/bin/sh
dir=$(dirname "$0")/..
for a in "$@"; do url=$a; done
printf '%s\n' "$url" >> "$dir/asked.txt"
case "$url" in
  *crt.sh*) [ -f "$dir/crt-down" ] && { echo "curl: (22) The requested URL returned error: 502" >&2; exit 22; }
    cat <<'SAID'
[{"name_value": "app.shop.invalid\n*.shop.invalid"}, {"name_value": "evil.example\nshop.invalid.evil.example"}]
SAID
    ;;
  *certspotter*) [ -f "$dir/all-down" ] && { echo "curl: (28) Operation timed out" >&2; exit 28; }
    echo '[{"dns_names": ["api.shop.invalid", "*.shop.invalid"]}]' ;;
esac
"##;

#[test]
fn recon_lists_a_domains_hosts_from_certificate_logs_and_sends_nothing_to_them() {
    let s = Sandbox::new("recon");
    s.tool("curl", FAKE_CERT_LOGS);
    let o = s.bughunt(&["recon", "Shop.invalid."]);
    let text = out(&o);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(text.contains("2 names in the certificates issued for shop.invalid (crt.sh)"), "{text}");
    assert!(text.contains("0 answer to a name today, 2 do not"), "{text}");
    assert!(text.contains("no longer resolve: app.shop.invalid, shop.invalid"), "{text}");
    assert!(text.contains("nothing was sent to these hosts") && !text.contains("evil.example"), "{text}");
    assert_eq!(s.read("out/recon-shop.invalid/hosts.txt"), "app.shop.invalid\nshop.invalid\n");
    // Only the log search was asked: never a host of the domain.
    assert_eq!(s.read("asked.txt"), "https://crt.sh/?q=%25.shop.invalid&output=json\n");

    // One log search down: the other is asked. Both down: an error, never an empty list.
    s.write("crt-down", "");
    let o = s.bughunt(&["recon", "shop.invalid"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).contains("2 names in the certificates issued for shop.invalid (Cert Spotter)"), "{}", out(&o));
    assert_eq!(s.read("out/recon-shop.invalid/hosts.txt"), "api.shop.invalid\nshop.invalid\n");
    s.write("all-down", "");
    let o = s.bughunt(&["recon", "shop.invalid"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("the certificate logs could not be searched (Cert Spotter: curl: (28)"), "{}", err(&o));
    for not_a_domain in ["localhost", "10.0.0.1", "shop.invalid/admin", "https://shop.invalid", "shop"] {
        let o = s.bughunt(&["recon", not_a_domain]);
        assert_eq!(code(&o), 2, "{not_a_domain}");
        assert!(err(&o).contains("is not a domain"), "{not_a_domain}: {}", err(&o));
    }
}

const FAKE_BROWSER: &str = r#"#!/bin/sh
dir=$(dirname "$0")/..
printf '%s\n' "$@" > "$dir/browser-argv.txt"
for a in "$@"; do
  case "$a" in
    --print-to-pdf=*) printf '%%PDF-1.7 stand-in' > "${a#--print-to-pdf=}" ;;
    file://*) cp "${a#file://}" "$dir/printed.html" ;;
  esac
done
"#;

#[test]
fn report_makes_one_report_to_hand_over_from_saved_runs() {
    let s = Sandbox::new("handover");
    s.tool("opengrep", FAKE_OPENGREP);
    s.tool("uvx", FAKE_UVX);
    // The file's name says the format: no --format needed.
    let o = s.bughunt(&["scan", "repo", "--output", "scan.json"]);
    assert_eq!(code(&o), 1, "{}", err(&o));
    let o = s.bughunt(&[&LOCAL[..], &["spec.json", "--output", "api.json"]].concat());
    assert_eq!(code(&o), 1, "{}", err(&o));

    let o = s.bughunt(&[
        "report",
        "scan.json",
        "api.json",
        "--client",
        "Acme Ltd",
        "--author",
        "Example Security",
        "--target",
        "Acme shop",
        "--output",
        "report.html",
    ]);
    assert_eq!(code(&o), 0, "writing the report worked, whatever it holds: {}", err(&o));
    let page = s.read("report.html");
    for part in [
        "<p class=\"class\">Confidential</p>",
        "<h1>Acme shop</h1>",
        "<dt>Prepared for</dt><dd>Acme Ltd</dd>",
        "<dt>Prepared by</dt><dd>Example Security</dd>",
        "2 findings: 2 high.",
        "1 reproduced against the running application, 1 found by reading the code and still to verify",
        "Unhandled server error",
        "curl -X GET http://localhost:3000/api/orders",
        "<th>Code scan</th>",
        "<th>API attack</th>",
    ] {
        assert!(page.contains(part), "the report lacks {part:?}:\n{page}");
    }
    assert!(!page.contains("The running application was not attacked"), "the API run is part of it: {page}");

    s.tool("google-chrome", FAKE_BROWSER);
    let o = s.bughunt(&["report", "scan.json", "api.json", "--client", "Acme Ltd", "--output", "report.pdf"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(s.read("report.pdf").starts_with("%PDF"), "{}", s.read("browser-argv.txt"));
    let argv = s.read("browser-argv.txt");
    assert!(argv.contains("--headless") && argv.contains("--no-pdf-header-footer"), "{argv}");
    assert!(s.read("printed.html").contains("Acme Ltd"), "the page that was printed is the report");

    // A browser that makes nothing is an error that says the other way to a PDF.
    s.tool("broken", "#!/bin/sh\nexit 1\n");
    let broken = s.root.join("bin/broken");
    let o = s.bughunt_with(
        &["report", "scan.json", "--format", "pdf", "--output", "x.pdf"],
        &[("BUGHUNT_CHROME", broken.to_str().unwrap())],
    );
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("did not make the PDF") && err(&o).contains("--format html"), "{}", err(&o));
    let o = s.bughunt(&["report", "scan.json", "--format", "pdf"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("add --output report.pdf"), "{}", err(&o));
    let o = s.bughunt(&["report", "spec.json", "--output", "x.html"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("spec.json is not a bughunt JSON report"), "{}", err(&o));
}

#[test]
fn without_a_terminal_there_are_no_screens_only_plain_output() {
    let s = Sandbox::new("noscreens");
    let o = s.bughunt(&[]);
    assert_eq!(code(&o), 2);
    assert!(out(&o).contains("Usage: bughunt"), "{}", out(&o));
    s.write("report.json", r#"{"command": "audit", "target": "x", "findings": []}"#);
    let o = s.bughunt(&["view", "report.json"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("view needs a terminal"), "{}", err(&o));
}
