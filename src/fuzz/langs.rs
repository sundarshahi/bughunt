//! Finding each language's fuzz targets from the files a repo already has.
//!
//! One function per language. Each returns the targets it found and, when its fuzzer is not
//! installed, why they cannot run here. A language with no targets returns nothing.

use super::{libfuzzer_flags, Engine, Group, Opts, Step, Target};
use crate::{config, tools, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const KEYS: [&str; 9] = ["rust", "go", "python", "javascript", "ruby", "java", "c", "php", "custom"];

/// Folders that never hold a repo's own fuzz targets.
const NOT_OURS: [&str; 12] = [
    ".git",
    "node_modules",
    "vendor",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    "corpus",
    "artifacts",
];

pub fn detect(o: &Opts, cfg: &config::Fuzz) -> Result<Vec<Group>> {
    let mut groups = Vec::new();
    for found in
        [rust(o)?, go(o)?, python(o)?, javascript(o)?, ruby(o)?, java(o, cfg)?, c(o, cfg)?, php(o)?, custom(o, cfg)?]
    {
        groups.extend(found);
    }
    Ok(groups)
}

// ---------------------------------------------------------------- shared

fn make(dir: PathBuf) -> Result<PathBuf> {
    fs::create_dir_all(&dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    Ok(dir)
}

/// Where a target's inputs are kept between runs, so each run starts from what the last one learned.
fn corpus(o: &Opts, key: &str, name: &str) -> Result<PathBuf> {
    make(o.out.join("corpus").join(key).join(clean(name)))
}

/// Where a failing input is saved.
fn artifacts(o: &Opts, key: &str, name: &str) -> Result<PathBuf> {
    make(o.out.join("artifacts").join(key).join(clean(name)))
}

fn clean(name: &str) -> String {
    name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' }).collect()
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn rel(o: &Opts, path: &Path) -> String {
    text(path.strip_prefix(o.repo).unwrap_or(path))
}

fn stem(path: &Path) -> String {
    path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Files under the repo that `wanted` accepts, by name first and then by content.
/// ponytail: at most 6 folders deep and 20,000 files; a target kept deeper needs `[[fuzz.target]]`.
fn files(o: &Opts, wanted: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![(o.repo.to_path_buf(), 0)];
    let mut seen = 0;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else { continue };
            if o.skip.is_some_and(|skip| skip.is_match(&rel(o, &path))) {
                continue;
            }
            if kind.is_dir() {
                if depth < 6 && !NOT_OURS.contains(&tools::dir_name(&path).as_str()) {
                    stack.push((path, depth + 1));
                }
            } else if kind.is_file() {
                seen += 1;
                if seen > 20_000 {
                    return found;
                }
                if wanted(&path) {
                    found.push(path);
                }
            }
        }
    }
    found.sort();
    found
}

fn has_ext(path: &Path, exts: &[&str]) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| exts.contains(&e))
}

fn contains(path: &Path, needle: &str) -> bool {
    // A harness is small; anything over 1 MB is not one.
    fs::metadata(path).is_ok_and(|m| m.len() < 1_000_000) && tools::read_lossy(path).contains(needle)
}

/// Starting inputs for a target, in the two places people keep them.
fn seeds(o: &Opts, file: &Path, name: &str) -> Option<PathBuf> {
    let beside = file.with_file_name(format!("{name}_seed_corpus"));
    [o.repo.join("fuzz/seeds").join(name), beside].into_iter().find(|d| d.is_dir())
}

/// A word list for a target: `<target>.dict` beside it, or the first `fuzz/*.dict`.
fn dict(o: &Opts, file: Option<&Path>) -> Option<PathBuf> {
    if let Some(own) = file.map(|f| f.with_extension("dict")).filter(|d| d.is_file()) {
        return Some(own);
    }
    let mut all: Vec<PathBuf> =
        fs::read_dir(o.repo.join("fuzz")).ok()?.flatten().map(|e| e.path()).filter(|p| has_ext(p, &["dict"])).collect();
    all.sort();
    all.into_iter().next()
}

/// A tool by name on PATH, or by the path given.
fn have(tool: &str) -> bool {
    if tool.contains('/') {
        Path::new(tool).is_file()
    } else {
        tools::which(tool).is_some()
    }
}

fn missing(tool: &str, hint: &str) -> Option<String> {
    (!have(tool)).then(|| format!("{tool} is not installed: {hint}"))
}

/// A name for each file: its own, or its path when two files share one.
fn names(o: &Opts, found: &[PathBuf]) -> Vec<String> {
    let stems: Vec<String> = found.iter().map(|f| stem(f)).collect();
    found
        .iter()
        .zip(&stems)
        .map(|(file, own)| {
            if stems.iter().filter(|s| *s == own).count() > 1 {
                rel(o, &file.with_extension(""))
            } else {
                own.clone()
            }
        })
        .collect()
}

/// A program named in the environment, or the usual one.
fn program(var: &str, usual: &str) -> String {
    std::env::var(var).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| usual.to_string())
}

fn group(key: &'static str, title: &str, missing: Option<String>, targets: Vec<Target>) -> Option<Group> {
    (!targets.is_empty()).then(|| Group { key, title: title.to_string(), missing, targets })
}

// ---------------------------------------------------------------- Rust

/// Homebrew keeps rustup's cargo off PATH, and its own cargo cannot pick the nightly toolchain.
fn rustup() -> Option<PathBuf> {
    Some(PathBuf::from("/opt/homebrew/opt/rustup/bin")).filter(|p| p.is_dir())
}

fn cargo(args: Vec<String>) -> Step {
    Step {
        program: "cargo".into(),
        args,
        env: vec![("RUSTUP_TOOLCHAIN".into(), "nightly".into())],
        path_first: rustup(),
        ..Step::default()
    }
}

/// A group that cannot run: one stand-in target carries the reason.
fn waiting(key: &'static str, title: &str, why: String, what: &str) -> Result<Option<Group>> {
    let target = Target {
        name: what.into(),
        build: None,
        run: Step::default(),
        engine: Engine::Exit,
        repro: None,
        source: None,
    };
    Ok(group(key, title, Some(why), vec![target]))
}

fn rust(o: &Opts) -> Result<Option<Group>> {
    const TITLE: &str = "Rust (cargo-fuzz)";
    if !o.repo.join("fuzz/Cargo.toml").is_file() {
        return Ok(None);
    }
    if let Some(why) = missing("cargo-fuzz", "cargo install cargo-fuzz, and rustup toolchain install nightly") {
        return waiting("rust", TITLE, why, "fuzz/");
    }
    let mut list = Command::new("cargo");
    list.current_dir(o.repo).args(["fuzz", "list"]).env("RUSTUP_TOOLCHAIN", "nightly");
    if let Some(first) = rustup() {
        let mut dirs = vec![first];
        dirs.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
        list.env("PATH", std::env::join_paths(dirs).map_err(|e| e.to_string())?);
    }
    let Some(listed) = tools::capture(&mut list) else {
        let why = "cargo fuzz list failed: is the nightly toolchain installed? (rustup toolchain install nightly)";
        return waiting("rust", TITLE, why.into(), "fuzz/");
    };
    let mut targets = Vec::new();
    for name in listed.split_whitespace() {
        // cargo-fuzz keeps the corpus and failing inputs in the repo's own fuzz/ folder.
        let kept = format!("fuzz/corpus/{name}");
        make(o.repo.join(&kept))?;
        let mut args = vec!["fuzz".to_string(), "run".into(), name.into(), kept];
        let seeded = format!("fuzz/seeds/{name}");
        if o.repo.join(&seeded).is_dir() {
            args.push(seeded);
        }
        args.push("--".into());
        let flags = libfuzzer_flags(o.seconds, dict(o, None).as_deref(), Path::new(""));
        args.extend(flags.into_iter().filter(|f| !f.starts_with("-artifact_prefix")));
        let source = format!("fuzz/fuzz_targets/{name}.rs");
        targets.push(Target {
            name: name.to_string(),
            build: None,
            run: cargo(args),
            engine: Engine::LibFuzzer,
            repro: Some(format!("cargo +nightly fuzz run {name} {{input}}")),
            source: o.repo.join(&source).is_file().then_some(source),
        });
    }
    Ok(group("rust", TITLE, None, targets))
}

// ---------------------------------------------------------------- Go

fn go(o: &Opts) -> Result<Option<Group>> {
    const TITLE: &str = "Go (built in)";
    // No Fuzz function in any test file means nothing to run, with or without Go installed.
    let with_fuzz = files(o, |p| text(p).ends_with("_test.go") && contains(p, "func Fuzz"));
    if !o.repo.join("go.mod").is_file() || with_fuzz.is_empty() {
        return Ok(None);
    }
    if let Some(why) = missing("go", "install Go; fuzzing is built in") {
        return waiting("go", TITLE, why, "Fuzz*");
    }
    let listing = tools::capture(Command::new("go").current_dir(o.repo).args([
        "list",
        "-f",
        "{{.ImportPath}}\t{{.Dir}}",
        "./...",
    ]));
    let Some(listing) = listing else {
        return waiting("go", TITLE, "go list ./... failed in this module".into(), "Fuzz*");
    };
    let mut targets = Vec::new();
    for (pkg, dir) in listing.lines().filter_map(|l| l.split_once('\t')) {
        let Some(file) = with_fuzz.iter().find(|f| f.parent() == Some(Path::new(dir))) else { continue };
        let source = Some(rel(o, file));
        let listed = tools::capture(Command::new("go").current_dir(o.repo).args(["test", pkg, "-list", "^Fuzz"]));
        let Some(listed) = listed else {
            // The package has fuzz functions but does not compile. That is a failure to show,
            // not "no targets here".
            targets.push(Target {
                name: format!("{pkg} (does not build)"),
                build: None,
                run: Step::new("go", &["test", pkg, "-list", "^Fuzz"]),
                engine: Engine::Go,
                repro: None,
                source,
            });
            continue;
        };
        for func in listed.lines().filter(|l| l.starts_with("Fuzz")) {
            let only = format!("^{func}$");
            targets.push(Target {
                name: format!("{pkg} {func}"),
                build: None,
                run: Step::new(
                    "go",
                    &["test", pkg, "-run", "^$", "-fuzz", &only, "-fuzztime", &format!("{}s", o.seconds)],
                ),
                engine: Engine::Go,
                // Go keeps the failing input in testdata/, where a plain test run replays it.
                repro: Some(format!("go test {pkg} -run '{only}'")),
                source: source.clone(),
            });
        }
    }
    Ok(group("go", TITLE, None, targets))
}

// ---------------------------------------------------------------- libFuzzer-based: shared

/// The arguments every libFuzzer-based target ends with: where its inputs are kept, its seeds,
/// and the flags. Returns them with the folder failing inputs are saved in.
fn libfuzzer_tail(o: &Opts, key: &str, name: &str, file: &Path) -> Result<(Vec<String>, PathBuf)> {
    let (kept, saved) = (corpus(o, key, name)?, artifacts(o, key, name)?);
    let mut tail = vec![text(&kept)];
    tail.extend(seeds(o, file, name).map(|s| text(&s)));
    tail.extend(libfuzzer_flags(o.seconds, dict(o, Some(file)).as_deref(), &saved));
    Ok((tail, saved))
}

// ---------------------------------------------------------------- Python

fn python(o: &Opts) -> Result<Option<Group>> {
    const TITLE: &str = "Python (Atheris)";
    let found = files(o, |p| has_ext(p, &["py"]) && contains(p, "atheris.Setup("));
    if found.is_empty() {
        return Ok(None);
    }
    let py = program("BUGHUNT_PYTHON", "python3");
    let mut why = missing(&py, "install Python 3");
    if why.is_none() && tools::capture(Command::new(&py).args(["-c", "import atheris"])).is_none() {
        why = Some(format!(
            "Atheris is not installed for {py}: pip install atheris (or point BUGHUNT_PYTHON at a Python that has it)"
        ));
    }
    let mut targets = Vec::new();
    for (file, name) in found.iter().zip(names(o, &found)) {
        let script = rel(o, file);
        let (tail, _) = libfuzzer_tail(o, "python", &name, file)?;
        let mut args = vec![script.clone()];
        args.extend(tail);
        targets.push(Target {
            name,
            build: None,
            run: Step { program: py.clone(), args, ..Step::default() },
            engine: Engine::LibFuzzer,
            repro: Some(format!("{py} {script} {{input}}")),
            source: Some(script),
        });
    }
    Ok(group("python", TITLE, why, targets))
}

// ---------------------------------------------------------------- JavaScript and TypeScript

fn javascript(o: &Opts) -> Result<Option<Group>> {
    const TITLE: &str = "JavaScript and TypeScript (Jazzer.js)";
    const EXPORTS: [&str; 5] = [
        "module.exports.fuzz",
        "exports.fuzz",
        "export function fuzz",
        "export async function fuzz",
        "export const fuzz",
    ];
    let found = files(o, |p| {
        has_ext(p, &["js", "cjs", "mjs", "ts"])
            && !text(p).ends_with(".d.ts")
            && rel(o, p).to_lowercase().contains("fuzz")
            && EXPORTS.iter().any(|export| contains(p, export))
    });
    if found.is_empty() {
        return Ok(None);
    }
    let jazzer = "node_modules/.bin/jazzer";
    let why = (!o.repo.join(jazzer).exists())
        .then(|| "Jazzer.js is not installed in this repo: npm install --save-dev @jazzer.js/core".to_string());
    let mut targets = Vec::new();
    for (file, name) in found.iter().zip(names(o, &found)) {
        let script = rel(o, file);
        // Jazzer.js cannot run TypeScript, so a .ts target is compiled first. The output goes
        // under node_modules so that it can still load the repo's own packages.
        let (build, module) = if has_ext(file, &["ts"]) {
            let compiled = format!("node_modules/.cache/bughunt/{}.js", rel(o, &file.with_extension("")));
            let tsc = "node_modules/.bin/tsc \"$@\"; test -f \"$0\"";
            // --allowJs: the JavaScript files the target imports are carried along, so they still resolve.
            let mut options = vec!["--target", "es2020", "--module", "commonjs", "--esModuleInterop", "--allowJs"];
            options.extend(["--skipLibCheck", "--rootDir", ".", "--outDir"]);
            let mut args = vec!["-c".to_string(), tsc.into(), compiled.clone()];
            args.extend(options.iter().map(|s| s.to_string()));
            args.extend(["node_modules/.cache/bughunt".to_string(), script.clone()]);
            (Some(Step { program: "sh".into(), args, ..Step::default() }), compiled)
        } else {
            (None, script.clone())
        };
        let (tail, _) = libfuzzer_tail(o, "javascript", &name, file)?;
        // Jazzer.js sets libFuzzer's -timeout itself, from its own --timeout in milliseconds.
        let mut args = vec![module.clone(), "--timeout=5000".to_string()];
        let flags_at = tail.iter().position(|a| a.starts_with('-')).unwrap_or(tail.len());
        args.extend(tail[..flags_at].iter().cloned());
        args.push("--".into());
        args.extend(tail[flags_at..].iter().filter(|a| !a.starts_with("-timeout=")).cloned());
        targets.push(Target {
            name,
            build,
            run: Step { program: jazzer.into(), args, ..Step::default() },
            engine: Engine::LibFuzzer,
            repro: Some(format!("npx jazzer {module} {{input}}")),
            source: Some(script),
        });
    }
    Ok(group("javascript", TITLE, why, targets))
}

// ---------------------------------------------------------------- Ruby

fn ruby(o: &Opts) -> Result<Option<Group>> {
    const TITLE: &str = "Ruby (Ruzzy)";
    let tracers = files(o, |p| has_ext(p, &["rb"]) && contains(p, "Ruzzy.trace("));
    let harnesses = files(o, |p| has_ext(p, &["rb"]) && contains(p, "Ruzzy.fuzz("));
    // Pure Ruby is fuzzed through a small tracer file that names the harness; that is what is
    // run. A harness no tracer names (a C extension's) is run itself.
    let traced: String = tracers.iter().map(|t| tools::read_lossy(t)).collect();
    let mut found = tracers.clone();
    found.extend(harnesses.into_iter().filter(|h| !tracers.contains(h) && !traced.contains(&stem(h))));
    found.sort();
    if found.is_empty() {
        return Ok(None);
    }
    let rb = program("BUGHUNT_RUBY", "ruby");
    let mut why = missing(&rb, "install Ruby");
    let asan = tools::capture(Command::new(&rb).args(["-e", "require \"ruzzy\"; print Ruzzy::ASAN_PATH"]))
        .filter(|p| !p.is_empty());
    if why.is_none() && asan.is_none() {
        why = Some(format!("Ruzzy is not installed for {rb}: see its README (gem install ruzzy, built with clang)"));
    }
    // Ruzzy needs the sanitizer loaded into Ruby before anything else.
    let preload = if cfg!(target_os = "macos") { "DYLD_INSERT_LIBRARIES" } else { "LD_PRELOAD" };
    let env = vec![
        (preload.to_string(), asan.unwrap_or_default()),
        ("ASAN_OPTIONS".to_string(), "allocator_may_return_null=1:detect_leaks=0:use_sigaltstack=0".to_string()),
    ];
    let mut targets = Vec::new();
    for (file, name) in found.iter().zip(names(o, &found)) {
        let (tail, _) = libfuzzer_tail(o, "ruby", &name, file)?;
        let script = file.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        let mut args = vec![script.clone()];
        // libFuzzer's timeout alarm kills Ruby mid-run (Ruzzy issue 22); its maintainers say to
        // turn it off. bughunt's own time limit still stops a target that hangs.
        args.extend(tail.into_iter().map(|a| if a.starts_with("-timeout=") { "-timeout=-1".to_string() } else { a }));
        targets.push(Target {
            name,
            build: None,
            // The tracer names its harness relative to itself, so it is run from its own folder.
            run: Step {
                program: rb.clone(),
                args,
                env: env.clone(),
                dir: file.parent().map(Path::to_path_buf),
                direct: true,
                ..Step::default()
            },
            engine: Engine::LibFuzzer,
            repro: Some(format!(
                "{rb} {script} {{input}}  (in {}, with Ruzzy's preload set)",
                rel(o, file.parent().unwrap_or(file))
            )),
            source: Some(rel(o, file)),
        });
    }
    Ok(group("ruby", TITLE, why, targets))
}

// ---------------------------------------------------------------- Java

fn java(o: &Opts, cfg: &config::Fuzz) -> Result<Option<Group>> {
    const TITLE: &str = "Java (Jazzer)";
    let found = files(o, |p| has_ext(p, &["java"]) && contains(p, "fuzzerTestOneInput"));
    if found.is_empty() {
        return Ok(None);
    }
    let hint = "download it for your system from github.com/CodeIntelligenceTesting/jazzer/releases and put it on PATH";
    let why = missing("jazzer", hint).or(missing("javac", "install a JDK"));
    // The jar that comes with the launcher holds the API a harness may import.
    let api = tools::which("jazzer")
        .and_then(|p| p.parent().map(|d| d.join("jazzer_standalone.jar")))
        .filter(|j| j.is_file());
    let package = regex::Regex::new(r"(?m)^\s*package\s+([\w.]+)\s*;").unwrap();
    let mut targets = Vec::new();
    for (file, name) in found.iter().zip(names(o, &found)) {
        let source = tools::read_lossy(file);
        let class = match package.captures(&source) {
            Some(p) => format!("{}.{}", &p[1], stem(file)),
            None => stem(file),
        };
        let classes = make(o.out.join("build").join("java").join(clean(&name)))?;
        let mut compile_with: Vec<String> = api.iter().map(|j| text(j)).collect();
        compile_with.extend(cfg.java_classpath.iter().cloned());
        let mut build = vec!["-d".to_string(), text(&classes)];
        if !compile_with.is_empty() {
            build.extend(["-cp".to_string(), compile_with.join(":")]);
        }
        build.push(rel(o, file));
        let mut run_with = vec![text(&classes)];
        run_with.extend(cfg.java_classpath.iter().cloned());
        let (tail, saved) = libfuzzer_tail(o, "java", &name, file)?;
        let launch = vec![format!("--cp={}", run_with.join(":")), format!("--target_class={class}")];
        let mut args = launch.clone();
        // Jazzer also writes a Java file that replays the input; keep it with the input, not in the repo.
        args.push(format!("--reproducer_path={}", saved.display()));
        args.extend(tail);
        targets.push(Target {
            name,
            build: Some(Step { program: "javac".into(), args: build, ..Step::default() }),
            run: Step { program: "jazzer".into(), args, ..Step::default() },
            engine: Engine::LibFuzzer,
            repro: Some(format!("jazzer {} {{input}}", launch.join(" "))),
            source: Some(rel(o, file)),
        });
    }
    Ok(group("java", TITLE, why, targets))
}

// ---------------------------------------------------------------- C and C++

/// A clang that has libFuzzer. Apple's does not, so on a Mac Homebrew's is looked for first.
fn clang(cpp: bool) -> String {
    let (var, name) = if cpp { ("CXX", "clang++") } else { ("CC", "clang") };
    if let Ok(given) = std::env::var(var) {
        if !given.is_empty() {
            return given;
        }
    }
    let mut brewed: Vec<PathBuf> = ["/opt/homebrew/opt", "/usr/local/opt"]
        .iter()
        .filter_map(|opt| fs::read_dir(opt).ok())
        .flat_map(|entries| entries.flatten().map(|e| e.path()))
        .filter(|p| tools::dir_name(p) == "llvm" || tools::dir_name(p).starts_with("llvm@"))
        .map(|p| p.join("bin").join(name))
        .filter(|p| p.is_file())
        .collect();
    brewed.sort();
    brewed.pop().map(|p| text(&p)).unwrap_or_else(|| name.to_string())
}

fn c(o: &Opts, cfg: &config::Fuzz) -> Result<Option<Group>> {
    const TITLE: &str = "C and C++ (libFuzzer)";
    let found = files(o, |p| has_ext(p, &["c", "cc", "cpp", "cxx"]) && contains(p, "LLVMFuzzerTestOneInput"));
    if found.is_empty() {
        return Ok(None);
    }
    let mut why = None;
    let mut targets = Vec::new();
    for (file, name) in found.iter().zip(names(o, &found)) {
        let cpp = !has_ext(file, &["c"]);
        let compiler = clang(cpp);
        why = why.or(missing(&compiler, "install clang (LLVM); Apple's clang has no libFuzzer, Homebrew's does"));
        let binary = make(o.out.join("build").join("c"))?.join(clean(&name));
        let mut build: Vec<String> = ["-g", "-O1", "-fsanitize=fuzzer,address", "-I.", "-Iinclude", "-Isrc"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // The usual variables, then the repo's own settings: the project's sources and libraries go here.
        let from_env = std::env::var(if cpp { "CXXFLAGS" } else { "CFLAGS" }).unwrap_or_default();
        build.extend(from_env.split_whitespace().map(str::to_string));
        build.extend(cfg.c_flags.iter().cloned());
        build.extend([rel(o, file), "-o".to_string(), text(&binary)]);
        let (tail, _) = libfuzzer_tail(o, "c", &name, file)?;
        targets.push(Target {
            name,
            build: Some(Step { program: compiler, args: build, ..Step::default() }),
            run: Step { program: text(&binary), args: tail, ..Step::default() },
            engine: Engine::LibFuzzer,
            repro: Some(format!("{} {{input}}", binary.display())),
            source: Some(rel(o, file)),
        });
    }
    Ok(group("c", TITLE, why, targets))
}

// ---------------------------------------------------------------- PHP

fn php(o: &Opts) -> Result<Option<Group>> {
    const TITLE: &str = "PHP (PHP-Fuzzer)";
    let found = files(o, |p| has_ext(p, &["php"]) && contains(p, "->setTarget("));
    if found.is_empty() {
        return Ok(None);
    }
    // Either `php-fuzzer` on PATH, or the downloaded phar named in the environment.
    let phar = std::env::var("BUGHUNT_PHP_FUZZER").ok().filter(|p| !p.is_empty());
    let (tool, first) = match &phar {
        Some(phar) => ("php".to_string(), vec![phar.clone()]),
        None => ("php-fuzzer".to_string(), vec![]),
    };
    let hint = "put php-fuzzer on PATH, or point BUGHUNT_PHP_FUZZER at php-fuzzer.phar (github.com/nikic/PHP-Fuzzer)";
    let why = missing(&tool, hint)
        .or(phar.as_ref().filter(|p| !Path::new(p).is_file()).map(|p| format!("{p} is not a file: {hint}")));
    let mut targets = Vec::new();
    for (file, name) in found.iter().zip(names(o, &found)) {
        let (kept, saved) = (corpus(o, "php", &name)?, artifacts(o, "php", &name)?);
        let mut args = first.clone();
        args.extend(["fuzz".to_string(), "--timeout".into(), "5".into()]);
        if let Some(words) = dict(o, Some(file)) {
            args.extend(["--dict".to_string(), text(&words)]);
        }
        args.extend([text(file), text(&kept)]);
        targets.push(Target {
            name,
            build: None,
            // It writes failing inputs to the folder it is run in, so it is run where they are kept.
            run: Step { program: tool.clone(), args, dir: Some(saved), ..Step::default() },
            engine: Engine::Php,
            repro: Some(
                format!("{} {} run-single {} {{input}}", tool, first.join(" "), rel(o, file)).replace("  ", " "),
            ),
            source: Some(rel(o, file)),
        });
    }
    Ok(group("php", TITLE, why, targets))
}

// ---------------------------------------------------------------- your own command

/// `[[fuzz.target]]` in bughunt.toml: a target given as its own command.
fn custom(o: &Opts, cfg: &config::Fuzz) -> Result<Option<Group>> {
    let mut targets = Vec::new();
    for t in &cfg.targets {
        let named = |what: &str| format!("fuzz.target {:?}: {what}", t.name);
        if t.name.is_empty() || clean(&t.name) != t.name {
            return Err(named("a name is letters, digits, '-', '_' and '.'"));
        }
        if t.run.is_empty() {
            return Err(named("run needs a command"));
        }
        let (kept, saved) = (corpus(o, "custom", &t.name)?, artifacts(o, "custom", &t.name)?);
        let fill = |part: &String| {
            part.replace("{seconds}", &o.seconds.to_string())
                .replace("{corpus}", &text(&kept))
                .replace("{artifacts}", &text(&saved))
        };
        let env: Vec<(String, String)> = t.env.iter().map(|(k, v)| (k.clone(), fill(v))).collect();
        let step = |parts: &[String]| Step {
            program: fill(&parts[0]),
            args: parts[1..].iter().map(fill).collect(),
            env: env.clone(),
            ..Step::default()
        };
        let engine = match t.engine.as_deref() {
            None | Some("exit") => Engine::Exit,
            Some("libfuzzer") => Engine::LibFuzzer,
            Some("afl") => Engine::Afl(saved.join("default")),
            Some(other) => return Err(named(&format!("engine {other:?} is not one of libfuzzer, afl, exit"))),
        };
        targets.push(Target {
            name: t.name.clone(),
            build: (!t.build.is_empty()).then(|| step(&t.build)),
            run: step(&t.run),
            engine,
            repro: None,
            source: o.repo.join("bughunt.toml").is_file().then(|| "bughunt.toml".to_string()),
        });
    }
    Ok(group("custom", "your own commands (bughunt.toml)", None, targets))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Repo(PathBuf);

    impl Repo {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("bughunt-langs-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("repo")).unwrap();
            Repo(dir.canonicalize().unwrap())
        }

        fn write(&self, path: &str, body: &str) -> &Self {
            let file = self.0.join("repo").join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, body).unwrap();
            self
        }

        fn with<T>(&self, run: impl FnOnce(&Opts) -> T) -> T {
            let (repo, out) = (self.0.join("repo"), self.0.join("out"));
            run(&Opts { repo: &repo, seconds: 7, out: &out, skip: None })
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn own(name: &str, run: &[&str], engine: Option<&str>) -> config::Fuzz {
        let target = config::FuzzTarget {
            name: name.into(),
            build: vec![],
            run: run.iter().map(|s| s.to_string()).collect(),
            engine: engine.map(str::to_string),
            env: [("AFL_NO_UI".to_string(), "1".to_string()), ("OUT".to_string(), "{artifacts}".to_string())].into(),
        };
        config::Fuzz { targets: vec![target], ..config::Fuzz::default() }
    }

    #[test]
    fn a_command_from_the_settings_file_gets_its_seconds_and_folders() {
        let repo = Repo::new("custom");
        repo.with(|o| {
            let cfg = own("decode", &["sh", "fuzz/run.sh", "{seconds}", "{corpus}", "-o={artifacts}"], Some("afl"));
            let g = custom(o, &cfg).unwrap().unwrap();
            let t = &g.targets[0];
            assert_eq!((g.key, t.run.program.as_str(), t.run.args[1].as_str()), ("custom", "sh", "7"));
            assert!(t.run.args[2].ends_with("out/corpus/custom/decode") && Path::new(&t.run.args[2]).is_dir());
            assert!(t.run.args[3].starts_with("-o=") && t.run.args[3].ends_with("out/artifacts/custom/decode"));
            assert!(matches!(&t.engine, Engine::Afl(dir) if dir.ends_with("artifacts/custom/decode/default")));
            assert_eq!(t.run.env[0], ("AFL_NO_UI".to_string(), "1".to_string()));
            assert!(
                t.run.env[1].1.ends_with("out/artifacts/custom/decode"),
                "placeholders are filled in variables too"
            );
            assert!(custom(o, &config::Fuzz::default()).unwrap().is_none());
        });
    }

    #[test]
    fn a_bad_target_in_the_settings_file_is_an_error_that_names_it() {
        let repo = Repo::new("custom-bad");
        repo.with(|o| {
            for (cfg, says) in [
                (own("../up", &["true"], None), "a name is"),
                (own("x", &[], None), "run needs a command"),
                (own("x", &["true"], Some("magic")), "is not one of"),
            ] {
                let err = custom(o, &cfg).err().unwrap();
                assert!(err.contains(says) && err.contains("fuzz.target"), "{err}");
            }
        });
    }

    #[test]
    fn looking_for_targets_skips_what_is_not_the_repos_own_code() {
        let repo = Repo::new("walk");
        repo.write("fuzz/fuzz_a.py", "import atheris")
            .write("node_modules/x/fuzz_b.py", "import atheris")
            .write("a/b/fuzz_c.py", "nothing");
        repo.with(|o| {
            let found = files(o, |p| has_ext(p, &["py"]) && contains(p, "import atheris"));
            assert_eq!(found.iter().map(|p| rel(o, p)).collect::<Vec<_>>(), ["fuzz/fuzz_a.py"]);
        });
    }

    fn found(o: &Opts, group: Option<Group>) -> Vec<(String, String, String)> {
        let g = group.expect("a group");
        g.targets
            .iter()
            .map(|t| (t.name.clone(), t.run.program.clone(), t.source.clone().unwrap_or_default()))
            .map(|(n, p, s)| (n, p.replace(&text(o.out), "<out>"), s))
            .collect()
    }

    #[test]
    fn each_language_is_found_by_what_its_harness_contains() {
        let repo = Repo::new("detect");
        repo.write("fuzz/parse_fuzzer.py", "import atheris\natheris.Setup(sys.argv, TestOneInput)\natheris.Fuzz()\n")
            .write("tests/helper.py", "import atheris  # mentions it, runs nothing\n")
            .write("fuzz/fuzz_decode.js", "module.exports.fuzz = function (data) {};\n")
            .write("fuzz/fuzz_encode.ts", "export function fuzz(data: Buffer): void {}\n")
            .write("src/fuzzy.d.ts", "export function fuzz(data: Buffer): void;\n")
            .write("src/search.js", "module.exports.fuzz = () => {}; // a fuzzy search, not a target\n")
            .write("fuzz/fuzz_codec.rb", "require 'ruzzy'\nRuzzy.trace('fuzz_codec_harness.rb')\n")
            .write("fuzz/fuzz_codec_harness.rb", "Ruzzy.fuzz(lambda { |data| 0 })\n")
            .write("fuzz/fuzz_ext.rb", "Ruzzy.fuzz(lambda { |data| 0 })\n")
            .write("fuzz/CodecFuzzer.java", "package com.example.shop;\npublic class CodecFuzzer { public static void fuzzerTestOneInput(byte[] b) {} }\n")
            .write("fuzz/parse_fuzzer.cc", "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { return 0; }\n")
            .write("fuzz/target_decode.php", "<?php\n$config->setTarget(function (string $input) {});\n")
            .write("fuzz/seeds/parse_fuzzer/one", "x")
            .write("fuzz/parse_fuzzer.dict", "\"x\"\n");
        repo.with(|o| {
            let py = python(o).unwrap().unwrap();
            assert_eq!((py.key, py.targets.len(), py.targets[0].name.as_str()), ("python", 1, "parse_fuzzer"));
            let run = &py.targets[0].run.args;
            assert_eq!(run[0], "fuzz/parse_fuzzer.py");
            assert!(
                run[1].ends_with("out/corpus/python/parse_fuzzer") && run[2].ends_with("fuzz/seeds/parse_fuzzer"),
                "{run:?}"
            );
            assert!(run.iter().any(|a| a.starts_with("-dict=") && a.ends_with("fuzz/parse_fuzzer.dict")), "{run:?}");
            assert!(
                run.contains(&"-max_total_time=7".to_string())
                    && run.iter().any(|a| a.starts_with("-artifact_prefix="))
            );

            let js = javascript(o).unwrap().unwrap();
            let names: Vec<_> = js.targets.iter().map(|t| t.name.as_str()).collect();
            assert_eq!(names, ["fuzz_decode", "fuzz_encode"], "not the type file, not the fuzzy search");
            assert!(js.missing.as_deref().unwrap().contains("npm install --save-dev @jazzer.js/core"));
            let (plain, typed) = (&js.targets[0], &js.targets[1]);
            assert!(plain.build.is_none() && plain.run.args[..2] == ["fuzz/fuzz_decode.js", "--timeout=5000"]);
            assert!(!plain.run.args.iter().any(|a| a.starts_with("-timeout=")), "Jazzer.js sets that one itself");
            let dashes = plain.run.args.iter().position(|a| a == "--").unwrap();
            assert!(
                plain.run.args[dashes + 1..].iter().all(|a| a.starts_with('-'))
                    && plain.run.args[2..dashes].iter().all(|a| !a.starts_with('-'))
            );
            assert_eq!(typed.run.args[0], "node_modules/.cache/bughunt/fuzz/fuzz_encode.js");
            let build = typed.build.as_ref().unwrap();
            assert_eq!(
                (build.program.as_str(), build.args[2].as_str(), build.args.last().unwrap().as_str()),
                ("sh", "node_modules/.cache/bughunt/fuzz/fuzz_encode.js", "fuzz/fuzz_encode.ts")
            );

            let rb = ruby(o).unwrap().unwrap();
            let names: Vec<_> = rb.targets.iter().map(|t| t.name.as_str()).collect();
            assert_eq!(
                names,
                ["fuzz_codec", "fuzz_ext"],
                "the tracer stands for its harness; a harness alone is run itself"
            );
            let run = &rb.targets[0].run;
            assert!(run.direct && run.dir.as_ref().unwrap().ends_with("repo/fuzz") && run.args[0] == "fuzz_codec.rb");
            assert!(run.args.contains(&"-timeout=-1".to_string()) && !run.args.contains(&"-timeout=5".to_string()));

            let cfg = config::Fuzz {
                java_classpath: vec!["build/classes".into()],
                c_flags: vec!["src/codec.c".into()],
                ..config::Fuzz::default()
            };
            let jv = java(o, &cfg).unwrap().unwrap();
            let t = &jv.targets[0];
            assert_eq!(t.name, "CodecFuzzer");
            assert!(
                t.run.args[0].starts_with("--cp=")
                    && t.run.args[0].ends_with("out/build/java/CodecFuzzer:build/classes"),
                "{:?}",
                t.run.args
            );
            assert_eq!(t.run.args[1], "--target_class=com.example.shop.CodecFuzzer");
            assert_eq!(t.build.as_ref().unwrap().args.last().unwrap(), "fuzz/CodecFuzzer.java");

            let cc = c(o, &cfg).unwrap().unwrap();
            let build = cc.targets[0].build.as_ref().unwrap();
            assert!(build.program.ends_with("clang++"), "{}", build.program);
            let tail = &build.args[build.args.len() - 4..];
            assert_eq!(tail[..3], ["src/codec.c", "fuzz/parse_fuzzer.cc", "-o"]);
            assert!(tail[3].ends_with("out/build/c/parse_fuzzer") && cc.targets[0].run.program == tail[3]);

            let ph = php(o).unwrap().unwrap();
            let run = &ph.targets[0].run;
            assert_eq!((ph.targets[0].name.as_str(), &ph.targets[0].engine), ("target_decode", &Engine::Php));
            assert!(
                run.args.contains(&"fuzz".to_string())
                    && run.args[run.args.len() - 2].ends_with("repo/fuzz/target_decode.php")
            );
            assert!(
                run.dir.as_ref().unwrap().ends_with("out/artifacts/php/target_decode"),
                "failing inputs land where they are kept"
            );
            let _ = found(o, Some(ph));
        });
    }

    #[test]
    fn a_repo_can_keep_folders_from_being_searched_for_targets() {
        let repo = Repo::new("skip");
        repo.write("fuzz/fuzz_a.py", "atheris.Setup(").write("examples/py/fuzz_b.py", "atheris.Setup(");
        let (root, out) = (repo.0.join("repo"), repo.0.join("out"));
        let skip = regex::Regex::new("^examples/").unwrap();
        let o = Opts { repo: &root, seconds: 7, out: &out, skip: Some(&skip) };
        let names: Vec<_> = python(&o).unwrap().unwrap().targets.iter().map(|t| t.name.clone()).collect();
        assert_eq!(names, ["fuzz_a"]);
    }

    #[test]
    fn two_targets_with_one_name_are_told_apart_by_their_paths() {
        let repo = Repo::new("names");
        repo.write("a/fuzz_x.py", "atheris.Setup(")
            .write("b/fuzz_x.py", "atheris.Setup(")
            .write("b/fuzz_y.py", "atheris.Setup(");
        repo.with(|o| {
            let names: Vec<_> = python(o).unwrap().unwrap().targets.iter().map(|t| t.name.clone()).collect();
            assert_eq!(names, ["a/fuzz_x", "b/fuzz_x", "fuzz_y"]);
        });
    }
}
