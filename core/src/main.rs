//! CrashVision command-line interface.
//!
//! Subcommands:
//!   analyze <path> [--format json|md|html|all] [--out DIR]
//!                  [--exception 0x..] [--module name.dll] [--post]
//!   explain <exception-code>
//!   list-exceptions
//!   version | --version | -V | help | --help | -h

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use crashvision_core::model::Severity;
use crashvision_core::report::{self, Format};
use crashvision_core::{analyze_path, exceptions, Options, VERSION};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_help();
        return ExitCode::from(2);
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => {
            print_help();
            ExitCode::SUCCESS
        }
        "version" | "--version" | "-V" => {
            println!("crashvision {VERSION}");
            ExitCode::SUCCESS
        }
        "explain" => cmd_explain(&args[1..]),
        "list-exceptions" => {
            cmd_list_exceptions();
            ExitCode::SUCCESS
        }
        "analyze" => cmd_analyze(&args[1..]),
        // Be forgiving: `crashvision path/to.exe` behaves like `analyze`.
        other if Path::new(other).exists() => cmd_analyze(&args),
        other => {
            eprintln!("Unknown command: {other}\n");
            print_help();
            ExitCode::from(2)
        }
    }
}

fn cmd_analyze(args: &[String]) -> ExitCode {
    let mut path: Option<String> = None;
    let mut format = "text".to_string();
    let mut out_dir: Option<String> = None;
    let mut opts = Options::default();
    let mut make_post = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                i += 1;
                format = args.get(i).cloned().unwrap_or_default();
            }
            "--out" | "-o" => {
                i += 1;
                out_dir = args.get(i).cloned();
            }
            "--exception" | "-e" => {
                i += 1;
                if let Some(code) = args.get(i).and_then(|s| exceptions::parse_code(s)) {
                    opts.exception_code = Some(code);
                } else {
                    eprintln!("warning: could not parse exception code '{}'", args.get(i).cloned().unwrap_or_default());
                }
            }
            "--module" | "-m" => {
                i += 1;
                opts.faulting_module = args.get(i).cloned();
            }
            "--post" => make_post = true,
            s if !s.starts_with('-') && path.is_none() => path = Some(s.to_string()),
            s => eprintln!("warning: ignoring unknown flag '{s}'"),
        }
        i += 1;
    }

    let path = match path {
        Some(p) => p,
        None => {
            eprintln!("error: no target path given\n");
            print_help();
            return ExitCode::from(2);
        }
    };

    let report = match analyze_path(&path, &opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: could not analyze '{path}': {e}");
            return ExitCode::FAILURE;
        }
    };

    // Choose output(s).
    let formats: Vec<Format> = match format.as_str() {
        "text" => Vec::new(), // pretty terminal output below
        "all" => vec![Format::Json, Format::Markdown, Format::Html],
        other => match Format::parse(other) {
            Some(f) => vec![f],
            None => {
                eprintln!("error: unknown format '{other}' (json|md|html|all|text)");
                return ExitCode::from(2);
            }
        },
    };

    if formats.is_empty() {
        print_terminal(&report);
    } else if let Some(dir) = &out_dir {
        if let Err(e) = fs::create_dir_all(dir) {
            eprintln!("error: cannot create output dir '{dir}': {e}");
            return ExitCode::FAILURE;
        }
        let stem = Path::new(&report.target)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("report");
        for f in &formats {
            let out = format!("{dir}/{stem}.crashvision.{}", f.ext());
            match fs::write(&out, report::render(&report, *f)) {
                Ok(_) => println!("wrote {out}"),
                Err(e) => eprintln!("error writing {out}: {e}"),
            }
        }
        if make_post {
            let out = format!("{dir}/{stem}.support-post.md");
            let _ = fs::write(&out, report::support_post(&report));
            println!("wrote {out}");
        }
    } else {
        // No --out: print the single requested format to stdout.
        for f in &formats {
            print!("{}", report::render(&report, *f));
        }
        if make_post {
            println!("\n\n----- SUPPORT POST -----\n{}", report::support_post(&report));
        }
    }

    // Exit code reflects headline severity (handy in scripts/CI).
    match report.top_severity() {
        Severity::Critical | Severity::High => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}

fn cmd_explain(args: &[String]) -> ExitCode {
    let code = match args.first().and_then(|s| exceptions::parse_code(s)) {
        Some(c) => c,
        None => {
            eprintln!("usage: crashvision explain <exception-code>  e.g. 0xC0000005");
            return ExitCode::from(2);
        }
    };
    match exceptions::lookup(code) {
        Some(e) => {
            println!("\x1b[1m{} (0x{:08X})\x1b[0m", e.name, e.code);
            println!("\n{}\n", e.human);
            println!("Technical: {}\n", e.technical);
            println!("Common causes:");
            for c in e.common_causes {
                println!("  • {c}");
            }
            println!("\nFixes:");
            for f in e.fixes {
                println!("  → {f}");
            }
            ExitCode::SUCCESS
        }
        None => {
            println!("No entry for 0x{code:08X}. Try `crashvision list-exceptions`.");
            ExitCode::from(1)
        }
    }
}

fn cmd_list_exceptions() {
    println!("Known exception codes:\n");
    for e in exceptions::all() {
        println!("  0x{:08X}  {:<45} {}", e.code, e.name, first_sentence(e.human));
    }
}

fn print_terminal(r: &crashvision_core::model::AnalysisReport) {
    let sevcolor = |s: Severity| match s {
        Severity::Critical => "\x1b[41m\x1b[97m",
        Severity::High => "\x1b[31m",
        Severity::Medium => "\x1b[33m",
        Severity::Low => "\x1b[90m",
        Severity::Info => "\x1b[36m",
    };
    let reset = "\x1b[0m";

    println!("\n\x1b[1m╔═ CrashVision ═══════════════════════════════════════╗{reset}");
    println!("  target : {}", r.target);
    println!("  arch   : {} · {}", r.pe.machine, if r.pe.is_dotnet { ".NET" } else { "native" });
    println!("  sha256 : {}", r.integrity.sha256);
    println!(
        "  verdict: {}{}{} (highest severity)",
        sevcolor(r.top_severity()),
        r.top_severity(),
        reset
    );
    println!("\x1b[1m╚═════════════════════════════════════════════════════╝{reset}\n");

    println!("\x1b[1mMOST LIKELY CAUSES\x1b[0m");
    for (i, h) in r.hypotheses.iter().enumerate() {
        println!(
            "\n {}. {}{}{}  {}[{}%]{}",
            i + 1,
            sevcolor(h.severity),
            h.title,
            reset,
            "\x1b[1m",
            h.confidence,
            reset
        );
        println!("    {}", wrap(&h.human, 68, "    "));
        for fx in &h.fixes {
            println!("      → {fx}");
        }
    }

    println!("\n\x1b[1mFINDINGS\x1b[0m");
    let mut sorted = r.findings.clone();
    sorted.sort_by(|a, b| b.severity.cmp(&a.severity));
    for f in &sorted {
        println!(
            " {}{}{:>8}{} [{}] {}",
            sevcolor(f.severity),
            "",
            f.severity.as_str(),
            reset,
            f.source,
            f.title
        );
    }
    println!("\nTip: add `--exception 0x..` and `--module name.dll` from Event Viewer for sharper results.");
    println!("     `--format all --out ./reports` writes JSON + Markdown + HTML.\n");
}

fn first_sentence(s: &str) -> String {
    s.split_once(". ").map(|(a, _)| format!("{a}.")).unwrap_or_else(|| s.to_string())
}

/// Naive word-wrap with a hanging indent (for terminal readability).
fn wrap(text: &str, width: usize, indent: &str) -> String {
    let mut out = String::new();
    let mut line = 0;
    for (i, word) in text.split_whitespace().enumerate() {
        if i > 0 && line + word.len() + 1 > width {
            out.push('\n');
            out.push_str(indent);
            line = 0;
        } else if i > 0 {
            out.push(' ');
            line += 1;
        }
        out.push_str(word);
        line += word.len();
    }
    out
}

fn print_help() {
    println!(
        r#"CrashVision {VERSION} — static crash diagnostics for Windows executables

USAGE:
  crashvision analyze <path> [options]     Analyze an .exe/.dll or a folder
  crashvision explain <code>               Explain a Windows exception code
  crashvision list-exceptions              List known exception codes
  crashvision version | help

ANALYZE OPTIONS:
  -f, --format <fmt>    text (default) | json | md | html | all
  -o, --out <dir>       Write report file(s) to <dir> (with --format json|md|html|all)
  -e, --exception <c>   Fold an exception code (e.g. 0xC0000005) into correlation
  -m, --module <dll>    Faulting module from Event Viewer (e.g. nvspcap64.dll)
      --post            Also emit a shareable support post (Markdown)

EXAMPLES:
  crashvision analyze "C:\Games\Foo\foo.exe"
  crashvision analyze ./game_folder --format all --out ./reports
  crashvision analyze foo.exe -e 0xC0000135 -m vcruntime140.dll
  crashvision explain 0xC000007B

Exit code is 1 when the headline severity is High/Critical (useful in CI)."#
    );
}
