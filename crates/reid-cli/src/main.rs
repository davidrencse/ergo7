use clap::{Parser, Subcommand, ValueEnum};
use reid_core::formats::{ImageFormat, inspect_image};
use reid_core::{Limits, Profile};
use reid_model::*;
use std::io::Write;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "reid",
    version,
    about = "Experimental offline memory analysis; no qualified real OS targets"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Evaluate bounded structural rules over an existing feature-aware inventory.
    Detect {
        #[arg(long)]
        analysis: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(long)]
        developer_mode: bool,
        #[arg(long, default_value_t = 4096)]
        max_findings: usize,
        #[arg(long, default_value_t = 1_000_000)]
        max_pair_checks: usize,
    },
    /// Reproduce saved findings from their exact linked inventory and recorded limits.
    VerifyFindings {
        #[arg(long)]
        result: PathBuf,
        #[arg(long)]
        analysis: PathBuf,
        #[arg(long)]
        image: Option<PathBuf>,
    },
    /// Inspect explicit raw or uncompressed little-endian LiME v1 container metadata.
    Inspect {
        #[arg(long)]
        image: PathBuf,
        #[arg(long, value_enum)]
        format: FormatChoice,
        #[arg(long)]
        map: Option<PathBuf>,
        #[arg(long)]
        developer_mode: bool,
        #[arg(long, default_value_t = 64 * 1024 * 1024)]
        max_read_bytes: u64,
        #[arg(long, default_value_t = 60)]
        timeout_seconds: u64,
    },
    /// Decode the supplied Linux task-list layout. Strict execution is not yet available.
    Analyze {
        #[arg(long)]
        image: PathBuf,
        #[arg(long)]
        symbols: PathBuf,
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        output: PathBuf,
        /// Explicitly permit unisolated execution on synthetic or approved development inputs.
        #[arg(long)]
        developer_mode: bool,
        #[arg(long, default_value_t = 4096)]
        max_processes: usize,
        #[arg(long, default_value_t = 4096)]
        max_modules: usize,
        #[arg(long, value_enum, value_delimiter = ',', default_value = "processes")]
        features: Vec<FeatureChoice>,
        #[arg(long, default_value_t = 64 * 1024 * 1024)]
        max_read_bytes: u64,
        #[arg(long, default_value_t = 60)]
        timeout_seconds: u64,
    },
    /// Check an export checksum and, if supplied, source and recorded provenance bytes.
    /// This does not authenticate the export or prove its semantic conclusions.
    Verify {
        #[arg(long)]
        result: PathBuf,
        #[arg(long)]
        image: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum FormatChoice {
    Raw,
    Lime,
}

#[derive(Clone, Copy, ValueEnum)]
enum FeatureChoice {
    Processes,
    Modules,
}

fn run(cli: Cli) -> Result<i32> {
    match cli.command {
        Command::Detect {
            analysis,
            output,
            image,
            developer_mode,
            max_findings,
            max_pair_checks,
        } => {
            if !developer_mode {
                return Err(Error::Isolation);
            }
            let inventory = reid_case::verify_export(&analysis, image.as_deref())?;
            let report = reid_detect::evaluate(
                &inventory,
                reid_detect::Limits {
                    max_findings,
                    max_pair_checks,
                },
            )?;
            let complete = report["coverage"]["status"] == "complete";
            reid_case::write_findings(&output, &report)?;
            eprintln!(
                "Structural findings written; findings={}, coverage={}; no malware verdict",
                report["findings"].as_array().map_or(0, |v| v.len()),
                if complete {
                    "complete for available metadata"
                } else {
                    "partial"
                }
            );
            Ok(if complete { 0 } else { 2 })
        }
        Command::VerifyFindings {
            result,
            analysis,
            image,
        } => {
            let saved = reid_case::read_findings(&result)?;
            if saved["engine"] != "reid.structural-rules/1" {
                return Err(Error::Invalid(
                    "unsupported structural rule revision".into(),
                ));
            }
            let limits = serde_json::from_value(saved["limits"].clone())
                .map_err(|e| Error::Invalid(format!("rule limits: {e}")))?;
            let inventory = reid_case::verify_export(&analysis, image.as_deref())?;
            let reproduced = reid_detect::evaluate(&inventory, limits)?;
            if saved != reproduced {
                return Err(Error::IdentityChanged);
            }
            println!(
                "Findings reproduced from linked inventory{}; authentication and forensic interpretation are not established.",
                if image.is_some() {
                    " with source/provenance byte checks"
                } else {
                    ""
                }
            );
            Ok(0)
        }
        Command::Inspect {
            image,
            format,
            map,
            developer_mode,
            max_read_bytes,
            timeout_seconds,
        } => {
            if !developer_mode {
                return Err(Error::Isolation);
            }
            let format = match format {
                FormatChoice::Raw => ImageFormat::Raw,
                FormatChoice::Lime => ImageFormat::Lime,
            };
            if format == ImageFormat::Lime && map.is_some() {
                return Err(Error::Invalid(
                    "explicit map conflicts with LiME container".into(),
                ));
            }
            let extents = match map {
                Some(path) => serde_json::from_value(parse_json(&read_metadata(&path)?)?)
                    .map_err(|e| Error::Invalid(format!("map: {e}")))?,
                None => Vec::new(),
            };
            let limits = Limits {
                max_read_bytes,
                timeout_seconds,
                ..Limits::default()
            };
            let layout = inspect_image(&image, format, &extents, &limits)?;
            let mut bytes =
                serde_json::to_vec(&layout.report()?).map_err(|e| Error::Invalid(e.to_string()))?;
            if bytes.len() >= 16 * 1024 * 1024 {
                return Err(Error::Budget("inspection output bytes"));
            }
            bytes.push(b'\n');
            std::io::stdout().lock().write_all(&bytes)?;
            Ok(0)
        }
        Command::Analyze {
            image,
            symbols,
            profile,
            output,
            developer_mode,
            max_processes,
            max_modules,
            features,
            max_read_bytes,
            timeout_seconds,
        } => {
            if !developer_mode {
                return Err(Error::Isolation);
            }
            let profile: Profile = serde_json::from_value(parse_json(&read_metadata(&profile)?)?)
                .map_err(|e| Error::Invalid(format!("profile: {e}")))?;
            let symbols = read_metadata(&symbols)?;
            let limits = Limits {
                max_processes,
                max_modules,
                max_read_bytes,
                timeout_seconds,
            };
            let features: Vec<_> = features
                .into_iter()
                .map(|feature| match feature {
                    FeatureChoice::Processes => reid_os::Feature::Processes,
                    FeatureChoice::Modules => reid_os::Feature::Modules,
                })
                .collect();
            let result = reid_os::analyze_features(&image, &symbols, &profile, limits, &features)?;
            let complete = result["coverage"]["status"] == "complete";
            reid_case::write_export(&output, &result)?;
            eprintln!(
                "Experimental export written; processes={}, modules={}, coverage={}",
                result["processes"].as_array().map_or(0, |v| v.len()),
                result["modules"].as_array().map_or(0, |v| v.len()),
                if complete {
                    "complete for requested methods"
                } else {
                    "partial"
                }
            );
            Ok(if complete { 0 } else { 2 })
        }
        Command::Verify { result, image } => {
            reid_case::verify_export(&result, image.as_deref())?;
            println!(
                "Export checksum verified{}; authentication and semantic correctness are not established.",
                if image.is_some() {
                    " with source/provenance bytes"
                } else {
                    ""
                }
            );
            Ok(0)
        }
    }
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let code = if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                0
            } else {
                3
            };
            let _ = error.print();
            std::process::exit(code);
        }
    };
    let code = match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("reid: {error}");
            match error {
                Error::IdentityChanged | Error::Isolation => 4,
                Error::Io(_) => 5,
                Error::Budget(_) => 6,
                _ => 3,
            }
        }
    };
    std::process::exit(code);
}
