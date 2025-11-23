#[macro_use]
extern crate log;

use std::fs::File;
use std::io::{BufReader, Read, Result};
use clap::{Parser, CommandFactory};
use simplelog::{SimpleLogger, LevelFilter, Config};

mod level0;
mod level1;
mod level2;
mod event;
mod sysno;
mod errno;
mod mmap;
mod signal;
mod payload;
mod shm;

const IN: u64 = 0;
const OUT: u64 = 1;

const DEFAULT_LEVEL: usize = 1;
const DEFAULT_DATA_FILE: &str = "./lk_trace.data";

#[derive(Parser)]
#[command(version, about, long_about = None)]
#[command(propagate_version = true)]
struct Cli {
    /// Parse level for trace.
    /// 0: Raw output;
    /// 1 (default): group trace events by thead;
    /// 2: replace ids with seq-names
    #[arg(short)]
    level: Option<usize>,

    /// Binary trace data file path
    file: Option<String>,

    /// Read live data from LKTRACE shared memory (defaults to $LKTRACE_SHM_NAME)
    #[arg(long, default_value_t = false)]
    shm: bool,

    /// Override the name passed to shm_open
    #[arg(long)]
    shm_name: Option<String>,

    /// Force the shared-memory reader to block until space is freed
    #[arg(long, default_value_t = false)]
    shm_block: bool,

    /// Follow the trace output (like tail -f)
    #[arg(short, long, default_value_t = false)]
    follow: bool,
}

enum TraceInput {
    File(String),
    Shm { name: String, blocking: bool },
}


fn main() {
    let log_level = std::env::var("LOG").unwrap_or(String::from("err"));
    // println!("level: {}", log_level);

    let log_filter = match log_level.as_str() {
        "err" => LevelFilter::Error,
        "warn" => LevelFilter::Warn,
        "info" => LevelFilter::Info,
        "debug" => LevelFilter::Debug,
        _ => LevelFilter::Error,
    };

    let _ = SimpleLogger::init(log_filter, Config::default());

    let cli = Cli::parse();

    let level = cli.level.unwrap_or(DEFAULT_LEVEL);
    let shm_env = std::env::var("LKTRACE_SHM_NAME").ok();
    let shm_block_env = std::env::var("LKTRACE_SHM_BLOCK")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let use_shm = cli.shm || cli.shm_name.is_some() || shm_env.is_some();
    let input = if use_shm {
        let name = cli
            .shm_name
            .clone()
            .or_else(|| shm_env.clone())
            .expect("shared-memory name missing");
        let blocking = if cli.shm_block { true } else { shm_block_env };
        TraceInput::Shm { name, blocking }
    } else {
        let path = cli.file.clone().unwrap_or_else(|| DEFAULT_DATA_FILE.into());
        if cli.file.is_none() && !std::path::Path::new(&path).exists() {
            println!("No input file provided and default '{}' not found.\n", DEFAULT_DATA_FILE);
            let _ = Cli::command().print_help();
            return;
        }
        TraceInput::File(path)
    };

    match &input {
        TraceInput::File(path) => info!("Level: {}, Data: {}", level, path),
        TraceInput::Shm { name, blocking } =>
            info!("Level: {}, SHM: {}, blocking: {}", level, name, blocking),
    }

    if let Err(e) = analyse(input, level, cli.follow) {
        error!("analyse failed {}", e);
    }
}

fn analyse(input: TraceInput, level: usize, follow: bool) -> Result<()> {
    match input {
        TraceInput::File(path) => {
            let file = File::open(&path)?;
            dispatch(file, level, follow)
        }
        TraceInput::Shm { name, blocking } => {
            let reader = shm::ShmReader::open(&name, blocking)?;
            dispatch(reader, level, follow)
        }
    }
}

fn dispatch<R: Read>(reader: R, level: usize, follow: bool) -> Result<()> {
    let mut reader = BufReader::new(reader);
    match level {
        0 => level0::analyse(&mut reader, follow),
        1 => level1::analyse(&mut reader, follow),
        2 => level2::analyse(&mut reader, follow),
        _ => panic!("bad level {}", level),
    }
}
