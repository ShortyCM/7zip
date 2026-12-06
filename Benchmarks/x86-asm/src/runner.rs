use std::hint::black_box;
use std::time::{Duration, Instant};

pub const USAGE: &str = "x86-asm-bench [-10] [--filter TEXT] [--samples COUNT] [--sample-ms MS] [--check]\n\
                          Defaults: 7 samples, 25 ms of measured work per sample and implementation.\n\
                          -10 multiplies the sample duration by ten.";

pub struct Options {
    pub check: bool,
    filter: String,
    samples: usize,
    duration: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            check: false,
            filter: String::new(),
            samples: 7,
            duration: Duration::from_millis(25),
        }
    }
}

impl Options {
    pub fn parse() -> Result<Option<Self>, String> {
        let mut result = Self::default();
        let mut tenfold = false;
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => return Ok(None),
                "-10" => tenfold = true,
                "--check" => result.check = true,
                "--filter" => {
                    result.filter = args
                        .next()
                        .ok_or("--filter requires text")?
                        .to_ascii_lowercase()
                }
                "--samples" | "--sample-ms" => {
                    let value = args
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                        .filter(|v| {
                            if arg == "--samples" {
                                (3..=99).contains(v)
                            } else {
                                (1..=5000).contains(v)
                            }
                        })
                        .ok_or_else(|| format!("invalid value for {arg}"))?;
                    if arg == "--samples" {
                        result.samples = value as usize;
                    } else {
                        result.duration = Duration::from_millis(value);
                    }
                }
                _ => return Err(format!("unknown argument {arg}")),
            }
        }
        if tenfold {
            result.duration *= 10;
        }
        Ok(Some(result))
    }
}

pub struct Case {
    pub file: &'static str,
    pub workload: String,
    pub baseline: &'static str,
    pub bytes: usize,
    pub state_bytes: usize,
}

impl Case {
    pub fn new(file: &'static str, workload: String, bytes: usize, state_bytes: usize) -> Self {
        Self {
            file,
            workload,
            baseline: "portable",
            bytes,
            state_bytes,
        }
    }
}

pub struct Suite {
    options: Options,
    pub checked: usize,
    pub skipped: usize,
}

impl Suite {
    pub fn new(options: Options) -> Self {
        if !options.check {
            println!(
                "{:<15} {:<38} {:<15} {:>12} {:>12} {:>10} {:>12} {:>12}",
                "Assembly file",
                "Workload",
                "Rust baseline",
                "ASM ns/op",
                "Rust ns/op",
                "Rust/ASM",
                "ASM MB/s",
                "Rust MB/s"
            );
        }
        Self {
            options,
            checked: 0,
            skipped: 0,
        }
    }

    pub fn includes(&self, case: &Case) -> bool {
        [case.file, case.workload.as_str(), case.baseline]
            .iter()
            .any(|text| text.to_ascii_lowercase().contains(&self.options.filter))
    }

    pub fn skip(&mut self, case: &Case, reason: &str) {
        if self.includes(case) {
            self.skipped += 1;
            println!("{:<15} {:<38} skipped ({reason})", case.file, case.workload);
        }
    }

    pub fn pair<T: Clone + PartialEq>(
        &mut self,
        case: &Case,
        initial: &T,
        mut asm: impl FnMut(&mut T),
        mut rust: impl FnMut(&mut T),
    ) {
        if !self.includes(case) {
            return;
        }
        let mut a = initial.clone();
        let mut b = initial.clone();
        asm(&mut a);
        rust(&mut b);
        assert!(
            a == b,
            "output or final state disagrees for {} {}",
            case.file,
            case.workload
        );
        self.checked += 1;
        if self.options.check {
            return;
        }

        let count = (2 * 1024 * 1024 / case.state_bytes.max(case.bytes).max(1)).clamp(1, 4096);
        let mut batch = vec![initial.clone(); count];
        let warmup = self.options.duration / 5;
        sample(initial, &mut batch, &mut asm, warmup);
        sample(initial, &mut batch, &mut rust, warmup);
        let mut assembly = Vec::with_capacity(self.options.samples);
        let mut portable = Vec::with_capacity(self.options.samples);
        let mut ratios = Vec::with_capacity(self.options.samples);
        for index in 0..self.options.samples {
            let (a, b);
            if index % 2 == 0 {
                a = sample(initial, &mut batch, &mut asm, self.options.duration);
                b = sample(initial, &mut batch, &mut rust, self.options.duration);
            } else {
                b = sample(initial, &mut batch, &mut rust, self.options.duration);
                a = sample(initial, &mut batch, &mut asm, self.options.duration);
            }
            assembly.push(a);
            portable.push(b);
            ratios.push(b / a);
        }
        let a = median(&mut assembly);
        let b = median(&mut portable);
        let ratio = median(&mut ratios);
        let throughput = |ns| case.bytes as f64 * 1e9 / (1024.0 * 1024.0 * ns);
        println!(
            "{:<15} {:<38} {:<15} {:>12.1} {:>12.1} {:>9.2}x {:>12.1} {:>12.1}",
            case.file,
            case.workload,
            case.baseline,
            a,
            b,
            ratio,
            throughput(a),
            throughput(b)
        );
    }
}

fn sample<T: Clone>(
    initial: &T,
    batch: &mut [T],
    work: &mut impl FnMut(&mut T),
    goal: Duration,
) -> f64 {
    let mut elapsed = Duration::ZERO;
    let mut calls = 0;
    while elapsed < goal {
        for state in &mut *batch {
            state.clone_from(initial);
        }
        let start = Instant::now();
        for state in &mut *batch {
            work(black_box(state));
        }
        elapsed += start.elapsed();
        black_box(&*batch);
        calls += batch.len();
    }
    elapsed.as_secs_f64() * 1e9 / calls as f64
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_unstable_by(f64::total_cmp);
    let mid = values.len() / 2;
    (values[mid] + values[(values.len() - 1) / 2]) / 2.0
}
