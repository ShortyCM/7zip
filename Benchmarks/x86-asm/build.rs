use std::env;
use std::path::Path;
use std::process::{Command, Output};

fn run(command: &mut Command) -> Output {
    let output = command.output().unwrap_or_else(|error| {
        panic!("could not start {command:?}: {error}. Use an x64 Visual Studio developer shell");
    });
    assert!(
        output.status.success(),
        "{command:?} failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn main() {
    let target = "x86_64-pc-windows-msvc";
    assert_eq!(env::var("HOST").as_deref(), Ok(target));
    assert_eq!(env::var("TARGET").as_deref(), Ok(target));

    let manifest = env::var_os("CARGO_MANIFEST_DIR").unwrap();
    let manifest = Path::new(&manifest);
    let root = manifest.parent().unwrap().parent().unwrap();
    let out = env::var_os("OUT_DIR").unwrap();
    let out = Path::new(&out);
    let asm = root.join("Asm/x86");
    let c = root.join("C");
    println!("cargo:rerun-if-changed={}", asm.display());
    println!("cargo:rerun-if-changed={}", c.display());
    println!("cargo:rerun-if-changed=native.c");
    println!("cargo:rerun-if-env-changed=VCToolsInstallDir");

    for name in [
        "7zCrcOpt",
        "XzCrc64Opt",
        "Sort",
        "Sha1Opt",
        "Sha256Opt",
        "AesOpt",
        "LzFindOpt",
        "LzmaDecOpt",
    ] {
        // Sort.asm uses an include path relative to a standard 7-Zip build directory.
        let cwd = if name == "Sort" {
            root.join("CPP/7zip/Bundles/Format7zF")
        } else {
            asm.clone()
        };
        let object = out.join(format!("{name}.obj"));
        let output = run(Command::new("ml64.exe")
            .current_dir(cwd)
            .args(["/nologo", "/c", "/Fo"])
            .arg(&object)
            .arg(asm.join(format!("{name}.asm"))));
        if name == "AesOpt" {
            let vaes = [output.stdout, output.stderr]
                .iter()
                .any(|stream| String::from_utf8_lossy(stream).contains("++ VAES 256"));
            println!("cargo:rustc-env=BENCH_VAES={vaes}");
        }
        println!("cargo:rustc-link-arg={}", object.display());
    }

    for source in [
        c.join("7zCrc.c"),
        c.join("Aes.c"),
        c.join("CpuArch.c"),
        c.join("LzFind.c"),
        c.join("LzmaEnc.c"),
        manifest.join("native.c"),
    ] {
        let object = out.join(source.file_stem().unwrap()).with_extension("obj");
        let mut object_flag = std::ffi::OsString::from("/Fo");
        object_flag.push(&object);
        run(Command::new("cl.exe")
            .current_dir(out)
            .args(["/nologo", "/O2", "/MD", "/c", "/DZ7_ST", "/I"])
            .arg(&c)
            .arg(object_flag)
            .arg(source));
        println!("cargo:rustc-link-arg={}", object.display());
    }
}
