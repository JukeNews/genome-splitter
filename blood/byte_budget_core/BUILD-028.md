# genome-splitter: Blood 0.0.28 experimental component

**Scope:** The standalone synthetic integer byte-budget oracle, a DLL/.so with a C header. It is not a second genome-splitter application. Never provide real genomic or personal data to the test harness. The existing release remains Rust.

This guide is for the Blood 0.0.28 candidate. Any older README in the source tree describes historical compiler qualifications. The package version remains 0.1.0 (component version); compiler version is independently fixed at 0.0.28. Qualified product source ref: `56bfa6209f302f5122795e0d5b583cb7fcf38987`. [Existing three-route component CI](https://github.com/JukeNews/genome-splitter/actions/runs/52790344926).

## Requirements

* Official [Blood 0.0.28 compiler archive](https://github.com/anomalyco/blood/releases/tag/v0.0.28), without installing a new global toolchain. Use the exact Windows x64 ZIP or Linux x64 TAR.GZ, as appropriate. The builder verifies archive size, SHA-256, inner compiler hash, build identity and standard store. It does not download anything.
* Python 3.12+ x64 and Clang 16+ (including the matching linker). On Windows open an **x64 Native Tools Command Prompt for Visual Studio** with C++ build tools, Windows SDK, clang and lld-link on PATH. A Windows-on-ARM user needs an x64 Python/compiler/toolchain for compatibility, not a native ARM build.
* A new writable output location outside the extracted source. No real data is needed.

From the root of the extracted source kit, Windows command prompt:

```bat
python tools\blood\components\package_component.py build --kind genome --archive "C:\Downloads\blood-0.0.28-windows-x86_64.zip" --out "C:\Temp\blood-genome-028"
```

Example for Linux:

```sh
python3 tools/blood/components/package_component.py build --kind genome --archive "$HOME/Downloads/blood-0.0.28-linux-x86_64.tar.gz" --out "$HOME/blood-genome-028"
```

The output is created only after exact compiler tests and application-independent smoke checks pass. It contains byte_budget-windows-x64.dll or libbyte_budget-linux-x86_64.so, byte_budget.h, and licensing and receipt files. The ABI takes five unsigned 64-bit integer byte counts and returns 1 (fits) or 2 (exceeds). Use the generated header, not hand-written ABI declarations.

No source installer or runtime is bundled. Existing licenses remain unchanged; retain notices with redistributed work and follow all restrictions. The source package remains experimental; no production release or native ARM64 build is claimed.
