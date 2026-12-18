# Native Frida Core Integration & Compatibility Notes

## Design Choice
- The community `frida-sys` v0.17.2 crate on crates.io pins `FRIDA_VERSION = 17.9.5` and runs `bindgen` at build time, which requires `libclang.dll` (not bundled with minimal Visual Studio 2022 BuildTools).
- On this workspace host, the installed Frida CLI is `17.27.4`.
- To avoid brittle build-time `libclang` dependencies and version skew, `crates/frida-bridge` provides a narrowly scoped, hand-written FFI module (`src/ffi.rs` + `src/native.rs`) gated behind the `frida-native` Cargo feature, linking directly against the official `frida-core-devkit` (`frida-core.lib`) for Windows `x86_64` MSVC.

## Required Native Libraries (Windows MSVC)
When building with `--features analyzer-cli/frida-native`, `third_party/frida-core/frida-core.lib` (or `$env:FRIDA_CORE_DIR\frida-core.lib`) is statically linked along with Windows SDK import libraries:
`dnsapi`, `iphlpapi`, `psapi`, `winmm`, `ws2_32`, `advapi32`, `crypt32`, `gdi32`, `kernel32`, `ole32`, `secur32`, `shell32`, `shlwapi`, `user32`, `setupapi`.

## Safety Invariants (`crates/frida-bridge`)
1. Every `unsafe` block is isolated in `ffi.rs` and `native.rs`; all other 11 crates enforce `#![forbid(unsafe_code)]`.
2. `OwnedGObject<T>` wraps non-null GObject pointers and calls `g_object_unref` on drop.
3. A dedicated GLib `GMainLoop` thread services Frida asynchronous callbacks and is cleanly stopped via `g_main_loop_quit` in `NativeFridaBackend::drop`.
4. `on_script_message` and `on_session_detached` never block or panic; they forward messages via `tokio::sync::mpsc::Sender::try_send`, counting dropped callbacks atomically if backpressure saturates.
5. `NativeSessionHandle::unload_and_detach` disconnects GLib signal handlers before calling `frida_script_unload_sync` and `frida_session_detach_sync`.

## Known Limitations
- Prebuilt `frida-core.lib` must be provisioned via `.\setup.ps1 -InstallFridaDevkit` (requires internet access to GitHub Releases) to compile with `--features frida-native`.
- Without `frida-core.lib`, the framework compiles and passes all unit, property, lifecycle, recovery, and synthetic benchmark tests using `MockFridaBackend`, while live device/process attachment returns a clear configuration error explaining how to provision the devkit.
