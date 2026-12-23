# TPGate

TPShell (and ACE) bypass for x86-64 Windows games.

![Version](https://img.shields.io/badge/version-0.3.0-blue)
![License](https://img.shields.io/badge/license-AGPL--3.0-green)

TPGate uses Zig 0.17.0, which you can download here:
- [Windows x86_64](https://zig.dynamibyte.com/zig-x86_64-windows-0.17.0.zip)
- [Linux x86_64](https://zig.dynamibyte.com/zig-x86_64-linux-0.17.0.tar.xz)
- [Other builds](https://zig.dynamibyte.com/#0.17.0)

## TPGate

### Usage

1. Configure `config.zon` if needed
2. Build with `zig build`
3. Back up the game's `*Base.dll` beside its executable
4. Copy `zig-out/bin/tpgate.dll` beside the executable under the Base DLL's exact filename
5. Launch the game normally

To undo the replacement, remove the copied DLL and restore the backup.

### Notes

- The game must import its Base DLL by ordinal 1. TPGate does not include a launcher or injector.
- The game's imported `*Base.dll` is TPShell; TPGate replaces it.
- TPGate reconstructs the executable's protected code and compressed sections, restores imports from TPShell's recipe, then runs the original entry point.
- It redirects `LoadLibrary*`, `GetProcAddress`, and `FreeLibrary` imports in loaded DLLs and restores TPShell native fragments there, including in DLLs loaded later.
- By default, TPGate blocks `ACE-Base64.dll` when loaded through redirected `LoadLibrary*` functions.
- For TP6 clients missing native fragments in the executable, leave the original TPShell DLL beside the executable with its `.dll` extension replaced by `.tpo`.
- See tested games [here](TESTED.md).

## TPShuck

### Usage

```sh
zig build
./zig-out/bin/tpshuck --input /path/to/game-directory
```

#### Arguments:

- `--input PATH`: Required file or directory. Repeat to add inputs.
- `--depth N`: Child directory levels to search. Defaults to 10. Use 0 to search only the given directory.
- `--output PATH`: Set output directory. Defaults to `./shucked` relative to the current directory.

### Notes

- Directory inputs scan `.exe` and `.dll` files.
- Prefer the game directory to individual files. TPShuck searches its DLLs for exports needed to restore protected imports. It also uses the bundled [Windows export catalogue](resources/exports.bin) for system DLLs.
