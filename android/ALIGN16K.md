# Android native library alignment

Run `python3 android/align16k_verify.py app.apk` to grade 64-bit ELF
load segments and stored native entries. Add `--json` for build receipts.
The tool is read-only and uses only the Python standard library.

Legacy 32-bit ELF segments are reported separately. An APK without native
libraries has no ELF alignment checks. Keep the APK's expected ABI and signer
in the build manifest and verify them independently.

Compressed native libraries can pass ZIP checks while their ELF load segments
are still misaligned. Rebuild the offending native dependency. Repacking does
not change ELF alignment. Run the SDK's `zipalign -c -P 16 -v 4 app.apk`
and `apksigner verify app.apk` on the signed result. Then verify a fresh
install and native-code execution on a device or emulator that reports a
16384-byte page size. A compatibility warning can also appear on a 4 KB device.
