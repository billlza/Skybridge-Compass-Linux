# Private Linux audio decoders

The application accepts an original file only over its approved MAIN file route.
These optional native components decode bytes supplied by that owner. They do
not open files, connect to devices or select an output. WAVE uses the built-in
reader. System PCM, file transfers and connection policy remain independent.

The C boundary and its headers match the Apple source. Both libraries expose
the same ABI checks as the Windows build. The archive digests and bridge inputs
are in `source-lock.json`. The FFmpeg 9.0.2 configuration contains only the ALAC
decoder. It requires the signed archive and the strict error patch. The compact
patches record their Apple originals and verify each resulting source digest.
The FLAC 1.5.0 patch changes the alignment of upstream CRC test data only.

Use the native Ubuntu 24.04 toolchain with Python 3.12, CMake, Clang, build-essential,
binutils, GnuPG and patch. To rebuild with the source kit, extract `sources.zip`
into a private folder. From the extracted directory, select a fresh prefix.

```sh
python3 scripts/build_audio_decoders.py --inputs inputs --prefix "$PWD/product"
```

The installed libraries reside in `lib/skybridge-compass/audio`. The build
retains the upstream notices and the exact sources under
`share/licenses/skybridge-compass/audio`. Use the executable and libraries
from the same architecture. Compare the package checksums before testing.
Native decoding tests use generated files containing digital extremes. Never
play the decoder fixtures through speakers or headphones.
