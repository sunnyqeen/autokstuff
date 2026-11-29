# autokstuff

Automatically pause Kstuff when running homebrew games on your PS5 using the Kstuff.

### Auto Enabled/Disable kstuff

   `kstuff` is automatically disabled on launching the game,\
   And then enabled after closing the game.\
   \
   To enable the automode.\
   Create `autokstuff` file in the root folder of your dump.\
   In the file is a single line number, means the seconds to wait until disable `kstuff`.\
   See `sample/autokstuff`.\
   \
   For PS4 fpkg game\
   You can also create a file named by title id in `/data/autokstuff/`.\
   For example `/data/autokstuff/PPSA12345`

### Auto backport

   `BackPork` function is integrated and enabled by default.\
   \
   To make it work.\
   Copy `fakelib` folder to the root folder of your dump.\
   Or create new folder `/data/autokstuff/fakelib/PPSA12345`.\
   then copy all files from `fakelib` to the new folder.\
   \
   By default the `fakelib` folder in the dump is used first,\
   and `/data/autokstuff/fakelib/PPSA12345` is only the fallback.\
   To use the folder in `/data` first, create new empty file\
   `/data/autokstuff/fakelib/PPSA12345.override`.\
   The dump's `fakelib` folder is then only the fallback.\
   If the preferred folder does not exist, the other one is used.\
   \
   To overlay files in the game's `app_root`, create\
   `/data/autokstuff/backport/PPSA12345` and enable it by creating\
   `/data/autokstuff/backport/PPSA12345.override`.\
   Entries directly inside this folder are the `app_root` overlay and are\
   mounted onto matching paths in the game's `app_root`.\
   Package games use NSFS redirects; dump games use unionfs/nullfs mounts.\
   For dump games, the matching destination file or folder must already exist.\
   All mounts are removed when the game exits.\
   If the backport contains a `fakelib` folder,\
   it is mounted before checking the other fakelib locations and\
   is not included in the `app_root` overlay.\
   \
   To disable `BackPork` function.\
   Create new empty file `/data/autokstuff/backport.off` to disable for all.\
   Or `/data/autokstuff/fakelib/PPSA12345.off` to disable for the target title id.\
   `.off` always takes priority over `.override`.

### Fan target temperature

   When a game is running, the fan target temperature is read from `/data/autokstuff/fan_target`.\
   The file contains one temperature, for example `70`, `70C`, or `158F`.\
   A bare number and `C` are Celsius. `F` is Fahrenheit and is converted to Celsius.\
   `158F` is the same target as `70C`.\
   Supported targets are 50C to 91C. Other values are ignored.\
   A missing file leaves the current fan target unchanged.\
   See `sample/fan_target`.\
   \
   Thanks\
       `https://github.com/EchoStretch/kstuff-toggle`\
       `https://github.com/BestPig/BackPork`\
       `https://github.com/drakmor/ShadowMountPlus`
