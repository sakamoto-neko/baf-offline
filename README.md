# Burst A Fever - Offline Mod (English)

Play the 2007 9you client of **Burst A Fever** (`baf.bin`) offline on your own PC, with the interface, item names, and song list in English.

Everything runs locally: a small Python server stands in for the old 9you servers, and a launcher patches the running game in memory. `baf.bin` itself is never modified on disk.

---

## 📋 Prerequisites

Before installing, ensure you have the following:

* **Game Client:** An installed copy of *Burst A Fever* (the 9you client: the folder containing `baf.bin`, `Datas.sac`, `Datas.sai`, and the `music` folder).
* **Python:** [Python 3.8 or newer](https://www.python.org) for Windows. No extra modules are required. Make sure to check **"Add python.exe to PATH"** (or keep the `py` launcher) during installation.
* **Base English Patch:** The existing fan "English Patch" for *Burst A Fever* (which provides its own `Datas.sac` and `Datas.sai`). This mod is built on top of it—the patch translates most of the game's graphics and text, and this mod adds the rest.

---

## 🚀 Installation

1. **Back up your game folder** (at minimum: `Datas.sac`, `Datas.sai`, `ShopItem.dat`, `Item.dat`, and `music\BfnList.dat`).
2. **Install the base English Patch first:** Copy its `Datas.sac` and `Datas.sai` into your game folder, replacing the original Chinese files.
3. **Copy mod files:** Copy everything inside the `Game files` folder directly into your game folder (next to `baf.bin`). Allow it to overwrite `ShopItem.dat`, `Item.dat`, and `music\BfnList.dat`.
4. **Apply translation patches:** Run `Apply_Translation.bat` **ONCE**.
   * This injects the files from `Datas_mod` (the English text the base English Patch left untranslated, plus item fixes) on top of the English Patch's `Datas.sac` / `Datas.sai`.
   * On its first run, it backs up both archives as `Datas.sac.orig` and `Datas.sai.orig` (preserving the plain English Patch).
   * *Note:* Only run this script again if you modify something inside `Datas_mod`.

> **⚠️ Important:** Steps 2 and 4 must be performed in this exact order. Copying the base English Patch *after* step 4 will overwrite and undo `Apply_Translation.bat`.

---

## 🎮 How to Play

1. Run `Play_Offline.bat`. This opens the **BAF Offline Server** console window and automatically launches the game through the memory patcher.
2. **Log in:** Enter any account name and password.
   * Logging in with a new account name automatically registers that account with the password you typed; subsequent logins will require that password.
3. **Exit:** Close the server console window when you are done playing.

---

## ✨ Features & What the Mod Does

### Offline Server (`baf_offline_server.py`)
* **Core Gameplay:** Full support for login, channels, lobby, rooms, song selection, gameplay, and results.
* **Account System:** Persistent accounts with passwords saved to `baf_accounts.json`.
* **Maxed Stats & Currency:** Level is fixed at `100` with a full EXP bar, and both **M** and **G** currencies are fixed at `1,000,000` (they never deplete).
* **Full Wardrobe:** Every clothing item, set, and instrument for your character's gender is pre-loaded in your bag. Equip and unequip items in *My House* (includes `"None"` items so you can unequip slots, including the guitar and keyboard).
* **Persistent Progress:** Outfits and cleared *Game Trial* missions are saved per account (`baf_outfit.json`). Your trial rank icon displays properly in the lobby and User Info.
* **Quality of Life:** Pressing **Back** during a song returns you straight to the room (matching original behavior), and closed rooms are properly removed from the lobby list.

### In-Memory Launcher (`baf_launcher.py`)
* **Executable Strings:** Translates hardcoded strings built into the executable (`baf_exe_strings.json`).
* **Window Title:** Displays the English song title in the window title bar during gameplay.
* **Long Note Fix:** Long notes no longer vanish when their head reaches the judge line; missed or early-released long notes disappear properly.
* **Clean UI:** Boxes that previously loaded dead 9you web pages are left blank.
* **Tempo List Bugfix:** Fixes an original game bug where songs starting with a tempo change (e.g., *Super Dancer*) would randomly freeze or fail ~13 seconds in.
* **3-Digit Levels:** The `[level]name` tag above players in rooms properly supports 3-digit levels.

### Data Files
* **`Datas_mod`:** English UI (menus, dialogs, tips, mission text), clothing slot fixes, `"None"` guitar/keyboard items, and the missing `WIN` image on the first Game Trial mission.
* **`ShopItem.dat` / `Item.dat`:** English item names.
* **`music\BfnList.dat`:** English song titles and artists.

---

## 📁 Generated Files

When running, the mod creates the following files inside your game folder:

| File | Description |
| :--- | :--- |
| `baf_accounts.json` | Stores account names and passwords (in plain text). |
| `baf_outfit.json` | Stores saved outfits and Game Trial progress per account. |
| `baf_server.log` | Detailed server log (records every packet). |
| `baf_launcher.log` | Log detailing which in-memory patches were applied. |

> **Tip:** To reset a specific account, close the game and remove its entry from `baf_accounts.json` and `baf_outfit.json` (or delete both JSON files to reset everything).

---

## ⚙️ Server Options

You can customize server behavior by adding the following flags to the server command line inside `Play_Offline.bat`:

| Flag | Description |
| :--- | :--- |
| `--port N` | Port to listen on (default: `3232`). *Note: Change the `PORT` variable at the top of the `.bat` file instead, as it is used in multiple places.* |
| `--male` | Sets your character to male (default is female). |
| `--name NAME` | Forces a specific in-game nickname instead of using your account name. |
| `--quiet` | Disables hex-dumping every packet into `baf_server.log`. |

---

## 🗑️ Uninstallation

1. Restore `Datas.sac` and `Datas.sai` from the `.orig` backups (this reverts the game to the plain English Patch; use your personal backup from Step 1 to restore the original Chinese files).
2. Restore your backed-up `ShopItem.dat`, `Item.dat`, and `music\BfnList.dat`.
3. Delete all files copied from `Game files`, along with the `.json` and `.log` files generated by the mod.

---

## 🔧 Troubleshooting

* **"Python 3 was not found":** Install Python 3 for Windows, or edit the `PY` variable at the top of the `.bat` files to point directly to your `python.exe` path.
* **Game starts in Chinese / patches missing:** Check `baf_launcher.log`. Every in-memory patch writes a confirmation line there when successfully applied.
* **Game hangs or freezes:** Open `baf_server.log` and look for `UNHANDLED` packet lines to see where communication stopped.

---

## 💻 Source Code

The mod is written in plain Python; the scripts inside `Game files` are the live source files. The `Source` folder contains these same scripts alongside translation tables, helper tools, and `TECHNICAL_NOTES.txt` (documenting archive formats, packet layouts, and memory patch addresses).

---

## 🙏 Credits

* **[Arrowgene.Baf](https://github.com/sebastian-heinz/Arrowgene.Baf)** by `sebastian-heinz` (MIT License) — for packet cryptography, packet IDs, handler layouts, and the `Datas.sac`/`.sai` archive format, and for the Base English Patch.
* **BafEmuServer (2006)** (*O2Jam Emu ChinaVer* by JackChen / DevTeam) — for additional request/reply packet pairs.
* *Burst A Fever* is © 9you / its original developers. This mod contains no game executables; you must provide your own copy of the game.