# 💾 **Wise Data Recovery**

A unified **PC + Mobile forensic recovery desktop app** built with **Python, PySide6 & ADB**.
Recover recently deleted photos, videos, and documents from Windows disks and Android phones — with **Hot Vault pre-delete protection** for near-100% recovery when files vanish before a scan can find them.

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white" alt="Python"/>
  <img src="https://img.shields.io/badge/PySide6-Qt6-green?logo=qt&logoColor=white" alt="PySide6"/>
  <img src="https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows&logoColor=white" alt="Windows"/>
  <img src="https://img.shields.io/badge/Android-ADB%20USB-3DDC84?logo=android&logoColor=white" alt="Android ADB"/>
  <img src="https://img.shields.io/badge/License-MIT%20Non--Commercial-orange" alt="License"/>
</p>

✨ Feel free to explore, contribute, and enhance the project! 🚀

---

## 📺 **Project Demo Video**

🎬 Watch the full Wise Data Recovery walkthrough on Google Drive (PC scan, mobile scan, Hot Vault protection & recovery):

<p align="center">
  <a href="https://drive.google.com/file/d/19S5BY4YE83FryWhs5IZ0Dv2hhfASlQV9/view?usp=sharing">
    <img src="https://img.shields.io/badge/▶_Watch_Demo-Google_Drive-4285F4?style=for-the-badge&logo=googledrive&logoColor=white" alt="Watch Demo on Google Drive"/>
  </a>
</p>

<p align="center">
  <b>🔗 <a href="https://drive.google.com/file/d/19S5BY4YE83FryWhs5IZ0Dv2hhfASlQV9/view?usp=sharing">Open demo video on Google Drive</a></b>
</p>

---

## ✨ **Features**

- 🖥️ **PC Disk Recovery**
  Scan `$Recycle.Bin`, NTFS MFT just-deleted records, and optional deep carve on the drive you select.

- 📱 **Mobile Phone Recovery (ADB)**
  USB-debug recovery for Android — Quick Scan, Just Deleted, Maximum Non-Root, and legacy Android 5.x cache carving.

- 🛡️ **Hot Vault — Pre-Delete Protection (Mobile)**
  Auto-backs up recent camera / gallery files to PC **before** you delete. When a vaulted file vanishes, a **100% full copy** appears instantly.

- 🖱️ **Desktop Guard — Shift+Delete Protection (PC)**
  Hot-backs up Desktop files first; after **Shift+Delete**, recover the full PC copy from Hot Vault.

- 👁️ **Safe Preview**
  Read-only preview with content validation (JPEG / PNG / GIF / WebP magic checks). Never writes back to the source disk.

- 📤 **Recover to Folder**
  Export selected items to a folder you choose — not back to the original volume.

- 🔍 **Integrity Badges**
  Excellent · Partial · Metadata only · Unrecoverable — so you know what is a full file vs a cache remnant.

- ⚡ **Legacy Android Support**
  Android 5.x shell compatibility (`ls`-based listing, no `find`/`stat` dependency) and vivo `imgcache` preview carving.

---

## 🏗️ **Tech Stack**

| **Category** | **Technology** |
| --- | --- |
| 🐍 **Language** | Python 3.10+ |
| 🖼️ **GUI** | PySide6 (Qt6) |
| 📱 **Mobile Bridge** | ADB (`adb devices` / `shell` / `pull` / `exec-out`) |
| 💽 **PC Recovery** | NTFS MFT, `$Recycle.Bin`, optional pytsk3 |
| 📂 **Vault Storage** | Local Hot Vault + on-phone `.WiseDataShadow` |
| 🔐 **Permissions** | Windows Administrator (recommended for MFT / Shift+Delete) |
| 🪟 **Platform** | Windows 10/11 (host) · Android via USB debugging |

---

## 🚀 **Getting Started**

### 1️⃣ Requirements

- **Windows 10/11**
- **Python 3.10+** (enable *Add python.exe to PATH* during install)
- **PySide6**
- **Android phone** with USB debugging ON (for mobile features)
- **Run as Administrator** for best PC Shift+Delete / MFT results

### 2️⃣ Install dependencies

```bat
cd C:\path\to\Wise-Data-Recovery-System
py -3 -m pip install -r requirements.txt
```

### 3️⃣ Launch the app

**Recommended — double-click:**

```text
START_HERE.bat
```

**Or from command line:**

```bat
cd C:\path\to\Wise-Data-Recovery-System
py -3 -B wise_data\app.py
```

### 4️⃣ Mobile setup

```text
Phone → Settings → Developer Options → USB Debugging ON
Connect USB → click "Refresh adb devices" in the app
```

### 5️⃣ Best workflow for “just deleted” files

| Target | Do this **before** deleting |
| --- | --- |
| 📱 Phone | Keep app open → Auto Protection / Hot Vault syncs camera files |
| 🖥️ PC Desktop | Click **Desktop Guard** → wait for vault sync → then Shift+Delete |

> ⚠️ **Honest limit:** Delete-then-scan alone cannot guarantee Shift+Delete or permanent gallery delete recovery. Pre-delete vault is the reliable path.

---

## 📁 **Project Structure**

```text
Wise-Data-Recovery-System/
├── START_HERE.bat              # Main launcher (use this)
├── requirements.txt
├── README.md
├── CONTRIBUTING.md
├── LICENSE
├── docs/
│   └── screenshots/              # README screenshots
└── wise_data/
    ├── app.py                    # PySide6 GUI
    ├── core_engine.py            # Scan + vault + ADB engine
    ├── kill_old_app.py           # Closes stale app window on relaunch
    └── run_app.bat               # Redirects to START_HERE.bat
```

---

## 🖼️ **Project Screenshots**

<table>
  <tr>
    <td align="center">
      <img src="docs/screenshots/01-home.png" alt="Home Dashboard" width="300"/><br/>
      <b>🏠 Home Dashboard</b>
    </td>
    <td align="center">
      <img src="docs/screenshots/02-pc-scan.png" alt="PC Quick Scan" width="300"/><br/>
      <b>🖥️ PC Quick Scan</b>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/03-mobile-scan.png" alt="Mobile ADB Scan" width="300"/><br/>
      <b>📱 Mobile ADB Scan</b>
    </td>
    <td align="center">
      <img src="docs/screenshots/04-hot-vault.png" alt="Hot Vault Protection" width="300"/><br/>
      <b>🛡️ Hot Vault Protection</b>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/05-preview-recover.png" alt="Preview & Recover" width="300"/><br/>
      <b>👁️ Preview & Recover</b>
    </td>
    <td align="center">
      <img src="docs/screenshots/06-desktop-guard.png" alt="Desktop Guard" width="300"/><br/>
      <b>🖱️ Desktop Guard</b>
    </td>
  </tr>
</table>

> 💡 Replace PNG files in `docs/screenshots/` with real app screenshots anytime — keep the same filenames for README auto-update.

---

## 🧪 **How to Test**

### PC

1. Select drive **C:** or **D:**
2. Run **Quick Scan** (Administrator)
3. For Shift+Delete: start **Desktop Guard** first → vault sync → delete → recover

### Mobile

1. Connect phone via USB → **Refresh adb devices**
2. Wait for **Auto Protection** / Hot Vault sync
3. Take a photo → wait 2–3 s → delete in gallery
4. Run **Quick Scan** or **Just Deleted**
5. Preview → **Recover Selected Files** to a folder

---

## 📌 **Notes**

- 🔒 Preview is **read-only** — recovered files go to a folder you pick.
- 📴 Mobile recovery is **non-root** — old Android phones may only return **cache / preview remnants**, not guaranteed full originals.
- 💾 Hot Vault copies live under your safe recovery directory (e.g. `HotVault\<serial>\`).
- 🧰 ADB platform-tools are auto-prepared on first mobile use if not bundled.

---

## 📦 **Assets**

- 🎬 **Demo Video:** [Google Drive](https://drive.google.com/file/d/19S5BY4YE83FryWhs5IZ0Dv2hhfASlQV9/view?usp=sharing)

---

💡 To contribute, please check out the **[CONTRIBUTING.md](CONTRIBUTING.md)** for guidelines.

⭐ If you find this project helpful, don't forget to **star** the repository! 🌟
