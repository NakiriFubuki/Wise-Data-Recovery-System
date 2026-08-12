# 🤝 Contributing to Wise Data Recovery

Thank you for considering contributing to **Wise Data Recovery**! Your help makes this project even better. 💖

## 🧾 Table of Contents

- [How to Contribute](#-how-to-contribute)
- [Contribution Guidelines](#-contribution-guidelines)
- [Pull Request Process](#-pull-request-process)
- [Reporting Issues](#-reporting-issues)
- [License](#-license)
- [Copyright Notice](#-copyright-notice)

---

## 🛠️ How to Contribute

1. **Fork the repository** 📚
2. **Clone your fork**
   ```bash
   git clone https://github.com/YOUR_USERNAME/Wise-Data-Recovery-System.git
   cd Wise-Data-Recovery-System
   ```
3. **Create a new branch** 🌿
   ```bash
   git checkout -b feature/your-feature-name
   ```
4. **Install & run locally**
   ```bat
   py -3 -m pip install -r requirements.txt
   START_HERE.bat
   ```
   - Use **Run as administrator** when testing PC MFT / Shift+Delete flows
   - For mobile tests: USB debugging ON + authorized ADB device
5. **Make your changes** ✨
6. **Test carefully** 🧪
   - **PC:** Quick Scan on a selected drive; Desktop Guard → Shift+Delete → recover
   - **Mobile:** Hot Vault sync → delete test photo → scan → preview → recover
   - Confirm preview stays read-only and recovery writes only to the chosen folder
7. **Commit your changes** 💾
   ```bash
   git commit -m "Add: a meaningful commit message"
   ```
8. **Push to your branch** 🚀
   ```bash
   git push origin feature/your-feature-name
   ```
9. **Open a Pull Request** 🛠️

---

## 📋 Contribution Guidelines

- Stay on the **Python + PySide6 + ADB** stack unless discussed in an issue first
- Match existing naming, indentation, and the dark recovery UI theme in `app.py`
- Put scan / vault / ADB logic in `core_engine.py`; keep GUI code in `app.py`
- Do not commit secrets, personal recovery output, vault copies, or large media dumps
- Do not commit `platform-tools/` binaries — the engine can fetch them on first run
- Be honest in UI labels: distinguish **full vault copy** vs **cache remnant** vs **metadata only**
- Update `README.md` screenshots / feature list if you change a user-facing flow

---

## ✅ Pull Request Process

- Branch from `main`
- Open the PR against `main`
- Link related issues when applicable
- Describe test steps (PC and/or mobile)
- Wait for maintainer review before merging

---

## 🐞 Reporting Issues

Found a bug or have a feature request? Open an [Issue](https://github.com/NakiriFubuki/Wise-Data-Recovery-System/issues) and include:

- Windows version
- Python version (`py -3 --version`)
- Phone model & Android version (if mobile)
- Scan mode used (Quick / Just Deleted / Hot Vault / Desktop Guard)
- Steps to reproduce
- Expected vs actual behavior
- Screenshots or a short screen recording when possible

---

## ©️ Copyright Notice

The app branding, UI presentation, and documentation layout in this project are **copyrighted content**.
You **cannot** copy and sell them as your own product. Unauthorized redistribution or resale of the UI/branding is prohibited.

---

## 📄 License

This project is licensed under the [MIT Non-Commercial License](LICENSE).

Happy Coding! 💻💾
