# 🔍 SensitiveScanner (Roblox Plugin)

SensitiveScanner is a security-focused Roblox Studio plugin designed to detect hidden sensitive data across your entire project before it becomes a problem.


## 🚨 What it detects

* 🔴 Discord Webhooks
* 🔵 Discord IDs (Snowflakes)
* 🟠 Discord Bot Tokens
* 🟢 Roblox User IDs & Profile Links
* 🟣 Suspicious Admin Panels (passwords, secrets, etc.)
* 🟡 API Keys & Generic Tokens


## ⚙️ Features

* Recursive scan of all scripts
  *(ServerScript, LocalScript, ModuleScript)*
* Full script path display
  `game.ServerScriptService.MyScript`
* Precise line number detection
* "→ Select Script" button
  *(opens the script at the exact line)*
* Duplicate result filtering
* Clean Discord-style dark UI (docked on the right)


## 🚀 How it works

SensitiveScanner parses every script in your game and searches for patterns commonly associated with leaks or exposed credentials.
Results are grouped, cleaned, and presented in an easy-to-read interface.


## 🛡️ Why use it?

Leaked tokens, webhooks, or admin backdoors can:

* Compromise your game
* Expose your systems
* Give attackers control

SensitiveScanner helps you catch these issues early.


## 📦 Installation

1. Install the plugin
2. Open Roblox Studio
3. Launch SensitiveScanner from the Plugins tab
4. Click **Scan** and review results


## ⚠️ Disclaimer

SensitiveScanner flags **potential risks**, not guaranteed vulnerabilities.
Always review results manually before taking action.


## 💡 Tip

Run a scan before publishing your game or sharing your project to keep everything clean and secure.
