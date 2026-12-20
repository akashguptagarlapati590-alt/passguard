# PassGuard — Password Strength & Breach Checker (Week 1)

A command-line Python tool that evaluates password strength and provides actionable tips for making passwords stronger.

## Features
- Checks length, lowercase, uppercase, digits, and symbols
- Scores passwords as **Weak**, **Medium**, or **Strong**
- Provides specific improvement tips for each missing rule
- Uses `getpass` so passwords are hidden while typing and never printed or stored

## How to Run
```bash
python -m venv venv
.\venv\Scripts\Activate.ps1
python passguard.py