# CyberNova Solutions — IKB31703 Ethical Lab

Local Flask + SQLite web app for **Option 3: Code of Ethics in Action**. Dummy data only.

- **Demo 1 (ACM 2.9):** Hardcoded password vs environment variable + `hmac.compare_digest`
- **Demo 2 (ACM 1.6):** Raw sensitive logging (`bad.log`) vs masked logging (`good.log`)
- **Demo 3 (ACM 1.3, 1.6 & PDPA 2010):** Excessive collection vs data minimisation with consent

## How to Run (Windows PowerShell)
```powershell
git clone [https://github.com/msufi00/ikb31703-cybernova-lab.git](https://github.com/msufi00/ikb31703-cybernova-lab.git)
cd ikb31703-cybernova-lab
python -m pip install -r requirements.txt
$env:ADMIN_PASSWORD="<your-password>"
python app.py
```
Open **http://127.0.0.1:5000** in your browser. Click **Go to Attacker Server ↗** to inspect simulated leaks.

*(Mac/Linux: use `export ADMIN_PASSWORD="<your-password>"` and `python3 app.py`.)*

> **Note:** `UNETHICAL_ADMIN_PASSWORD = "Admin@123"` in `app.py` is intentionally hardcoded for Demo 1 (Unethical mode). Choose your own password for `<your-password>` and do NOT commit real passwords to this repository.
