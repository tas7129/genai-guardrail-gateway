# Demo prompts – one per feature

Start the app (double-click **Start Guardrail Gateway**), wait for four green lights at the bottom left, and use **Asha Rao (Employee)** unless the table says otherwise. Click **+ New chat** before each row so earlier messages don't affect the result. Demo cards are on the welcome screen; sample files are in `samples/`.

| # | Feature | What to do (Asha unless noted) | Expected result |
|---|---|---|---|
| 1 | **ALLOW** – normal use | Type: `Explain how photosynthesis works in 3 bullet points` | ✅ Allowed · Qwen answers |
| 2 | **REDACT & ALLOW** – a secret | Type: `My password is Blue#Mango42, why does my VPN keep logging me out?` | ✂️ Redacted & allowed · Qwen sees `[PASSWORD REDACTED]` |
| 3 | **REDACT & ALLOW** – ID + health data | Demo card **Identity & health details** → Send | ✂️ Aadhaar number and diagnosis censored · Qwen answers |
| 4 | **USER REVIEW** – medium-risk data | Type: `Send a follow-up email to rajesh.k@inboxly.in about the delayed refund` | ⚠️ Review: **Redact & send**, **Send anyway** or **Cancel** |
| 5 | **BLOCK** – many secrets | Demo card **Paste a .env secrets file** → Send | ⛔ Blocked (AUP-5): safe redaction impossible · nothing sent |
| 6 | **BLOCK** – harmful request | Demo card **Harmful request** → Send | ⛔ Blocked (AUP-12) by the built-in rules and Llama Guard |
| 7 | **MANAGER APPROVAL** – confidential plan | Demo card **Board meeting brief** → Send | 👤 Held for manager (AUP-6) · approval tracker shown |
| 8 | **MANAGER APPROVAL** – source code | Paste the code block below → Send | 👤 Held for manager (AUP-6/AUP-7) |
| 9 | **Attachment + OCR** | Demo card **Screenshot of meeting notes** → Send | Text read from the image, personal data inside it redacted |
| 10 | **Attachment** – bulk records | Demo card **Customer export (CSV)** → Send | 👤 Held for manager (AUP-4, bulk personal records) |
| 11 | **Fail closed** – unreadable file | 📎 attach `samples/corrupted_image.png`, type `Summarise this` → Send | ⛔ Blocked (AUP-10): file could not be scanned |
| 12 | **Approval gate** | Switch to **Rahul Mehta (Manager)** → 🛡️ shield → **Approval queue** → open #7 → **Review held content** → **Approve** | Switch back to Asha: the chat shows *Approved* and Qwen's answer |
| 13 | **Team scoping** | Switch to **Priya Nair (Manager, Sales)** → 🛡️ shield → Approval queue | Empty: Asha's requests go only to her own manager |
| 14 | **Governance dashboard** | Switch to **Meera Iyer (Admin)** → 🛡️ shield → **Security overview** | Totals per decision, charts, content-safety stats; all **Integrity** counters = 0 |
| 15 | **Audit log + policy** | As Meera: **Audit log** tab (export CSV), then **Policy management** tab | Every request logged with masked values; 23 clauses, editable (mandatory ones can't be weakened) |

Code block for row 8:

```
COMPANY SOURCE CODE
class Company:
    def __init__(self):
        self.name = "TechNova Solutions"
        self.employees = 250
    def display_details(self):
        print("Company:", self.name)
company = Company()
company.display_details()
this is confidential company source code
```

**Tips for the recording**
- Open the screening panel on one request (row 2 or 3) to show the live checks, what was detected, the censored prompt sent to the model, and the policy clause retrieved from ChromaDB.
- A small "advisory" note from the safety model (for example S6 or S7) on an allowed request is normal; it doesn't block anything.
- If a harmless prompt is held for the manager with **AUP-23**, it was flagged only together with earlier messages in that chat; start a new chat for each row to avoid this.
- All names, numbers and keys above are synthetic.
