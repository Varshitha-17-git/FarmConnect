# FarmConnect

A Flask + SQLite web application connecting local farmers directly with customers.

## Features

- **Role-based accounts** for farmers and customers (`scrypt` password hashing via Werkzeug)
- **Marketplace** with search, category filter, 6-digit PIN code filtering, and case-insensitive product grouping across farmers
- **Farmer dashboard** to set a farm PIN code, list or remove produce (soft-deleted if referenced by past orders), and update per-item order delivery status
- **Shopping cart & checkout** with delivery address validation, PIN code checks, Cash on Delivery (COD), and simulated UPI (demo mode)
- **Per-item order tracking** on the customer home page and order confirmation page
- **Built-in CSRF protection** on all POST forms using session tokens

## Setup & Run

```powershell
# 1. (Optional) Create and activate a virtual environment
python -m venv .venv
.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the application
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

### Environment Variables

- `SECRET_KEY`: Set a strong random secret key before deploying (defaults to a dev placeholder).
- `FLASK_DEBUG`: Set to `1` to enable Flask debug mode locally (disabled by default).

## Project Structure

```text
FarmConnect/
├── app.py                  # Flask routes, CSRF protection, SQLite schema & migrations
├── requirements.txt        # Python dependencies
├── .gitignore
├── static/
│   └── style.css           # Stylesheet
└── templates/
    ├── index.html          # Marketplace & customer order tracking
    ├── farmer.html         # Farmer dashboard
    ├── cart.html           # Cart & checkout
    ├── order_success.html  # Order confirmation
    ├── login.html          # Login page
    └── register.html       # Registration page
```

> **Note:** `farmconnect.db` is created automatically on startup and is listed in `.gitignore` so personal account/order data is not committed to Git.
