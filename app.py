from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
import hmac
import os
import secrets
import sqlite3
from functools import wraps
from urllib.parse import urlparse
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.path.join(BASE_DIR, "farmconnect.db")

app = Flask(__name__)
app.secret_key = os.environ.get(
    "SECRET_KEY", "dev-secret-key-change-this-before-deployment"
)


# DATABASE CONNECTION
def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# CSRF PROTECTION
def generate_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": generate_csrf_token}


@app.before_request
def validate_csrf():
    if request.method == "POST":
        expected = session.get("_csrf_token")
        provided = request.form.get("csrf_token", "")
        if not expected or not provided or not hmac.compare_digest(expected, provided):
            abort(400, description="Invalid or missing CSRF token. Please refresh and try again.")


# HELPERS
def is_valid_image_url(url):
    if not url:
        return True
    parsed = urlparse(url)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def is_valid_pincode(pincode):
    return pincode.isdigit() and len(pincode) == 6


# DATABASE INITIALIZATION AND ONE-TIME MIGRATION
def init_db():
    with get_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('farmer', 'customer')),
            location TEXT DEFAULT '',
            pincode TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            farmer_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT DEFAULT '',
            price REAL NOT NULL,
            quantity INTEGER NOT NULL,
            unit TEXT NOT NULL DEFAULT 'kg',
            image_url TEXT DEFAULT '',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(farmer_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_id INTEGER NOT NULL,
            total REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'Placed',
            delivery_name TEXT DEFAULT '',
            phone TEXT DEFAULT '',
            address TEXT DEFAULT '',
            locality TEXT DEFAULT '',
            city TEXT DEFAULT '',
            pincode TEXT DEFAULT '',
            payment_method TEXT DEFAULT 'COD',
            payment_status TEXT DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(customer_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            product_id INTEGER NOT NULL,
            farmer_id INTEGER NOT NULL,
            product_name TEXT NOT NULL,
            quantity INTEGER NOT NULL,
            unit TEXT NOT NULL,
            price REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'Placed',
            payment_status TEXT NOT NULL DEFAULT 'Pending',
            FOREIGN KEY(order_id) REFERENCES orders(id),
            FOREIGN KEY(product_id) REFERENCES products(id),
            FOREIGN KEY(farmer_id) REFERENCES users(id)
        );
        """)

        # Migrate older users table
        user_columns = {
            row["name"] for row in db.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        }
        if "pincode" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN pincode TEXT DEFAULT ''")

        # Migrate older products table
        product_columns = {
            row["name"] for row in db.execute(
                "PRAGMA table_info(products)"
            ).fetchall()
        }
        if "is_active" not in product_columns:
            db.execute(
                "ALTER TABLE products ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1"
            )

        # Migrate older orders table
        order_columns = {
            row["name"] for row in db.execute(
                "PRAGMA table_info(orders)"
            ).fetchall()
        }
        order_new_columns = {
            "delivery_name": "TEXT DEFAULT ''",
            "phone": "TEXT DEFAULT ''",
            "address": "TEXT DEFAULT ''",
            "locality": "TEXT DEFAULT ''",
            "city": "TEXT DEFAULT ''",
            "pincode": "TEXT DEFAULT ''",
            "payment_method": "TEXT DEFAULT 'COD'",
            "payment_status": "TEXT DEFAULT 'Pending'",
        }
        for column, definition in order_new_columns.items():
            if column not in order_columns:
                db.execute(
                    f"ALTER TABLE orders ADD COLUMN {column} {definition}"
                )

        # Migrate older order_items table (backfill ONLY when column is newly added)
        item_columns = {
            row["name"] for row in db.execute(
                "PRAGMA table_info(order_items)"
            ).fetchall()
        }
        added_item_status = False
        added_item_payment = False

        if "status" not in item_columns:
            db.execute("""
                ALTER TABLE order_items
                ADD COLUMN status TEXT NOT NULL DEFAULT 'Placed'
            """)
            added_item_status = True

        if "payment_status" not in item_columns:
            db.execute("""
                ALTER TABLE order_items
                ADD COLUMN payment_status TEXT NOT NULL DEFAULT 'Pending'
            """)
            added_item_payment = True

        if added_item_status:
            db.execute("""
                UPDATE order_items
                SET status = COALESCE(
                    (SELECT o.status FROM orders o
                     WHERE o.id = order_items.order_id),
                    'Placed'
                )
            """)

        if added_item_payment:
            db.execute("""
                UPDATE order_items
                SET payment_status = (
                    SELECT CASE
                        WHEN o.payment_method = 'UPI'
                            THEN 'Paid (Demo)'
                        WHEN o.payment_status = 'Paid'
                            THEN 'Paid'
                        WHEN o.status = 'Delivered'
                             AND o.payment_method IN ('COD', 'Cash on Delivery')
                            THEN 'Paid'
                        ELSE 'Pending'
                    END
                    FROM orders o
                    WHERE o.id = order_items.order_id
                )
            """)

        # One-time safe sync: fix orders whose items are all delivered & paid
        # while the parent orders.payment_status is still 'Pending'.
        stale_orders = db.execute("""
            SELECT o.id
            FROM orders o
            WHERE o.payment_status = 'Pending'
              AND EXISTS (SELECT 1 FROM order_items oi WHERE oi.order_id = o.id)
              AND NOT EXISTS (
                  SELECT 1 FROM order_items oi
                  WHERE oi.order_id = o.id
                    AND oi.payment_status NOT IN ('Paid', 'Paid (Demo)')
              )
        """).fetchall()
        for row in stale_orders:
            refresh_order_summary(db, row["id"])


# LOGIN REQUIRED
def login_required(role=None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                flash("Please log in to continue.", "info")
                return redirect(url_for("login"))

            if role and session.get("role") != role:
                flash("You do not have permission to access that page.", "error")
                return redirect(url_for("home"))

            return view(*args, **kwargs)
        return wrapped
    return decorator


# RECALCULATE OVERALL ORDER STATUS FROM ITS ITEMS
def refresh_order_summary(db, order_id):
    rows = db.execute("""
        SELECT status, payment_status
        FROM order_items
        WHERE order_id = ?
    """, (order_id,)).fetchall()

    if not rows:
        return

    statuses = [row["status"] for row in rows]
    payments = [row["payment_status"] for row in rows]

    if all(s == "Delivered" for s in statuses):
        overall_status = "Delivered"
    elif any(s == "Out for Delivery" for s in statuses):
        overall_status = "Out for Delivery"
    elif any(s == "Preparing" for s in statuses):
        overall_status = "Preparing"
    elif any(s == "Accepted" for s in statuses):
        overall_status = "Accepted"
    else:
        overall_status = "Placed"

    if all(p in ("Paid", "Paid (Demo)") for p in payments):
        if all(p == "Paid (Demo)" for p in payments):
            overall_payment = "Paid (Demo)"
        else:
            overall_payment = "Paid"
    else:
        overall_payment = "Pending"

    db.execute("""
        UPDATE orders
        SET status = ?, payment_status = ?
        WHERE id = ?
    """, (overall_status, overall_payment, order_id))


# HOME AND MARKETPLACE
@app.route("/")
def home():
    search = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    pincode = request.args.get("pincode", "").strip()

    if pincode and not is_valid_pincode(pincode):
        flash("Please enter a valid 6-digit PIN code.", "error")
        pincode = ""

    query = """
        SELECT products.*,
               users.name AS farmer_name,
               users.location AS farmer_location,
               users.pincode AS farmer_pincode
        FROM products
        JOIN users ON products.farmer_id = users.id
        WHERE products.quantity > 0
          AND products.is_active = 1
    """
    params = []

    if search:
        query += """
            AND (
                products.name LIKE ?
                OR products.description LIKE ?
                OR users.location LIKE ?
                OR users.name LIKE ?
            )
        """
        params.extend([f"%{search}%"] * 4)

    if category:
        query += " AND products.category = ?"
        params.append(category)

    if pincode:
        query += " AND users.pincode = ?"
        params.append(pincode)

    query += """
        ORDER BY LOWER(TRIM(products.name)) ASC,
                 products.created_at DESC
    """

    with get_db() as db:
        products = db.execute(query, params).fetchall()

        categories = [
            r["category"] for r in db.execute(
                "SELECT DISTINCT category FROM products WHERE is_active = 1 ORDER BY category"
            ).fetchall()
        ]

        customer_orders = []
        if session.get("role") == "customer":
            customer_orders = db.execute("""
                SELECT o.id AS order_id,
                       oi.id AS item_id,
                       oi.product_name,
                       oi.quantity,
                       oi.unit,
                       oi.price,
                       oi.status,
                       oi.payment_status,
                       o.total,
                       o.payment_method,
                       o.created_at,
                       u.name AS farmer_name
                FROM orders o
                JOIN order_items oi ON o.id = oi.order_id
                JOIN users u ON oi.farmer_id = u.id
                WHERE o.customer_id = ?
                ORDER BY o.created_at DESC, oi.id DESC
            """, (session["user_id"],)).fetchall()

    # Case-insensitive and whitespace-trimmed grouping for product cards
    grouped = {}
    for product in products:
        key = product["name"].strip().lower()
        if key not in grouped:
            grouped[key] = {
                "display_name": product["name"].strip(),
                "category": product["category"],
                "image_url": product["image_url"],
                "listings": [],
            }
        elif not grouped[key]["image_url"] and product["image_url"]:
            grouped[key]["image_url"] = product["image_url"]
        grouped[key]["listings"].append(product)

    product_groups = list(grouped.values())

    return render_template(
        "index.html",
        product_groups=product_groups,
        categories=categories,
        search=search,
        selected_category=category,
        delivery_pincode=pincode,
        customer_orders=customer_orders,
    )


# REGISTRATION
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        location = request.form.get("location", "").strip()
        pincode = request.form.get("pincode", "").strip()

        if not name or not email or len(password) < 6 or role not in ("farmer", "customer"):
            flash("Enter all required details. Password must contain at least 6 characters.", "error")
            return redirect(url_for("register"))

        if pincode and not is_valid_pincode(pincode):
            flash("Please enter a valid 6-digit PIN code.", "error")
            return redirect(url_for("register"))

        try:
            with get_db() as db:
                db.execute("""
                    INSERT INTO users
                    (name, email, password, role, location, pincode)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    name, email, generate_password_hash(password),
                    role, location, pincode
                ))

            flash("Account created successfully. Please log in.", "success")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("An account with this email already exists.", "error")

    return render_template("register.html")


# LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        with get_db() as db:
            user = db.execute(
                "SELECT * FROM users WHERE email = ?", (email,)
            ).fetchone()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]

            flash(f"Welcome back, {user['name']}!", "success")

            if user["role"] == "farmer":
                return redirect(url_for("farmer_dashboard"))

            return redirect(url_for("customer_dashboard"))

        flash("Incorrect email or password.", "error")

    return render_template("login.html")


# LOGOUT
@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("home"))


# FARMER DASHBOARD
@app.route("/farmer")
@login_required("farmer")
def farmer_dashboard():
    with get_db() as db:
        products = db.execute("""
            SELECT * FROM products
            WHERE farmer_id = ? AND is_active = 1
            ORDER BY created_at DESC
        """, (session["user_id"],)).fetchall()

        farmer = db.execute("""
            SELECT location, pincode FROM users WHERE id = ?
        """, (session["user_id"],)).fetchone()

        orders = db.execute("""
            SELECT o.id AS order_id,
                   oi.id AS item_id,
                   oi.product_name,
                   oi.quantity,
                   oi.unit,
                   oi.price,
                   oi.status,
                   oi.payment_status,
                   o.created_at,
                   o.delivery_name,
                   o.phone,
                   o.address,
                   o.locality,
                   o.city,
                   o.pincode,
                   o.payment_method,
                   u.name AS customer_name
            FROM order_items oi
            JOIN orders o ON oi.order_id = o.id
            JOIN users u ON o.customer_id = u.id
            WHERE oi.farmer_id = ?
            ORDER BY o.created_at DESC, oi.id DESC
        """, (session["user_id"],)).fetchall()

    return render_template(
        "farmer.html",
        products=products,
        orders=orders,
        farmer=farmer,
    )


# UPDATE FARMER PIN CODE
@app.route("/update-farmer-pincode", methods=["POST"])
@login_required("farmer")
def update_farmer_pincode():
    pincode = request.form.get("pincode", "").strip()

    if not is_valid_pincode(pincode):
        flash("Please enter a valid 6-digit PIN code.", "error")
        return redirect(url_for("farmer_dashboard"))

    with get_db() as db:
        db.execute("""
            UPDATE users SET pincode = ? WHERE id = ?
        """, (pincode, session["user_id"]))

    flash("Farm PIN code updated successfully.", "success")
    return redirect(url_for("farmer_dashboard"))


# UPDATE ONE FARMER'S ONE ORDER ITEM
@app.route("/update-order-item-status/<int:item_id>", methods=["POST"])
@login_required("farmer")
def update_order_item_status(item_id):
    new_status = request.form.get("status", "")

    allowed_transitions = {
        "Placed": "Accepted",
        "Accepted": "Preparing",
        "Preparing": "Out for Delivery",
        "Out for Delivery": "Delivered",
    }

    with get_db() as db:
        item = db.execute("""
            SELECT oi.id, oi.order_id, oi.status,
                   o.payment_method
            FROM order_items oi
            JOIN orders o ON oi.order_id = o.id
            WHERE oi.id = ? AND oi.farmer_id = ?
        """, (item_id, session["user_id"])).fetchone()

        if not item:
            flash("Order item not found or you do not have permission.", "error")
            return redirect(url_for("farmer_dashboard"))

        expected_status = allowed_transitions.get(item["status"])
        if new_status != expected_status:
            flash("Invalid delivery status update.", "error")
            return redirect(url_for("farmer_dashboard"))

        if new_status == "Delivered" and item["payment_method"] in ("COD", "Cash on Delivery"):
            db.execute("""
                UPDATE order_items
                SET status = ?, payment_status = 'Paid'
                WHERE id = ? AND farmer_id = ?
            """, (new_status, item_id, session["user_id"]))
        else:
            db.execute("""
                UPDATE order_items
                SET status = ?
                WHERE id = ? AND farmer_id = ?
            """, (new_status, item_id, session["user_id"]))

        refresh_order_summary(db, item["order_id"])

    if new_status == "Delivered":
        flash("Item marked Delivered. COD payment is now Paid for this item.", "success")
    else:
        flash(f"Item delivery status updated to {new_status}.", "success")

    return redirect(url_for("farmer_dashboard"))


# ADD PRODUCT
@app.route("/add-product", methods=["POST"])
@login_required("farmer")
def add_product():
    name = request.form.get("name", "").strip()
    category = request.form.get("category", "").strip()
    description = request.form.get("description", "").strip()
    image_url = request.form.get("image_url", "").strip()
    unit = request.form.get("unit", "kg")

    if not is_valid_image_url(image_url):
        flash("Product image URL must start with http:// or https://.", "error")
        return redirect(url_for("farmer_dashboard"))

    try:
        price = float(request.form.get("price", "0"))
        quantity = int(request.form.get("quantity", "0"))
    except ValueError:
        flash("Enter a valid price and quantity.", "error")
        return redirect(url_for("farmer_dashboard"))

    if not name or not category or price <= 0 or quantity <= 0 or unit not in ("kg", "piece", "dozen", "litre"):
        flash("Please enter valid product details. Price and quantity must be greater than zero.", "error")
        return redirect(url_for("farmer_dashboard"))

    with get_db() as db:
        db.execute("""
            INSERT INTO products
            (farmer_id, name, category, description, price, quantity, unit, image_url, is_active)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
        """, (
            session["user_id"], name, category, description,
            price, quantity, unit, image_url
        ))
        farmer = db.execute(
            "SELECT pincode FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()

    if not farmer or not farmer["pincode"]:
        flash("Product added! Please set your 6-digit farm PIN code above so customers can order it.", "info")
    else:
        flash("Product added to the marketplace.", "success")

    return redirect(url_for("farmer_dashboard"))


# DELETE PRODUCT (soft-delete when referenced by historical orders)
@app.route("/delete-product/<int:product_id>", methods=["POST"])
@login_required("farmer")
def delete_product(product_id):
    with get_db() as db:
        product = db.execute("""
            SELECT id FROM products
            WHERE id = ? AND farmer_id = ? AND is_active = 1
        """, (product_id, session["user_id"])).fetchone()

        if not product:
            flash("Product not found.", "error")
            return redirect(url_for("farmer_dashboard"))

        has_orders = db.execute(
            "SELECT 1 FROM order_items WHERE product_id = ? LIMIT 1",
            (product_id,)
        ).fetchone()

        if has_orders:
            db.execute("""
                UPDATE products SET is_active = 0
                WHERE id = ? AND farmer_id = ?
            """, (product_id, session["user_id"]))
            flash("Product removed from marketplace (kept in past order history).", "info")
        else:
            db.execute("""
                DELETE FROM products
                WHERE id = ? AND farmer_id = ?
            """, (product_id, session["user_id"]))
            flash("Product removed.", "info")

    return redirect(url_for("farmer_dashboard"))


# CUSTOMER DASHBOARD
@app.route("/customer")
@login_required("customer")
def customer_dashboard():
    return redirect(url_for("home"))


# ADD PRODUCT TO CART
@app.route("/add-to-cart/<int:product_id>", methods=["POST"])
@login_required("customer")
def add_to_cart(product_id):
    try:
        quantity = max(1, int(request.form.get("quantity", "1")))
    except ValueError:
        quantity = 1

    with get_db() as db:
        product = db.execute("""
            SELECT products.*, users.pincode AS farmer_pincode
            FROM products
            JOIN users ON products.farmer_id = users.id
            WHERE products.id = ? AND products.is_active = 1
        """, (product_id,)).fetchone()

    if not product or product["quantity"] < quantity:
        flash("That quantity is not currently available.", "error")
        return redirect(url_for("home"))

    if not product["farmer_pincode"]:
        flash("This farmer has not set a delivery PIN code yet, so this item cannot be ordered right now.", "error")
        return redirect(request.referrer or url_for("home"))

    cart_data = session.get("cart", {})
    key = str(product_id)
    new_quantity = int(cart_data.get(key, 0)) + quantity

    if new_quantity > product["quantity"]:
        flash("Requested quantity exceeds available stock.", "error")
    else:
        cart_data[key] = new_quantity
        session["cart"] = cart_data
        flash("Added to your cart.", "success")

    return redirect(request.referrer or url_for("home"))


# VIEW CART
@app.route("/cart")
@login_required("customer")
def cart():
    cart_data = session.get("cart", {})
    items = []
    total = 0
    removed_unavailable = False
    cart_pincodes = set()
    missing_pincode = False

    if cart_data:
        valid_ids = []
        for k in list(cart_data.keys()):
            try:
                valid_ids.append(int(k))
            except (ValueError, TypeError):
                cart_data.pop(k, None)
                removed_unavailable = True

        found_ids = set()
        if valid_ids:
            placeholders = ",".join("?" for _ in valid_ids)
            with get_db() as db:
                rows = db.execute(f"""
                    SELECT products.*,
                           users.name AS farmer_name,
                           users.pincode AS farmer_pincode
                    FROM products
                    JOIN users ON products.farmer_id = users.id
                    WHERE products.id IN ({placeholders})
                      AND products.is_active = 1
                """, valid_ids).fetchall()

            for product in rows:
                pid_str = str(product["id"])
                if product["quantity"] <= 0:
                    cart_data.pop(pid_str, None)
                    removed_unavailable = True
                    continue

                found_ids.add(product["id"])
                qty = min(int(cart_data.get(pid_str, 0)), product["quantity"])
                if qty <= 0:
                    cart_data.pop(pid_str, None)
                    removed_unavailable = True
                    continue

                cart_data[pid_str] = qty
                subtotal = product["price"] * qty
                items.append({
                    "product": product,
                    "quantity": qty,
                    "subtotal": subtotal,
                })
                total += subtotal

                if product["farmer_pincode"]:
                    cart_pincodes.add(product["farmer_pincode"])
                else:
                    missing_pincode = True

        for pid in valid_ids:
            if pid not in found_ids and str(pid) in cart_data:
                cart_data.pop(str(pid), None)
                removed_unavailable = True

        if removed_unavailable:
            session["cart"] = cart_data
            flash("Some unavailable items were removed from your cart.", "info")

    mixed_pincodes = len(cart_pincodes) > 1
    suggested_pincode = next(iter(cart_pincodes)) if len(cart_pincodes) == 1 and not missing_pincode else ""

    return render_template(
        "cart.html",
        items=items,
        total=total,
        mixed_pincodes=mixed_pincodes,
        missing_pincode=missing_pincode,
        suggested_pincode=suggested_pincode,
    )


# REMOVE ITEM FROM CART
@app.route("/remove-from-cart/<int:product_id>", methods=["POST"])
@login_required("customer")
def remove_from_cart(product_id):
    cart_data = session.get("cart", {})
    cart_data.pop(str(product_id), None)
    session["cart"] = cart_data
    flash("Item removed from cart.", "info")
    return redirect(url_for("cart"))


# PLACE ORDER
@app.route("/place-order", methods=["POST"])
@login_required("customer")
def place_order():
    cart_data = session.get("cart", {})

    if not cart_data:
        flash("Your cart is empty.", "error")
        return redirect(url_for("cart"))

    delivery_name = request.form.get("delivery_name", "").strip()
    phone = request.form.get("phone", "").strip()
    address = request.form.get("address", "").strip()
    locality = request.form.get("locality", "").strip()
    city = request.form.get("city", "").strip()
    pincode = request.form.get("pincode", "").strip()
    payment_method = request.form.get("payment_method", "COD").strip()

    if payment_method not in ("COD", "UPI"):
        flash("Please select a valid payment method.", "error")
        return redirect(url_for("cart"))

    if (
        not delivery_name or not phone.isdigit() or len(phone) != 10
        or not address or not locality or not city
        or not is_valid_pincode(pincode)
    ):
        flash("Please enter valid delivery details.", "error")
        return redirect(url_for("cart"))

    payment_status = "Pending" if payment_method == "COD" else "Paid (Demo)"

    with get_db() as db:
        products = []
        total = 0

        for product_id, quantity in cart_data.items():
            try:
                product_id = int(product_id)
                quantity = int(quantity)
            except (ValueError, TypeError):
                flash("Invalid cart information. Please review your cart.", "error")
                return redirect(url_for("cart"))

            product = db.execute("""
                SELECT products.*, users.pincode AS farmer_pincode
                FROM products
                JOIN users ON products.farmer_id = users.id
                WHERE products.id = ? AND products.is_active = 1
            """, (product_id,)).fetchone()

            if not product or quantity <= 0 or quantity > product["quantity"]:
                flash("Some products no longer have enough stock. Please review your cart.", "error")
                return redirect(url_for("cart"))

            if not product["farmer_pincode"]:
                flash(
                    f"The farmer for {product['name']} has not set a delivery PIN code yet.",
                    "error"
                )
                return redirect(url_for("cart"))

            if product["farmer_pincode"] != pincode:
                flash(
                    f"The delivery PIN code does not match the farm PIN code for {product['name']}.",
                    "error"
                )
                return redirect(url_for("cart"))

            products.append((product, quantity))
            total += product["price"] * quantity

        cursor = db.execute("""
            INSERT INTO orders
            (customer_id, total, delivery_name, phone, address,
             locality, city, pincode, payment_method, payment_status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            session["user_id"], total, delivery_name, phone,
            address, locality, city, pincode,
            payment_method, payment_status
        ))

        order_id = cursor.lastrowid

        for product, quantity in products:
            db.execute("""
                INSERT INTO order_items
                (order_id, product_id, farmer_id, product_name,
                 quantity, unit, price, status, payment_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'Placed', ?)
            """, (
                order_id, product["id"], product["farmer_id"],
                product["name"], quantity, product["unit"],
                product["price"], payment_status
            ))

            db.execute("""
                UPDATE products
                SET quantity = quantity - ?
                WHERE id = ? AND farmer_id = ?
            """, (quantity, product["id"], product["farmer_id"]))

    session["cart"] = {}

    if payment_method == "UPI":
        flash("Demo UPI payment simulated successfully. No real money was transferred.", "success")
    else:
        flash("Order placed successfully. Payment is due on delivery.", "success")

    return redirect(url_for("order_success", order_id=order_id))


# ORDER SUCCESS PAGE
@app.route("/order-success/<int:order_id>")
@login_required("customer")
def order_success(order_id):
    with get_db() as db:
        order = db.execute("""
            SELECT * FROM orders
            WHERE id = ? AND customer_id = ?
        """, (order_id, session["user_id"])).fetchone()

        if not order:
            flash("Order not found.", "error")
            return redirect(url_for("home"))

        items = db.execute("""
            SELECT * FROM order_items
            WHERE order_id = ?
        """, (order_id,)).fetchall()

    return render_template(
        "order_success.html",
        order=order,
        items=items,
    )


# Ensure database schema exists whether run via `python app.py`, `flask run`, or WSGI
init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "0") == "1")
