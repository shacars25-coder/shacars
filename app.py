import os
import secrets
from datetime import datetime
from functools import wraps
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_from_directory, abort
from flask_sqlalchemy import SQLAlchemy

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# Vercel-ல் /tmp ஃபோல்டரில் மட்டுமே எழுத முடியும்
UPLOAD_DIR = "/tmp/uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

# templates மற்றும் static ஃபோல்டர்களின் முழுப் பாதையை நேரடியாகக் கொடுத்துள்ளோம்
app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static")
)
app.config["SECRET_KEY"] = os.environ.get("SHACARS_SECRET_KEY", "change-this-secret-before-live-use")

# SQLite டேட்டாபேஸையும் /tmp ஃபோல்டருக்கு மாற்றியுள்ளோம்
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:////tmp/shacars.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"] = UPLOAD_DIR
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
db = SQLAlchemy(app)

ALLOWED = {"png", "jpg", "jpeg", "webp", "pdf"}
FILE_FIELDS = {
    "photo": ("photo_file", {"png", "jpg", "jpeg", "webp"}),
    "rc": ("rc_file", ALLOWED),
    "aadhaar": ("aadhaar_file", {"png", "jpg", "jpeg", "webp", "pdf"}),
    "receipt": ("receipt_file", ALLOWED),
    "signature": ("signature_file", {"png", "jpg", "jpeg", "webp", "pdf"}),
}

class Vehicle(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    registration = db.Column(db.String(40), nullable=False, unique=True)
    make = db.Column(db.String(80), nullable=False)
    model = db.Column(db.String(80), nullable=False)
    year = db.Column(db.String(10))
    color = db.Column(db.String(40))
    fuel = db.Column(db.String(30))
    notes = db.Column(db.Text)
    seller_name = db.Column(db.String(120))
    seller_phone = db.Column(db.String(30))
    buyer_name = db.Column(db.String(120))
    buyer_phone = db.Column(db.String(30))
    sale_price = db.Column(db.String(40))
    buyer_alt_phone = db.Column(db.String(30))
    buyer_address = db.Column(db.Text)
    buyer_aadhaar_masked = db.Column(db.String(20))
    sale_date = db.Column(db.String(20))
    advance_amount = db.Column(db.String(40))
    balance_amount = db.Column(db.String(40))
    payment_mode = db.Column(db.String(30))
    sale_bill_number = db.Column(db.String(60))
    signature_file = db.Column(db.String(255))
    photo_file = db.Column(db.String(255))
    rc_file = db.Column(db.String(255))
    aadhaar_file = db.Column(db.String(255))
    receipt_file = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def save_upload(field):
    f = request.files.get(field)
    if not f or not f.filename:
        return None
    ext = f.filename.rsplit(".", 1)[-1].lower() if "." in f.filename else ""
    allowed = FILE_FIELDS[field][1]
    if ext not in allowed:
        raise ValueError(f"Invalid file type for {field}.")
    safe = secure_filename(f.filename)
    name = f"{secrets.token_hex(12)}_{safe}"
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    f.save(os.path.join(app.config["UPLOAD_FOLDER"], name))
    return name

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = os.environ.get("SHACARS_USERNAME", "owner")
        password_hash = os.environ.get("SHACARS_PASSWORD_HASH")
        password_ok = check_password_hash(password_hash, request.form["password"]) if password_hash else request.form["password"] == "ChangeMe123!"
        if request.form["username"] == username and password_ok:
            session["logged_in"] = True
            session.permanent = True
            return redirect(url_for("dashboard"))
        flash("Login details are incorrect.", "error")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
@login_required
def dashboard():
    vehicles = Vehicle.query.order_by(Vehicle.created_at.desc()).all()
    return render_template("dashboard.html", vehicles=vehicles, total=len(vehicles))

@app.route("/vehicle/add", methods=["GET", "POST"])
@login_required
def add_vehicle():
    if request.method == "POST":
        reg = request.form.get("registration", "").strip().upper()
        if not reg:
            flash("Registration number is required.", "error")
            return redirect(url_for("add_vehicle"))
        if Vehicle.query.filter_by(registration=reg).first():
            flash("This registration number already exists.", "error")
            return redirect(url_for("add_vehicle"))
        v = Vehicle(
            registration=reg, make=request.form.get("make","").strip(),
            model=request.form.get("model","").strip(), year=request.form.get("year"),
            color=request.form.get("color"), fuel=request.form.get("fuel"),
            notes=request.form.get("notes"), seller_name=request.form.get("seller_name"),
            seller_phone=request.form.get("seller_phone"), buyer_name=request.form.get("buyer_name"),
            buyer_phone=request.form.get("buyer_phone"), sale_price=request.form.get("sale_price"),
            buyer_alt_phone=request.form.get("buyer_alt_phone"), buyer_address=request.form.get("buyer_address"),
            buyer_aadhaar_masked=request.form.get("buyer_aadhaar_masked"), sale_date=request.form.get("sale_date"),
            advance_amount=request.form.get("advance_amount"), balance_amount=request.form.get("balance_amount"),
            payment_mode=request.form.get("payment_mode"), sale_bill_number=request.form.get("sale_bill_number")
        )
        try:
            for field, (attr, _) in FILE_FIELDS.items():
                setattr(v, attr, save_upload(field))
        except ValueError as e:
            flash(str(e), "error")
            return redirect(url_for("add_vehicle"))
        db.session.add(v)
        db.session.commit()
        flash("Vehicle record saved.", "success")
        return redirect(url_for("dashboard"))
    return render_template("vehicle_form.html", vehicle=None)

@app.route("/vehicle/<int:vehicle_id>")
@login_required
def vehicle_detail(vehicle_id):
    v = Vehicle.query.get_or_404(vehicle_id)
    return render_template("vehicle_detail.html", v=v)

@app.route("/vehicle/<int:vehicle_id>/edit", methods=["GET", "POST"])
@login_required
def edit_vehicle(vehicle_id):
    v = Vehicle.query.get_or_404(vehicle_id)
    if request.method == "POST":
        reg = request.form.get("registration", "").strip().upper()
        duplicate = Vehicle.query.filter(Vehicle.registration == reg, Vehicle.id != v.id).first()
        if duplicate:
            flash("Registration number already belongs to another record.", "error")
            return redirect(url_for("edit_vehicle", vehicle_id=v.id))
        for field in ["registration","make","model","year","color","fuel","notes","seller_name","seller_phone","buyer_name","buyer_phone","sale_price","buyer_alt_phone","buyer_address","buyer_aadhaar_masked","sale_date","advance_amount","balance_amount","payment_mode","sale_bill_number"]:
            setattr(v, field, request.form.get(field, "").strip())
        v.registration = reg
        try:
            for field, (attr, _) in FILE_FIELDS.items():
                new_file = save_upload(field)
                if new_file:
                    old = getattr(v, attr)
                    setattr(v, attr, new_file)
                    if old:
                        try: os.remove(os.path.join(UPLOAD_DIR, old))
                        except OSError: pass
        except ValueError as e:
            flash(str(e), "error")
            return redirect(url_for("edit_vehicle", vehicle_id=v.id))
        db.session.commit()
        flash("Vehicle record updated.", "success")
        return redirect(url_for("vehicle_detail", vehicle_id=v.id))
    return render_template("vehicle_form.html", vehicle=v)

@app.route("/vehicle/<int:vehicle_id>/delete", methods=["POST"])
@login_required
def delete_vehicle(vehicle_id):
    v = Vehicle.query.get_or_404(vehicle_id)
    for attr, _ in FILE_FIELDS.values():
        filename = getattr(v, attr)
        if filename:
            try: os.remove(os.path.join(UPLOAD_DIR, filename))
            except OSError: pass
    db.session.delete(v)
    db.session.commit()
    flash("Vehicle record deleted.", "success")
    return redirect(url_for("dashboard"))

@app.route("/files/<path:filename>")
@login_required
def private_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename, as_attachment=False)

with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
