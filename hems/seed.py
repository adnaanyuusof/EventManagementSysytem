import sqlite3
import os
from werkzeug.security import generate_password_hash

DB_PATH = os.path.join(os.path.dirname(__file__), "hems.db")
SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schema.sql")

# Permissions are module.action pairs. Modules map directly to the spec's
# module list so RBAC can be extended later without restructuring this table.
MODULES = [
    "admin", "accounting", "construction", "hr", "customer", "warehouse",
    "construction_store", "fuel", "spare_parts", "production", "welding",
    "fleet", "reporting", "communication",
]
ACTIONS = ["view", "create", "edit", "delete", "approve"]

# Roles exactly as listed in the spec, plus a default permission set per role.
# Real permission sets must be refined with HAMCO's ops team -- this is a
# reasonable starting mapping, not a final authority decision.
ROLE_PERMISSIONS = {
    "Admin": "ALL",
    "Finance Office": ["accounting"],
    "Engineers Manager": ["construction"],
    "Site Engineers": ["construction"],
    "Sales": ["customer", "reporting"],
    "Construction Store Manager": ["construction_store", "warehouse"],
    "Warehouse Manager": ["warehouse"],
    "Fuel Manager": ["fuel"],
    "Spare Parts Manager": ["spare_parts"],
    "HR Manager": ["hr"],
    "Production Manager": ["production", "welding"],
    "Fleet Manager": ["fleet"],
}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn



def seed_warehouse(conn):
    """Seed demo warehouse data so the module is usable immediately."""
    # Warehouses
    hq_branch = conn.execute("SELECT id FROM branches WHERE name='Head Office'").fetchone()
    hq_bid = hq_branch["id"] if hq_branch else 1
    for wh_name, loc in [
        ("Main Warehouse", "Head Office — Ground Floor"),
        ("Construction Store", "Site B — Hargeisa"),
    ]:
        conn.execute(
            "INSERT OR IGNORE INTO warehouses (name, branch_id, location) VALUES (?,?,?)",
            (wh_name, hq_bid, loc),
        )

    # Categories
    for cat in ["Building Materials", "Electrical", "Mechanical Parts", "Consumables", "Fuel & Lubricants"]:
        conn.execute("INSERT OR IGNORE INTO product_categories (name) VALUES (?)", (cat,))

    cat_bm = conn.execute("SELECT id FROM product_categories WHERE name='Building Materials'").fetchone()["id"]
    cat_el = conn.execute("SELECT id FROM product_categories WHERE name='Electrical'").fetchone()["id"]
    cat_mp = conn.execute("SELECT id FROM product_categories WHERE name='Mechanical Parts'").fetchone()["id"]

    wh1 = conn.execute("SELECT id FROM warehouses WHERE name='Main Warehouse'").fetchone()["id"]
    wh2 = conn.execute("SELECT id FROM warehouses WHERE name='Construction Store'").fetchone()["id"]

    # Demo products
    products = [
        ("CEM-50KG", "6001234500001", "Cement 50kg Bag",       cat_bm, "bag",  50, 200, 8.50),
        ("ROD-12MM", "6001234500002", "Steel Rod 12mm x 12m",  cat_bm, "pcs",  20, 150, 22.00),
        ("CBL-2.5",  "6001234500003", "Cable 2.5mm² (per m)",  cat_el, "m",    100, 500, 1.20),
        ("OIL-ENG",  "6001234500004", "Engine Oil 4L",         cat_mp, "litre",10, 80,  15.00),
        ("BOLT-M12", "6001234500005", "Bolt M12×50",           cat_mp, "pcs",  200, 1000, 0.15),
    ]
    for sku, barcode, name, cat, unit, reorder, qty, buy_price in products:
        if not conn.execute("SELECT id FROM products WHERE sku=?", (sku,)).fetchone():
            conn.execute(
                "INSERT INTO products (sku, barcode, name, category_id, unit, reorder_level, buy_price) VALUES (?,?,?,?,?,?,?)",
                (sku, barcode, name, cat, unit, reorder, buy_price)
            )
        pid = conn.execute("SELECT id FROM products WHERE sku=?", (sku,)).fetchone()["id"]
        conn.execute(
            "INSERT OR IGNORE INTO stock (product_id, warehouse_id, qty) VALUES (?,?,?)",
            (pid, wh1, qty)
        )
        conn.execute(
            "INSERT OR IGNORE INTO stock (product_id, warehouse_id, qty) VALUES (?,?,?)",
            (pid, wh2, qty // 3)
        )
        # Add a demo batch for each product in wh1
        conn.execute(
            """INSERT OR IGNORE INTO batches
               (product_id, warehouse_id, batch_number, expiry_date, qty, received_date)
               VALUES (?,?,?,?,?,?)""",
            (pid, wh1, f"BATCH-2026-{sku}", "2027-12-31", qty, "2026-01-15")
        )
    conn.commit()
    print("Warehouse data seeded.")

def seed_hr(conn):
    """Seed demo HR data."""
    # Leave types
    leave_types = [
        ("Annual Leave",    21, 1),
        ("Sick Leave",      10, 1),
        ("Maternity Leave", 90, 1),
        ("Emergency Leave",  3, 1),
        ("Unpaid Leave",     0, 0),
    ]
    for name, days, paid in leave_types:
        conn.execute(
            "INSERT OR IGNORE INTO leave_types (name, days_per_year, is_paid) VALUES (?,?,?)",
            (name, days, paid)
        )

    hq = conn.execute("SELECT id FROM branches WHERE name='Head Office'").fetchone()
    hq_id = hq["id"] if hq else 1

    # Demo employees
    demo_employees = [
        ("EMP-001", "Ahmed Hassan Ali",    "male",   "Engineering",  "Site Engineer",     "2022-03-01", 1200, 300, 100, 0),
        ("EMP-002", "Faadumo Abdi Omar",   "female", "Finance",      "Finance Officer",   "2021-07-15", 1500, 400, 100, 0),
        ("EMP-003", "Mohamed Abdi Warsame","male",   "Operations",   "Warehouse Manager", "2020-01-10", 1000, 200,  80, 0),
        ("EMP-004", "Hodan Isse Farah",    "female", "HR",           "HR Manager",        "2023-05-20", 1400, 350, 100, 0),
        ("EMP-005", "Omar Jama Hassan",    "male",   "Fleet",        "Fleet Manager",     "2019-11-01", 1100, 250,  80, 0),
    ]
    for num, name, gender, dept, title, joined, basic, housing, transport, other in demo_employees:
        if not conn.execute("SELECT id FROM employees WHERE employee_number=?", (num,)).fetchone():
            conn.execute(
                """INSERT INTO employees
                   (employee_number, full_name, gender, department, job_title, branch_id,
                    date_joined, status, basic_salary, housing_allowance, transport_allowance, other_allowance)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (num, name, gender, dept, title, hq_id,
                 joined, "active", basic, housing, transport, other)
            )

    # Seed leave balances for current year
    import time
    year = int(time.strftime("%Y"))
    lt_annual = conn.execute("SELECT id FROM leave_types WHERE name='Annual Leave'").fetchone()["id"]
    lt_sick   = conn.execute("SELECT id FROM leave_types WHERE name='Sick Leave'").fetchone()["id"]
    for emp in conn.execute("SELECT id FROM employees").fetchall():
        for lt, alloc in [(lt_annual, 21), (lt_sick, 10)]:
            conn.execute(
                "INSERT OR IGNORE INTO leave_balances (employee_id, leave_type_id, year, allocated, used) VALUES (?,?,?,?,0)",
                (emp["id"], lt, year, alloc)
            )

    # Demo recruitment job
    if not conn.execute("SELECT id FROM recruitment_jobs LIMIT 1").fetchone():
        conn.execute(
            """INSERT INTO recruitment_jobs (title, department, branch_id, description, vacancies, status, deadline)
               VALUES (?,?,?,?,?,?,?)""",
            ("Civil Engineer", "Engineering", hq_id,
             "Looking for an experienced civil engineer for construction projects.",
             2, "open", "2026-08-31")
        )
        job_id = conn.execute("SELECT id FROM recruitment_jobs LIMIT 1").fetchone()["id"]
        conn.execute(
            """INSERT INTO recruitment_applicants (job_id, full_name, email, phone, experience_years, status)
               VALUES (?,?,?,?,?,?)""",
            (job_id, "Abdi Weli Hersi", "abdi@example.com", "0635511111", 5, "shortlisted")
        )

    # Demo training program
    if not conn.execute("SELECT id FROM training_programs LIMIT 1").fetchone():
        conn.execute(
            """INSERT INTO training_programs (title, description, trainer, start_date, end_date, location, max_participants, status)
               VALUES (?,?,?,?,?,?,?,?)""",
            ("Construction Safety", "Site safety and PPE training", "Safety Consultant",
             "2026-07-15", "2026-07-16", "Head Office Training Room", 20, "upcoming")
        )

    conn.commit()
    print("HR data seeded.")


def seed_spare_parts(conn):
    """Seed demo spare parts data."""
    # Demo products
    products = [
        ("SP-001", "6011111100001", "Engine Oil Filter",        "Engine",   "pcs",  2.50,  5.00,  50, 10),
        ("SP-002", "6011111100002", "Air Filter",               "Engine",   "pcs",  3.00,  6.50,  30,  5),
        ("SP-003", "6011111100003", "Brake Pads (Front Set)",   "Brakes",   "set",  8.00, 18.00,  20,  5),
        ("SP-004", "6011111100004", "Spark Plug NGK",           "Ignition", "pcs",  1.50,  3.50, 100, 20),
        ("SP-005", "6011111100005", "Engine Oil 5W-30 4L",      "Engine",   "can",  9.00, 15.00,  40,  8),
        ("SP-006", "6011111100006", "Timing Belt",              "Engine",   "pcs", 12.00, 25.00,  15,  3),
        ("SP-007", "6011111100007", "Battery 12V 60Ah",         "Electrical","pcs",30.00, 55.00,  10,  2),
        ("SP-008", "6011111100008", "Wiper Blade 24\"",         "Body",     "pcs",  2.00,  4.50,  25,  5),
    ]
    for sku,bc,name,cat,unit,buy,sell,qty,reorder in products:
        if not conn.execute("SELECT id FROM sp_products WHERE sku=?", (sku,)).fetchone():
            conn.execute(
                "INSERT INTO sp_products (sku,barcode,name,category,unit,buy_price,sell_price,stock_qty,reorder_level) VALUES (?,?,?,?,?,?,?,?,?)",
                (sku,bc,name,cat,unit,buy,sell,qty,reorder)
            )

    # Demo customers
    customers = [
        ("CUST-001", "Ahmed Spare Parts",  "0635511001", "account",   500),
        ("CUST-002", "Mohamed Garage",     "0635511002", "account",  1000),
        ("CUST-003", "Hassan Fuel Station","0635511003", "fuel_shop", 2000),
        ("CUST-004", "Walk-in Customer",   "",           "walk_in",     0),
    ]
    for ref,name,phone,ctype,limit in customers:
        if not conn.execute("SELECT id FROM sp_customers WHERE ref=?", (ref,)).fetchone():
            conn.execute(
                "INSERT INTO sp_customers (ref,name,phone,customer_type,credit_limit) VALUES (?,?,?,?,?)",
                (ref,name,phone,ctype,limit)
            )

    # Demo loan for fuel shop
    cust3 = conn.execute("SELECT id FROM sp_customers WHERE ref='CUST-003'").fetchone()
    if cust3 and not conn.execute("SELECT id FROM sp_loans WHERE ref_number='LOAN-2026-001'").fetchone():
        conn.execute(
            "INSERT INTO sp_loans (ref_number,customer_id,loan_type,principal,interest_rate,start_date,due_date,status,notes) VALUES (?,?,?,?,?,?,?,?,?)",
            ("LOAN-2026-001", cust3["id"], "fuel", 2000.00, 0, "2026-01-01", "2026-12-31", "active", "Fuel advance for Hassan Fuel Station")
        )
        conn.execute(
            "INSERT INTO sp_loan_payments (loan_id,payment_date,amount,notes) VALUES (?,?,?,?)",
            (conn.execute("SELECT id FROM sp_loans WHERE ref_number='LOAN-2026-001'").fetchone()["id"],
             "2026-03-01", 500.00, "Partial payment March")
        )
        conn.execute("UPDATE sp_loans SET total_paid=500 WHERE ref_number='LOAN-2026-001'")

    conn.commit()
    print("Spare parts data seeded.")



def seed_fuel(conn):
    hq = conn.execute("SELECT id FROM branches WHERE name='Head Office'").fetchone()
    hq_id = hq["id"] if hq else 1
    for num, ftype in [("PUMP-01","diesel"),("PUMP-02","petrol"),("PUMP-03","diesel")]:
        conn.execute("INSERT OR IGNORE INTO fuel_pumps (pump_number, fuel_type, branch_id) VALUES (?,?,?)", (num, ftype, hq_id))
    for ftype, price in [("diesel",0.85),("petrol",0.95),("kerosene",0.75)]:
        conn.execute("INSERT OR IGNORE INTO fuel_prices (fuel_type, price_per_litre, effective_from) VALUES (?,?,?)", (ftype, price, "2026-01-01"))
    for ref, name, plate, limit in [("FC-001","Ahmed Transport","SL-1111-T",2000),("FC-002","Hassan Buses","SL-2222-B",5000)]:
        conn.execute("INSERT OR IGNORE INTO fuel_customers (ref, name, vehicle_plate, credit_limit) VALUES (?,?,?,?)", (ref, name, plate, limit))
    conn.commit()
    print("Fuel data seeded.")


def seed_crm(conn):
    for ref, name, company, phone, ctype in [
        ("CRM-001","Ahmed Al-Hassan","HAMCO Group","0635511100","company"),
        ("CRM-002","Fadumo Omar","—","0635511200","individual"),
        ("CRM-003","Somali Government","Ministry of Works","0635511300","government"),
    ]:
        conn.execute("INSERT OR IGNORE INTO customers (ref, name, company, phone, customer_type) VALUES (?,?,?,?,?)", (ref, name, company, phone, ctype))
    conn.commit()
    print("CRM data seeded.")


def seed_accounting(conn):
    accounts = [
        ("1000","Assets","asset",None),
        ("1100","Cash & Bank","asset","1000"),
        ("1101","Cash on Hand","asset","1100"),
        ("1102","Bank Account","asset","1100"),
        ("1200","Accounts Receivable","asset","1000"),
        ("1300","Inventory","asset","1000"),
        ("1400","Fixed Assets","asset","1000"),
        ("2000","Liabilities","liability",None),
        ("2100","Accounts Payable","liability","2000"),
        ("2200","Loans Payable","liability","2000"),
        ("2300","Payroll Payable","liability","2000"),
        ("3000","Equity","equity",None),
        ("3100","Owner's Capital","equity","3000"),
        ("3200","Retained Earnings","equity","3000"),
        ("4000","Revenue","revenue",None),
        ("4100","Sales Revenue","revenue","4000"),
        ("4200","Fuel Revenue","revenue","4000"),
        ("4300","Construction Revenue","revenue","4000"),
        ("5000","Expenses","expense",None),
        ("5100","Salaries Expense","expense","5000"),
        ("5200","Fuel Expense","expense","5000"),
        ("5300","Maintenance Expense","expense","5000"),
        ("5400","Office Expense","expense","5000"),
        ("5500","Cost of Goods Sold","expense","5000"),
    ]
    code_to_id = {}
    for code, name, atype, parent_code in accounts:
        parent_id = code_to_id.get(parent_code)
        if not conn.execute("SELECT id FROM chart_of_accounts WHERE code=?", (code,)).fetchone():
            cur = conn.execute(
                "INSERT INTO chart_of_accounts (code, name, account_type, parent_id) VALUES (?,?,?,?)",
                (code, name, atype, parent_id)
            )
            code_to_id[code] = cur.lastrowid
        else:
            row = conn.execute("SELECT id FROM chart_of_accounts WHERE code=?", (code,)).fetchone()
            code_to_id[code] = row["id"]
    conn.commit()
    print("Accounting data seeded.")



def seed_finance_construction(conn):
    hq = conn.execute("SELECT id FROM branches WHERE name='Head Office'").fetchone()
    hq_id = hq["id"] if hq else 1

    # Add fuel shop flag migration
    try:
        conn.execute("ALTER TABLE sp_products ADD COLUMN available_in_fuel_shop INTEGER DEFAULT 0")
    except Exception:
        pass
    # Mark filters and relevant parts as available in fuel shop
    conn.execute("UPDATE sp_products SET available_in_fuel_shop=1 WHERE category IN ('Engine','Electrical') OR name LIKE '%Filter%' OR name LIKE '%Oil%'")

    # Banks
    for name, swift in [("Dahabshiil Bank","DHSLSO22"),("Premier Bank","PRMRSO22"),("Amal Bank","AMLBSO22")]:
        conn.execute("INSERT OR IGNORE INTO banks (name, swift_code) VALUES (?,?)", (name, swift))

    bank1 = conn.execute("SELECT id FROM banks LIMIT 1").fetchone()["id"]

    # Bank accounts
    if not conn.execute("SELECT id FROM bank_accounts LIMIT 1").fetchone():
        conn.execute(
            "INSERT INTO bank_accounts (account_name,account_number,bank_id,currency,opening_balance,current_balance,branch_id) VALUES (?,?,?,?,?,?,?)",
            ("HAMCO Main Account","10001234567",bank1,"USD",50000,50000,hq_id)
        )
        conn.execute(
            "INSERT INTO bank_accounts (account_name,account_number,bank_id,currency,opening_balance,current_balance,branch_id) VALUES (?,?,?,?,?,?,?)",
            ("HAMCO Payroll Account","10001234568",bank1,"USD",20000,20000,hq_id)
        )

    # Payment methods
    for name, mtype in [("Cash","cash"),("Bank Transfer","bank"),("Cheque","cheque"),("EVC Plus","mobile_money"),("Zaad","mobile_money")]:
        conn.execute("INSERT OR IGNORE INTO payment_methods (name, method_type) VALUES (?,?)", (name, mtype))

    # Construction project
    pm = conn.execute("SELECT id FROM employees LIMIT 1").fetchone()
    pm_id = pm["id"] if pm else None
    if not conn.execute("SELECT id FROM construction_projects LIMIT 1").fetchone():
        conn.execute(
            """INSERT INTO construction_projects
               (project_code,name,client,location,branch_id,start_date,end_date,contract_value,budget,status,progress_pct,project_manager)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("PROJ-2026-001","Hargeisa Residential Complex","Ministry of Housing","Hargeisa, Zone 5",
             hq_id,"2026-01-01","2026-12-31",850000,780000,"active",35,pm_id)
        )
        proj_id = conn.execute("SELECT id FROM construction_projects LIMIT 1").fetchone()["id"]
        boq_items = [
            ("1","Excavation & Earthworks","m3",500,12,"civil"),
            ("2","Foundation Concrete","m3",200,85,"civil"),
            ("3","Block Masonry Walls","m2",1200,18,"civil"),
            ("4","Roof Structure","m2",400,45,"civil"),
            ("5","Electrical Installation","lot",1,15000,"electrical"),
            ("6","Plumbing & Sanitary","lot",1,12000,"mechanical"),
        ]
        for item_no,desc,unit,qty,rate,cat in boq_items:
            conn.execute(
                "INSERT INTO construction_boq (project_id,item_no,description,unit,quantity,unit_rate,total_amount,category) VALUES (?,?,?,?,?,?,?,?)",
                (proj_id,item_no,desc,unit,qty,rate,qty*rate,cat)
            )

        # Contractor
        conn.execute(
            "INSERT OR IGNORE INTO construction_contractors (name,specialty,phone,rating) VALUES (?,?,?,?)",
            ("Ahmed Construction Co.","Civil Works","0635512000",4)
        )

    # Production order demo
    if not conn.execute("SELECT id FROM production_orders LIMIT 1").fetchone():
        conn.execute(
            "INSERT INTO production_orders (ref_number,product_name,product_type,quantity,client,order_date,due_date,status,unit_cost,total_cost) VALUES (?,?,?,?,?,?,?,?,?,?)",
            ("PROD-2026-001","Aluminum Window 1.2x1.5m","window",20,"Ahmed Residence","2026-06-15","2026-07-15","in_production",85,1700)
        )

    # Welding work order demo
    if not conn.execute("SELECT id FROM welding_work_orders LIMIT 1").fetchone():
        conn.execute(
            "INSERT INTO welding_work_orders (ref_number,client,description,work_type,order_date,due_date,status,estimated_hours,labour_cost,material_cost,total_cost) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("WO-2026-001","HAMCO Site B","Steel gate fabrication 3x2m","ornamental","2026-06-20","2026-07-05","in_progress",16,320,180,500)
        )

    conn.commit()
    print("Finance, Construction, Production, Welding data seeded.")



def seed_new_roles_and_tokens(conn):
    """Add new roles: Fuel Assistant, Spare Parts Assistant. Migrate transfer approvals."""
    # Add approved_by / denied_by to stock_transfers via migration
    for col in ["approved_by INTEGER", "denied_by INTEGER", "deny_reason TEXT"]:
        try:
            conn.execute(f"ALTER TABLE stock_transfers ADD COLUMN {col}")
        except Exception:
            pass

    # Change pending transfers to use new workflow status
    # existing 'completed' transfers keep their status; new ones start as 'pending'

    # Migrate QR token table (already in schema via CREATE IF NOT EXISTS)
    
    # Generate attendance tokens for existing employees
    import secrets
    for emp in conn.execute("SELECT id FROM employees").fetchall():
        existing = conn.execute("SELECT id FROM employee_attendance_tokens WHERE employee_id=?", (emp["id"],)).fetchone()
        if not existing:
            token = f"EMP{emp['id']:04d}-{secrets.token_hex(4).upper()}"
            conn.execute(
                "INSERT OR IGNORE INTO employee_attendance_tokens (employee_id, token) VALUES (?,?)",
                (emp["id"], token)
            )

    # New roles
    new_roles = {
        "Fuel Assistant":       ["fuel"],              # CAN: view + create. CANNOT: approve (price changes)
        "Spare Parts Assistant":["spare_parts"],        # CAN: view + create
        "Site Engineer":        ["construction"],       # CAN: view + create (site activities, material requests)
    }
    for role_name, modules in new_roles.items():
        conn.execute("INSERT OR IGNORE INTO roles (name, is_system_role) VALUES (?,1)", (role_name,))
        role_id = conn.execute("SELECT id FROM roles WHERE name=?", (role_name,)).fetchone()["id"]
        # Grant view+create only (NOT edit/delete/approve)
        for module in modules:
            for action in ["view", "create"]:
                perm = conn.execute("SELECT id FROM permissions WHERE code=?", (f"{module}.{action}",)).fetchone()
                if perm:
                    conn.execute("INSERT OR IGNORE INTO role_permissions (role_id, permission_id) VALUES (?,?)", (role_id, perm["id"]))

    # Seed a demo site inspection
    proj = conn.execute("SELECT id FROM construction_projects LIMIT 1").fetchone()
    emp  = conn.execute("SELECT id FROM employees LIMIT 1").fetchone()
    if proj and emp:
        import time
        ref = f"INS-2026-{int(time.time()*1000)%9999:04d}"
        if not conn.execute("SELECT id FROM site_inspections LIMIT 1").fetchone():
            conn.execute(
                "INSERT INTO site_inspections (ref_number,project_id,site_name,inspection_date,inspector_id,inspection_type,findings,status) VALUES (?,?,?,?,?,?,?,?)",
                (ref, proj["id"], "Hargeisa Residential Complex - Zone A", "2026-06-28",
                 emp["id"], "structural", "Foundation concrete at grade level. Some minor surface cracks noted on north wall. Rebar exposure on column C4.", "action_required")
            )

    conn.commit()
    print("New roles, tokens, and site engineering data seeded.")

def init_db(reset=False):
    if reset and os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = get_db()
    with open(SCHEMA_PATH) as f:
        conn.executescript(f.read())

    # Safe migration: add buy_price column if it doesn't exist (for existing databases)
    try:
        conn.execute("ALTER TABLE products ADD COLUMN buy_price REAL DEFAULT 0")
        conn.commit()
    except Exception:
        pass  # Column already exists

    # Company settings row (singleton)
    conn.execute(
        "INSERT OR IGNORE INTO company_settings (id, company_name) VALUES (1, 'HAMCO')"
    )

    # Branches — 4 branches as requested
    for name, location in [
        ("Head Office",       "Hargeisa, Somaliland"),
        ("Hargeisa Branch",   "Hargeisa, Somaliland"),
        ("Berbera Branch",    "Berbera, Somaliland"),
        ("Borama Branch",     "Borama, Somaliland"),
    ]:
        conn.execute("INSERT OR IGNORE INTO branches (name, location) VALUES (?,?)", (name, location))

    # Departments
    for name in MODULES:
        conn.execute("INSERT OR IGNORE INTO departments (name) VALUES (?)", (name,))

    # Permissions: module.action
    for module in MODULES:
        for action in ACTIONS:
            code = f"{module}.{action}"
            conn.execute(
                "INSERT OR IGNORE INTO permissions (code, module, description) VALUES (?, ?, ?)",
                (code, module, f"{action.capitalize()} access to {module}"),
            )

    # Roles + role_permissions
    for role_name, modules in ROLE_PERMISSIONS.items():
        conn.execute(
            "INSERT OR IGNORE INTO roles (name, is_system_role) VALUES (?, 1)",
            (role_name,),
        )
        role_id = conn.execute(
            "SELECT id FROM roles WHERE name = ?", (role_name,)
        ).fetchone()["id"]

        if modules == "ALL":
            perm_ids = [r["id"] for r in conn.execute("SELECT id FROM permissions")]
        else:
            placeholders = ",".join("?" * len(modules))
            perm_ids = [
                r["id"]
                for r in conn.execute(
                    f"SELECT id FROM permissions WHERE module IN ({placeholders})",
                    modules,
                )
            ]
        for pid in perm_ids:
            conn.execute(
                "INSERT OR IGNORE INTO role_permissions (role_id, permission_id) VALUES (?, ?)",
                (role_id, pid),
            )

    # Default admin user (CHANGE PASSWORD ON FIRST LOGIN)
    existing = conn.execute(
        "SELECT id FROM users WHERE email = ?", ("admin@hamco.local",)
    ).fetchone()
    if not existing:
        hq_branch_id = conn.execute(
            "SELECT id FROM branches WHERE name = 'Head Office'"
        ).fetchone()["id"]
        conn.execute(
            """INSERT INTO users (full_name, email, password_hash, branch_id, is_active)
               VALUES (?, ?, ?, ?, 1)""",
            ("System Administrator", "admin@hamco.local",
             generate_password_hash("ChangeMe123!"), hq_branch_id),
        )
        admin_user_id = conn.execute(
            "SELECT id FROM users WHERE email = 'admin@hamco.local'"
        ).fetchone()["id"]
        admin_role_id = conn.execute(
            "SELECT id FROM roles WHERE name = 'Admin'"
        ).fetchone()["id"]
        conn.execute(
            "INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)",
            (admin_user_id, admin_role_id),
        )

    # Demo fleet data so the module isn't empty on first run
    hq_branch_id = conn.execute("SELECT id FROM branches WHERE name = 'Head Office'").fetchone()["id"]
    if not conn.execute("SELECT id FROM drivers LIMIT 1").fetchone():
        conn.execute(
            "INSERT INTO drivers (full_name, license_number, phone, branch_id) VALUES (?,?,?,?)",
            ("Ahmed Yusuf", "DL-10234", "0635512345", hq_branch_id),
        )
        conn.execute(
            "INSERT INTO drivers (full_name, license_number, phone, branch_id) VALUES (?,?,?,?)",
            ("Mohamed Said", "DL-10987", "0635598765", hq_branch_id),
        )
    if not conn.execute("SELECT id FROM vehicles LIMIT 1").fetchone():
        driver1_id = conn.execute("SELECT id FROM drivers WHERE full_name='Ahmed Yusuf'").fetchone()["id"]
        conn.execute(
            """INSERT INTO vehicles (asset_code, plate_number, type, make, model, year,
               branch_id, assigned_driver_id, odometer_km, purchase_cost, purchase_date)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            ("HAM-TRK-001", "SL-1234-A", "Truck", "Isuzu", "FRR", 2019,
             hq_branch_id, driver1_id, 84200, 38000, "2019-03-12"),
        )
        conn.execute(
            """INSERT INTO vehicles (asset_code, plate_number, type, make, model, year,
               branch_id, odometer_km, purchase_cost, purchase_date)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            ("HAM-EXC-002", None, "Excavator", "Komatsu", "PC200", 2017,
             hq_branch_id, 9100, 95000, "2017-06-01"),
        )

    conn.commit()
    seed_warehouse(conn)
    seed_hr(conn)
    seed_spare_parts(conn)
    seed_fuel(conn)
    seed_finance_construction(conn)
    seed_new_roles_and_tokens(conn)
    seed_crm(conn)
    seed_accounting(conn)
    conn.close()
    print(f"Database initialized at {DB_PATH}")
    print("Default admin login: admin@hamco.local / ChangeMe123!  (CHANGE IMMEDIATELY)")






if __name__ == "__main__":
    init_db(reset=True)
