-- HEMS Foundation Module Schema
-- Covers: Users, Roles, Permissions, RBAC, Branches, Departments, Company Settings, Audit/Login log

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS company_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    company_name TEXT NOT NULL DEFAULT 'HAMCO',
    registration_number TEXT,
    tax_number TEXT,
    logo_path TEXT,
    address TEXT,
    report_header TEXT,
    report_footer TEXT,
    primary_email TEXT,
    primary_contact TEXT,
    smtp_host TEXT,
    smtp_port INTEGER DEFAULT 587,
    smtp_user TEXT,
    smtp_pass TEXT,
    smtp_from TEXT,
    updated_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS branches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    location TEXT,
    is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS departments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS permissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL UNIQUE,       -- e.g. 'accounting.view', 'inventory.edit'
    module TEXT NOT NULL,            -- e.g. 'accounting'
    description TEXT
);

CREATE TABLE IF NOT EXISTS roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    is_system_role INTEGER NOT NULL DEFAULT 0  -- 1 = seeded role from spec, cannot be deleted
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    branch_id INTEGER REFERENCES branches(id),
    department_id INTEGER REFERENCES departments(id),
    is_active INTEGER NOT NULL DEFAULT 1,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

-- Many-to-many: a user can hold multiple roles (spec requirement)
CREATE TABLE IF NOT EXISTS user_roles (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

-- Branch-level restriction: which branches a user is allowed to operate in
-- beyond their "home" branch (spec requirement: "Branch restrictions")
CREATE TABLE IF NOT EXISTS user_branch_access (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    branch_id INTEGER NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, branch_id)
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT DEFAULT (datetime('now')),
    expires_at TEXT NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS login_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id),
    email_attempted TEXT,
    success INTEGER NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id),
    action TEXT NOT NULL,
    target_type TEXT,
    target_id INTEGER,
    details TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

-- ===================================================================
-- Vehicle & Machinery (Fleet) Module
-- Spec requirements: Activity Tracking, Maintenance, Driver Evaluation,
-- Expenses, Profitability
-- ===================================================================

CREATE TABLE IF NOT EXISTS drivers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    license_number TEXT,
    phone TEXT,
    branch_id INTEGER REFERENCES branches(id),
    is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS vehicles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_code TEXT NOT NULL UNIQUE,       -- internal fleet number, e.g. HAM-TRK-001
    plate_number TEXT,
    type TEXT NOT NULL,                     -- truck, excavator, pickup, generator, etc
    make TEXT,
    model TEXT,
    year INTEGER,
    branch_id INTEGER REFERENCES branches(id),
    assigned_driver_id INTEGER REFERENCES drivers(id),
    status TEXT NOT NULL DEFAULT 'active',  -- active, in_maintenance, retired
    odometer_km REAL DEFAULT 0,
    purchase_cost REAL,
    purchase_date TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

-- Activity tracking: trips / usage / fuel-relevant runs
CREATE TABLE IF NOT EXISTS vehicle_activities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vehicle_id INTEGER NOT NULL REFERENCES vehicles(id) ON DELETE CASCADE,
    driver_id INTEGER REFERENCES drivers(id),
    activity_date TEXT NOT NULL,
    activity_type TEXT NOT NULL,            -- trip, site_work, idle, standby
    description TEXT,
    start_odometer REAL,
    end_odometer REAL,
    distance_km REAL,
    hours_used REAL,
    revenue_generated REAL DEFAULT 0,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

-- Maintenance: scheduled and unscheduled
CREATE TABLE IF NOT EXISTS maintenance_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vehicle_id INTEGER NOT NULL REFERENCES vehicles(id) ON DELETE CASCADE,
    maintenance_type TEXT NOT NULL,         -- scheduled, repair, inspection
    description TEXT NOT NULL,
    service_date TEXT NOT NULL,
    odometer_km REAL,
    cost REAL NOT NULL DEFAULT 0,
    vendor TEXT,
    next_due_date TEXT,
    next_due_odometer REAL,
    status TEXT NOT NULL DEFAULT 'completed', -- scheduled, completed, overdue
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

-- Driver evaluation
CREATE TABLE IF NOT EXISTS driver_evaluations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    driver_id INTEGER NOT NULL REFERENCES drivers(id) ON DELETE CASCADE,
    vehicle_id INTEGER REFERENCES vehicles(id),
    evaluation_date TEXT NOT NULL,
    safety_score INTEGER CHECK (safety_score BETWEEN 1 AND 10),
    punctuality_score INTEGER CHECK (punctuality_score BETWEEN 1 AND 10),
    vehicle_care_score INTEGER CHECK (vehicle_care_score BETWEEN 1 AND 10),
    incident_reported INTEGER NOT NULL DEFAULT 0,
    incident_notes TEXT,
    notes TEXT,
    evaluated_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

-- Expenses: fuel, tires, insurance, registration, fines, etc (separate from maintenance)
CREATE TABLE IF NOT EXISTS vehicle_expenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vehicle_id INTEGER NOT NULL REFERENCES vehicles(id) ON DELETE CASCADE,
    expense_type TEXT NOT NULL,             -- fuel, insurance, registration, fine, tire, other
    amount REAL NOT NULL,
    expense_date TEXT NOT NULL,
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

-- Password reset tokens: 6-digit codes, expire 10 min after creation
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now'))
);

-- ===================================================================
-- WAREHOUSE MODULE
-- Spec: Receiving, Transfers, Inventory, Barcode, Stock Alerts, Batch Tracking
-- ===================================================================

CREATE TABLE IF NOT EXISTS product_categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sku TEXT NOT NULL UNIQUE,
    barcode TEXT,
    name TEXT NOT NULL,
    category_id INTEGER REFERENCES product_categories(id),
    unit TEXT NOT NULL DEFAULT 'pcs',
    description TEXT,
    buy_price REAL DEFAULT 0,              -- purchase/cost price per unit
    reorder_level REAL NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT DEFAULT (datetime('now'))
);

-- Warehouses (extend branches concept for physical storage locations)
CREATE TABLE IF NOT EXISTS warehouses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    branch_id INTEGER REFERENCES branches(id),
    location TEXT,
    is_active INTEGER NOT NULL DEFAULT 1
);

-- Current stock: one row per (product, warehouse)
-- Updated atomically on every receipt/transfer/adjustment
CREATE TABLE IF NOT EXISTS stock (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    warehouse_id INTEGER NOT NULL REFERENCES warehouses(id) ON DELETE CASCADE,
    qty REAL NOT NULL DEFAULT 0,
    UNIQUE(product_id, warehouse_id)
);

-- Batch tracking: a batch belongs to a product, tied to receipts
CREATE TABLE IF NOT EXISTS batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    warehouse_id INTEGER NOT NULL REFERENCES warehouses(id),
    batch_number TEXT NOT NULL,
    expiry_date TEXT,
    qty REAL NOT NULL DEFAULT 0,          -- remaining qty in this batch
    received_date TEXT,
    receipt_id INTEGER,                   -- link back to receipt
    UNIQUE(product_id, warehouse_id, batch_number)
);

-- Stock alerts: triggered when stock.qty <= products.reorder_level
CREATE TABLE IF NOT EXISTS stock_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    warehouse_id INTEGER NOT NULL REFERENCES warehouses(id) ON DELETE CASCADE,
    alert_type TEXT NOT NULL DEFAULT 'low_stock',  -- low_stock | out_of_stock | expiry_soon
    current_qty REAL,
    threshold REAL,
    resolved INTEGER NOT NULL DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now')),
    resolved_at TEXT
);

-- Receiving: purchase / inbound deliveries
CREATE TABLE IF NOT EXISTS stock_receipts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,     -- e.g. RCV-2026-001
    warehouse_id INTEGER NOT NULL REFERENCES warehouses(id),
    supplier TEXT,
    received_date TEXT NOT NULL,
    notes TEXT,
    status TEXT NOT NULL DEFAULT 'draft', -- draft | confirmed
    created_by INTEGER REFERENCES users(id),
    confirmed_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS stock_receipt_lines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    receipt_id INTEGER NOT NULL REFERENCES stock_receipts(id) ON DELETE CASCADE,
    product_id INTEGER NOT NULL REFERENCES products(id),
    batch_number TEXT,
    expiry_date TEXT,
    qty REAL NOT NULL,
    unit_cost REAL DEFAULT 0,
    notes TEXT
);

-- Transfers: stock movement between warehouses
CREATE TABLE IF NOT EXISTS stock_transfers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,     -- e.g. TRF-2026-001
    from_warehouse_id INTEGER NOT NULL REFERENCES warehouses(id),
    to_warehouse_id INTEGER NOT NULL REFERENCES warehouses(id),
    transfer_date TEXT NOT NULL,
    notes TEXT,
    status TEXT NOT NULL DEFAULT 'pending', -- pending | in_transit | completed | cancelled
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS stock_transfer_lines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    transfer_id INTEGER NOT NULL REFERENCES stock_transfers(id) ON DELETE CASCADE,
    product_id INTEGER NOT NULL REFERENCES products(id),
    batch_number TEXT,
    qty_requested REAL NOT NULL,
    qty_actual REAL,                    -- filled in when completed
    notes TEXT
);

-- ===================================================================
-- STAFF / HR MODULE
-- Spec: Employee Profiles, Attendance, Payroll, Leave, Recruitment,
--       Performance, Training, Contracts, Document Storage
-- ===================================================================

CREATE TABLE IF NOT EXISTS employees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_number TEXT NOT NULL UNIQUE,   -- EMP-001
    user_id INTEGER REFERENCES users(id),   -- linked system user (optional)
    full_name TEXT NOT NULL,
    gender TEXT,                            -- male / female
    date_of_birth TEXT,
    nationality TEXT,
    national_id TEXT,
    phone TEXT,
    email TEXT,
    address TEXT,
    emergency_contact_name TEXT,
    emergency_contact_phone TEXT,
    -- Job
    branch_id INTEGER REFERENCES branches(id),
    department TEXT,
    job_title TEXT NOT NULL,
    employment_type TEXT DEFAULT 'full_time', -- full_time | part_time | contract | temporary
    date_joined TEXT,
    date_ended TEXT,
    status TEXT NOT NULL DEFAULT 'active',    -- active | on_leave | terminated
    -- Salary components (stored as monthly amounts)
    basic_salary REAL DEFAULT 0,
    housing_allowance REAL DEFAULT 0,
    transport_allowance REAL DEFAULT 0,
    other_allowance REAL DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
    work_date TEXT NOT NULL,
    check_in TEXT,         -- HH:MM
    check_out TEXT,
    status TEXT NOT NULL DEFAULT 'present', -- present | absent | late | half_day | holiday
    hours_worked REAL,
    notes TEXT,
    recorded_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now')),
    UNIQUE(employee_id, work_date)
);

CREATE TABLE IF NOT EXISTS leave_types (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,   -- Annual, Sick, Maternity, Emergency, Unpaid
    days_per_year INTEGER DEFAULT 0,
    is_paid INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS leave_balances (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
    leave_type_id INTEGER NOT NULL REFERENCES leave_types(id),
    year INTEGER NOT NULL,
    allocated INTEGER NOT NULL DEFAULT 0,
    used REAL NOT NULL DEFAULT 0,
    UNIQUE(employee_id, leave_type_id, year)
);

CREATE TABLE IF NOT EXISTS leave_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
    leave_type_id INTEGER NOT NULL REFERENCES leave_types(id),
    start_date TEXT NOT NULL,
    end_date TEXT NOT NULL,
    days REAL NOT NULL,
    reason TEXT,
    status TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | rejected
    reviewed_by INTEGER REFERENCES users(id),
    reviewed_at TEXT,
    review_notes TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS payroll_periods (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    period_label TEXT NOT NULL UNIQUE,   -- 2026-06
    month INTEGER NOT NULL,
    year INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft', -- draft | processed | paid
    processed_at TEXT,
    processed_by INTEGER REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS payroll_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    period_id INTEGER NOT NULL REFERENCES payroll_periods(id) ON DELETE CASCADE,
    employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
    basic_salary REAL DEFAULT 0,
    housing_allowance REAL DEFAULT 0,
    transport_allowance REAL DEFAULT 0,
    other_allowance REAL DEFAULT 0,
    gross_salary REAL DEFAULT 0,
    income_tax REAL DEFAULT 0,
    social_security REAL DEFAULT 0,
    absence_deduction REAL DEFAULT 0,
    loan_deduction REAL DEFAULT 0,
    other_deduction REAL DEFAULT 0,
    total_deductions REAL DEFAULT 0,
    net_salary REAL DEFAULT 0,
    days_worked INTEGER DEFAULT 0,
    days_absent INTEGER DEFAULT 0,
    leave_days INTEGER DEFAULT 0,
    notes TEXT,
    UNIQUE(period_id, employee_id)
);

CREATE TABLE IF NOT EXISTS recruitment_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    department TEXT,
    branch_id INTEGER REFERENCES branches(id),
    job_type TEXT DEFAULT 'full_time',
    description TEXT,
    requirements TEXT,
    vacancies INTEGER DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'open',  -- open | closed | on_hold
    deadline TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS recruitment_applicants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL REFERENCES recruitment_jobs(id) ON DELETE CASCADE,
    full_name TEXT NOT NULL,
    email TEXT,
    phone TEXT,
    experience_years INTEGER DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'applied', -- applied | shortlisted | interviewed | offered | hired | rejected
    notes TEXT,
    applied_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS performance_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
    review_period TEXT NOT NULL,            -- e.g. "Q2 2026"
    reviewer_id INTEGER REFERENCES users(id),
    work_quality INTEGER CHECK(work_quality BETWEEN 1 AND 10),
    productivity INTEGER CHECK(productivity BETWEEN 1 AND 10),
    teamwork INTEGER CHECK(teamwork BETWEEN 1 AND 10),
    punctuality INTEGER CHECK(punctuality BETWEEN 1 AND 10),
    initiative INTEGER CHECK(initiative BETWEEN 1 AND 10),
    overall_score REAL,
    strengths TEXT,
    areas_for_improvement TEXT,
    goals_next_period TEXT,
    status TEXT DEFAULT 'submitted',
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS training_programs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT,
    trainer TEXT,
    start_date TEXT,
    end_date TEXT,
    location TEXT,
    max_participants INTEGER,
    status TEXT DEFAULT 'upcoming',   -- upcoming | ongoing | completed | cancelled
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS training_enrollments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES training_programs(id) ON DELETE CASCADE,
    employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
    status TEXT DEFAULT 'enrolled',   -- enrolled | completed | dropped
    completion_date TEXT,
    score REAL,
    certificate_issued INTEGER DEFAULT 0,
    UNIQUE(program_id, employee_id)
);

CREATE TABLE IF NOT EXISTS employee_contracts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
    contract_type TEXT NOT NULL,      -- permanent | fixed_term | probation
    start_date TEXT NOT NULL,
    end_date TEXT,
    salary REAL,
    notes TEXT,
    status TEXT DEFAULT 'active',     -- active | expired | terminated
    created_at TEXT DEFAULT (datetime('now'))
);

-- ===================================================================
-- SPARE PARTS MODULE  (also covers Fuel Shop loans/credits)
-- Features: POS, Inventory, Customer Credit, Loans
-- ===================================================================

CREATE TABLE IF NOT EXISTS sp_customers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref TEXT NOT NULL UNIQUE,       -- CUST-001
    name TEXT NOT NULL,
    phone TEXT,
    email TEXT,
    address TEXT,
    credit_limit REAL DEFAULT 0,    -- 0 = no credit
    notes TEXT,
    customer_type TEXT DEFAULT 'walk_in', -- walk_in | account | fuel_shop
    is_active INTEGER DEFAULT 1,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sp_products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sku TEXT NOT NULL UNIQUE,
    barcode TEXT,
    name TEXT NOT NULL,
    category TEXT,
    unit TEXT DEFAULT 'pcs',
    buy_price REAL DEFAULT 0,
    sell_price REAL DEFAULT 0,
    stock_qty REAL DEFAULT 0,
    reorder_level REAL DEFAULT 0,
    is_active INTEGER DEFAULT 1,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sp_pos_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_date TEXT NOT NULL,
    opened_by INTEGER REFERENCES users(id),
    closed_by INTEGER REFERENCES users(id),
    opening_cash REAL DEFAULT 0,
    closing_cash REAL,
    total_cash_sales REAL DEFAULT 0,
    total_credit_sales REAL DEFAULT 0,
    total_sales REAL DEFAULT 0,
    transaction_count INTEGER DEFAULT 0,
    status TEXT DEFAULT 'open',     -- open | closed
    notes TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sp_sales (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,
    session_id INTEGER REFERENCES sp_pos_sessions(id),
    customer_id INTEGER REFERENCES sp_customers(id),
    sale_date TEXT NOT NULL,
    payment_type TEXT NOT NULL DEFAULT 'cash', -- cash | credit | mixed
    subtotal REAL DEFAULT 0,
    discount_pct REAL DEFAULT 0,
    discount_amount REAL DEFAULT 0,
    total_amount REAL DEFAULT 0,
    cash_paid REAL DEFAULT 0,
    credit_amount REAL DEFAULT 0,
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sp_sale_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sale_id INTEGER NOT NULL REFERENCES sp_sales(id) ON DELETE CASCADE,
    product_id INTEGER NOT NULL REFERENCES sp_products(id),
    qty REAL NOT NULL,
    unit_price REAL NOT NULL,
    discount_pct REAL DEFAULT 0,
    line_total REAL NOT NULL
);

-- Credit ledger per customer (charges + payments = running balance)
CREATE TABLE IF NOT EXISTS sp_credit_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL REFERENCES sp_customers(id) ON DELETE CASCADE,
    transaction_type TEXT NOT NULL, -- sale | payment | adjustment
    ref TEXT,
    amount REAL NOT NULL,           -- positive = owes more, negative = payment/credit
    balance_after REAL NOT NULL,
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

-- Loans (spare parts shop + fuel shop)
CREATE TABLE IF NOT EXISTS sp_loans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,
    customer_id INTEGER NOT NULL REFERENCES sp_customers(id) ON DELETE CASCADE,
    loan_type TEXT DEFAULT 'general', -- general | fuel | spare_parts
    principal REAL NOT NULL,
    interest_rate REAL DEFAULT 0,   -- annual %, 0 = interest-free
    start_date TEXT NOT NULL,
    due_date TEXT,
    total_paid REAL DEFAULT 0,
    status TEXT DEFAULT 'active',   -- active | paid | overdue | cancelled
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sp_loan_payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    loan_id INTEGER NOT NULL REFERENCES sp_loans(id) ON DELETE CASCADE,
    payment_date TEXT NOT NULL,
    amount REAL NOT NULL,
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

-- ===================================================================
-- FUEL MODULE
-- Spec: Pump Tracking, Fuel Inventory, POS, Credit System, Daily Closing
-- ===================================================================

CREATE TABLE IF NOT EXISTS fuel_pumps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pump_number TEXT NOT NULL UNIQUE,   -- PUMP-01
    fuel_type TEXT NOT NULL,            -- diesel | petrol | kerosene
    branch_id INTEGER REFERENCES branches(id),
    is_active INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS fuel_tank_levels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pump_id INTEGER NOT NULL REFERENCES fuel_pumps(id),
    reading_date TEXT NOT NULL,
    opening_level REAL,                 -- litres
    closing_level REAL,
    refill_qty REAL DEFAULT 0,
    sold_qty REAL,
    recorded_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now')),
    UNIQUE(pump_id, reading_date)
);

CREATE TABLE IF NOT EXISTS fuel_prices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fuel_type TEXT NOT NULL,
    price_per_litre REAL NOT NULL,
    effective_from TEXT NOT NULL,
    set_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS fuel_customers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    phone TEXT,
    vehicle_plate TEXT,
    credit_limit REAL DEFAULT 0,
    is_active INTEGER DEFAULT 1,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS fuel_sales (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,
    pump_id INTEGER NOT NULL REFERENCES fuel_pumps(id),
    customer_id INTEGER REFERENCES fuel_customers(id),
    sale_date TEXT NOT NULL,
    fuel_type TEXT NOT NULL,
    litres REAL NOT NULL,
    price_per_litre REAL NOT NULL,
    total_amount REAL NOT NULL,
    payment_type TEXT DEFAULT 'cash',   -- cash | credit
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS fuel_credit_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL REFERENCES fuel_customers(id),
    transaction_type TEXT NOT NULL,     -- sale | payment
    ref TEXT,
    amount REAL NOT NULL,
    balance_after REAL NOT NULL,
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS fuel_daily_closing (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    closing_date TEXT NOT NULL UNIQUE,
    total_litres_sold REAL DEFAULT 0,
    total_cash_sales REAL DEFAULT 0,
    total_credit_sales REAL DEFAULT 0,
    total_revenue REAL DEFAULT 0,
    notes TEXT,
    closed_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

-- ===================================================================
-- CUSTOMER / CRM MODULE
-- Spec: Customer Profiles, CRM, Loans, Quotations,
--       Communication History, Customer Ledger
-- ===================================================================

CREATE TABLE IF NOT EXISTS customers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref TEXT NOT NULL UNIQUE,           -- CRM-001
    name TEXT NOT NULL,
    company TEXT,
    phone TEXT,
    email TEXT,
    address TEXT,
    city TEXT,
    customer_type TEXT DEFAULT 'individual', -- individual | company | government
    credit_limit REAL DEFAULT 0,
    notes TEXT,
    assigned_to INTEGER REFERENCES users(id),
    is_active INTEGER DEFAULT 1,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS customer_interactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    interaction_type TEXT NOT NULL,     -- call | email | meeting | visit | note
    subject TEXT,
    details TEXT,
    outcome TEXT,
    follow_up_date TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS quotations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,    -- QUO-2026-001
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    quote_date TEXT NOT NULL,
    valid_until TEXT,
    status TEXT DEFAULT 'draft',        -- draft | sent | accepted | rejected | expired
    subtotal REAL DEFAULT 0,
    discount_pct REAL DEFAULT 0,
    tax_pct REAL DEFAULT 0,
    total_amount REAL DEFAULT 0,
    notes TEXT,
    terms TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS quotation_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    quotation_id INTEGER NOT NULL REFERENCES quotations(id) ON DELETE CASCADE,
    description TEXT NOT NULL,
    qty REAL NOT NULL DEFAULT 1,
    unit_price REAL NOT NULL,
    unit TEXT DEFAULT 'pcs',
    line_total REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS customer_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    transaction_type TEXT NOT NULL,     -- invoice | payment | credit_note | adjustment
    ref TEXT,
    amount REAL NOT NULL,               -- positive = charge, negative = payment
    balance_after REAL NOT NULL,
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS customer_loans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    principal REAL NOT NULL,
    interest_rate REAL DEFAULT 0,
    start_date TEXT NOT NULL,
    due_date TEXT,
    total_paid REAL DEFAULT 0,
    status TEXT DEFAULT 'active',       -- active | paid | overdue
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS customer_loan_payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    loan_id INTEGER NOT NULL REFERENCES customer_loans(id) ON DELETE CASCADE,
    payment_date TEXT NOT NULL,
    amount REAL NOT NULL,
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

-- ===================================================================
-- ACCOUNTING MODULE
-- Spec: Chart of Accounts, General Ledger, Journal Entries,
--       Trial Balance, Balance Sheet, P&L, Cash Flow, Budget
-- ===================================================================

CREATE TABLE IF NOT EXISTS chart_of_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL UNIQUE,          -- e.g. 1001, 2001, 3001
    name TEXT NOT NULL,
    account_type TEXT NOT NULL,         -- asset | liability | equity | revenue | expense
    parent_id INTEGER REFERENCES chart_of_accounts(id),
    description TEXT,
    is_active INTEGER DEFAULT 1,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS journal_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,    -- JE-2026-001
    entry_date TEXT NOT NULL,
    description TEXT NOT NULL,
    source_module TEXT,                 -- manual | sales | payroll | fuel | spare_parts
    source_id INTEGER,
    status TEXT DEFAULT 'posted',       -- draft | posted | reversed
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS journal_lines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id INTEGER NOT NULL REFERENCES journal_entries(id) ON DELETE CASCADE,
    account_id INTEGER NOT NULL REFERENCES chart_of_accounts(id),
    debit REAL DEFAULT 0,
    credit REAL DEFAULT 0,
    description TEXT
);

CREATE TABLE IF NOT EXISTS budget_lines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER NOT NULL REFERENCES chart_of_accounts(id),
    year INTEGER NOT NULL,
    month INTEGER NOT NULL,
    budgeted_amount REAL DEFAULT 0,
    UNIQUE(account_id, year, month)
);

-- ===================================================================
-- 1A: Fuel Shop Items flag on sp_products
-- ===================================================================
-- (Handled via migration: ALTER TABLE sp_products ADD COLUMN available_in_fuel_shop)

-- ===================================================================
-- 1C: Fuel Loans (using sp_loans with loan_type='fuel' already works,
--     but we need a fuel_loans alias page — no new table needed)
-- ===================================================================

-- ===================================================================
-- 2: Communication / Email Reports
-- ===================================================================
CREATE TABLE IF NOT EXISTS email_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient_email TEXT NOT NULL,
    recipient_name TEXT,
    subject TEXT NOT NULL,
    body TEXT,
    status TEXT DEFAULT 'sent',      -- sent | failed
    error_msg TEXT,
    sent_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

-- ===================================================================
-- 3: FINANCE MODULE — Banks, Accounts, Payment Methods
-- ===================================================================
CREATE TABLE IF NOT EXISTS banks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    swift_code TEXT,
    branch_address TEXT,
    contact TEXT,
    is_active INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS bank_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_name TEXT NOT NULL,
    account_number TEXT NOT NULL UNIQUE,
    bank_id INTEGER NOT NULL REFERENCES banks(id),
    currency TEXT DEFAULT 'USD',
    opening_balance REAL DEFAULT 0,
    current_balance REAL DEFAULT 0,
    account_type TEXT DEFAULT 'current', -- current | savings | fixed
    branch_id INTEGER REFERENCES branches(id),
    is_active INTEGER DEFAULT 1,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS bank_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,
    bank_account_id INTEGER NOT NULL REFERENCES bank_accounts(id),
    transaction_type TEXT NOT NULL,  -- deposit | withdrawal | transfer | fee | interest
    amount REAL NOT NULL,
    transaction_date TEXT NOT NULL,
    description TEXT,
    reference TEXT,                  -- cheque no., transfer ref etc.
    balance_after REAL,
    source_module TEXT,              -- payroll | sales | manual
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS payment_methods (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,       -- Cash, Bank Transfer, Cheque, EVC Plus, Zaad, etc.
    method_type TEXT NOT NULL,       -- cash | bank | mobile_money | cheque | other
    bank_account_id INTEGER REFERENCES bank_accounts(id),
    is_active INTEGER DEFAULT 1
);

-- ===================================================================
-- CONSTRUCTION MODULE
-- ===================================================================
CREATE TABLE IF NOT EXISTS construction_projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    client TEXT,
    location TEXT,
    branch_id INTEGER REFERENCES branches(id),
    start_date TEXT,
    end_date TEXT,
    contract_value REAL DEFAULT 0,
    budget REAL DEFAULT 0,
    status TEXT DEFAULT 'planning', -- planning | active | on_hold | completed | cancelled
    progress_pct REAL DEFAULT 0,
    project_manager INTEGER REFERENCES employees(id),
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS construction_boq (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES construction_projects(id) ON DELETE CASCADE,
    item_no TEXT,
    description TEXT NOT NULL,
    unit TEXT DEFAULT 'pcs',
    quantity REAL NOT NULL DEFAULT 0,
    unit_rate REAL NOT NULL DEFAULT 0,
    total_amount REAL,
    category TEXT                   -- civil | electrical | mechanical | finishing
);

CREATE TABLE IF NOT EXISTS construction_activities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES construction_projects(id) ON DELETE CASCADE,
    activity_date TEXT NOT NULL,
    activity_type TEXT NOT NULL,    -- excavation | concrete | masonry | finishing | inspection
    description TEXT NOT NULL,
    workers_count INTEGER DEFAULT 0,
    progress_update REAL,           -- new overall % after this activity
    weather TEXT,
    issues TEXT,
    reported_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS construction_material_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,
    project_id INTEGER NOT NULL REFERENCES construction_projects(id),
    request_date TEXT NOT NULL,
    required_date TEXT,
    status TEXT DEFAULT 'pending',  -- pending | approved | issued | cancelled
    notes TEXT,
    requested_by INTEGER REFERENCES users(id),
    approved_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS construction_material_request_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER NOT NULL REFERENCES construction_material_requests(id) ON DELETE CASCADE,
    description TEXT NOT NULL,
    qty REAL NOT NULL,
    unit TEXT DEFAULT 'pcs',
    approved_qty REAL,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS construction_contractors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    specialty TEXT,
    phone TEXT,
    email TEXT,
    address TEXT,
    rating INTEGER DEFAULT 3,       -- 1-5
    is_active INTEGER DEFAULT 1,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS construction_contractor_assignments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES construction_projects(id),
    contractor_id INTEGER NOT NULL REFERENCES construction_contractors(id),
    scope TEXT,
    contract_amount REAL,
    start_date TEXT,
    end_date TEXT,
    status TEXT DEFAULT 'active'
);

-- ===================================================================
-- ALUMINUM PRODUCTION MODULE
-- ===================================================================
CREATE TABLE IF NOT EXISTS production_orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,
    product_name TEXT NOT NULL,
    product_type TEXT,              -- window | door | curtain_wall | partition | custom
    quantity REAL NOT NULL DEFAULT 1,
    unit TEXT DEFAULT 'pcs',
    client TEXT,
    order_date TEXT NOT NULL,
    due_date TEXT,
    status TEXT DEFAULT 'pending',  -- pending | in_production | completed | delivered | cancelled
    unit_cost REAL DEFAULT 0,
    total_cost REAL DEFAULT 0,
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS production_material_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL REFERENCES production_orders(id) ON DELETE CASCADE,
    material_name TEXT NOT NULL,
    unit TEXT DEFAULT 'kg',
    qty_used REAL NOT NULL,
    unit_cost REAL DEFAULT 0,
    line_cost REAL DEFAULT 0,
    recorded_at TEXT DEFAULT (datetime('now'))
);

-- ===================================================================
-- WELDING MODULE
-- ===================================================================
CREATE TABLE IF NOT EXISTS welding_work_orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,
    client TEXT,
    description TEXT NOT NULL,
    work_type TEXT DEFAULT 'general', -- general | structural | pipe | ornamental
    order_date TEXT NOT NULL,
    due_date TEXT,
    status TEXT DEFAULT 'pending',  -- pending | in_progress | completed | invoiced
    estimated_hours REAL DEFAULT 0,
    actual_hours REAL DEFAULT 0,
    material_cost REAL DEFAULT 0,
    labour_cost REAL DEFAULT 0,
    total_cost REAL DEFAULT 0,
    assigned_to INTEGER REFERENCES employees(id),
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS welding_job_costs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    work_order_id INTEGER NOT NULL REFERENCES welding_work_orders(id) ON DELETE CASCADE,
    cost_type TEXT NOT NULL,        -- labour | material | equipment | overhead
    description TEXT NOT NULL,
    qty REAL DEFAULT 1,
    unit_cost REAL NOT NULL,
    total REAL NOT NULL,
    recorded_at TEXT DEFAULT (datetime('now'))
);

-- ===================================================================
-- Transfer Approval Workflow
-- ===================================================================
-- Add denied status to stock_transfers (handled via status field, already exists)
-- Add approved_by, denied_by columns via migration

-- ===================================================================
-- Staff QR / Barcode Tokens
-- ===================================================================
CREATE TABLE IF NOT EXISTS employee_attendance_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id INTEGER NOT NULL UNIQUE REFERENCES employees(id) ON DELETE CASCADE,
    token TEXT NOT NULL UNIQUE,   -- encoded in barcode, scanned to clock in/out
    created_at TEXT DEFAULT (datetime('now'))
);

-- ===================================================================
-- Construction Project Loans
-- ===================================================================
CREATE TABLE IF NOT EXISTS construction_loans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,
    project_id INTEGER NOT NULL REFERENCES construction_projects(id) ON DELETE CASCADE,
    loaner_name TEXT NOT NULL,
    loaner_email TEXT,
    loaner_phone TEXT,
    principal REAL NOT NULL,
    interest_rate REAL DEFAULT 0,
    start_date TEXT NOT NULL,
    due_date TEXT,
    total_paid REAL DEFAULT 0,
    status TEXT DEFAULT 'active',   -- active | paid | overdue
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS construction_loan_payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    loan_id INTEGER NOT NULL REFERENCES construction_loans(id) ON DELETE CASCADE,
    payment_date TEXT NOT NULL,
    amount REAL NOT NULL,
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

-- ===================================================================
-- SITE ENGINEERING MODULE
-- ===================================================================
CREATE TABLE IF NOT EXISTS site_inspections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,
    project_id INTEGER REFERENCES construction_projects(id),
    site_name TEXT NOT NULL,
    inspection_date TEXT NOT NULL,
    inspector_id INTEGER REFERENCES employees(id),
    inspection_type TEXT DEFAULT 'routine', -- routine | structural | electrical | final | safety
    findings TEXT,
    recommendations TEXT,
    status TEXT DEFAULT 'open',   -- open | action_required | closed
    next_inspection_date TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS site_specifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER REFERENCES construction_projects(id),
    title TEXT NOT NULL,
    spec_type TEXT DEFAULT 'structural', -- structural | electrical | mechanical | architectural
    description TEXT,
    revision TEXT DEFAULT 'Rev A',
    approved_by TEXT,
    issue_date TEXT,
    notes TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS site_measurements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER REFERENCES construction_projects(id),
    element TEXT NOT NULL,    -- wall, slab, column, beam etc.
    measurement_date TEXT NOT NULL,
    dimension_a REAL,
    dimension_b REAL,
    dimension_c REAL,
    unit TEXT DEFAULT 'm',
    notes TEXT,
    recorded_by INTEGER REFERENCES employees(id),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS site_ncr (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_number TEXT NOT NULL UNIQUE,
    project_id INTEGER REFERENCES construction_projects(id),
    issue_date TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT DEFAULT 'minor',  -- minor | major | critical
    raised_by INTEGER REFERENCES employees(id),
    assigned_to TEXT,
    resolution TEXT,
    status TEXT DEFAULT 'open',     -- open | in_progress | closed
    closed_date TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);
