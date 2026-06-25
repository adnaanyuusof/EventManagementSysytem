# Event Management System

A full-stack event management platform for weddings, birthdays, and special
events (corporate, anniversary, etc.) with role-based access control.

## Roles

| Role | Permissions |
|---|---|
| System Admin | Full CRUD over all data, user account management |
| Event Planner / Manager | Create/manage events they plan, guest lists, budgets, tasks, vendor assignments |
| Client (Couple / Host) | View own event dashboard, manage own guest list, approve/reject vendor proposals, pay invoices/gifts |
| Vendor / Service Provider | View assigned events, update assignment/invoice status, receive payments |
| Guest | RSVP, choose meal option, view personal QR code for check-in |

## Tech Stack

- **Backend**: Python / Django + Django REST Framework, JWT auth (SimpleJWT), PostgreSQL (SQLite by default for local dev)
- **Frontend**: React (Vite), React Router, Axios
- **Payments**: Pluggable mobile-money gateway interface with stub implementations for ZAAD, eDahab, and Dahabshiil (see "Payments" below)

## Project layout

```
backend/    Django project (accounts, events, payments apps)
frontend/   React (Vite) SPA
```

## Backend setup

```bash
cd backend
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # adjust as needed
python manage.py migrate
python manage.py seed_demo   # creates demo users + a sample wedding event
python manage.py runserver
```

Demo accounts (password `password123` for all): `admin`, `planner1`, `client1`, `vendor1`, `guest1`.

To use PostgreSQL instead of SQLite, set in `.env`:
```
DB_ENGINE=postgres
DB_NAME=eventms
DB_USER=eventms
DB_PASSWORD=eventms
DB_HOST=localhost
DB_PORT=5432
```

## Frontend setup

```bash
cd frontend
npm install
cp .env.example .env   # set VITE_API_URL if backend isn't on localhost:8000
npm run dev
```

## Payments

`backend/payments/gateways.py` defines a `BaseGateway` interface with a
`StubGateway` implementation shared by `ZaadGateway`, `EDahabGateway`, and
`DahabshiilGateway`. The stub simulates a successful mobile-money charge
(any phone number not ending in `0`) so the full payment flow — invoice
creation, "Pay" button, transaction record — can be built and tested without
live merchant credentials.

To go live: implement each gateway's `charge()` method with a real HTTP call
to the provider's merchant API once you have API docs and credentials. No
other code needs to change — `payments/views.py` calls `get_gateway(provider)`
and only depends on the `GatewayResult` interface.

## Key API endpoints

- `POST /api/auth/register/`, `POST /api/auth/login/`, `POST /api/auth/refresh/`, `GET /api/auth/me/`
- `GET/POST /api/events/`, `GET/PATCH/DELETE /api/events/<id>/`
- `GET/POST /api/tasks/`, `/api/budget-items/`
- `GET/POST /api/vendor-assignments/`, `POST /api/vendor-assignments/<id>/approve/`, `/reject/`
- `GET/POST /api/invoices/`
- `GET/POST /api/guests/`, `POST /api/guests/<id>/rsvp/`, `POST /api/guests/<id>/checkin/`, `GET /api/guests/checkin-by-qr/<qr_code>/`
- `POST /api/payments/initiate/`, `GET /api/payments/`

All endpoints enforce role-based access control server-side (see
`accounts/permissions.py` and `events/permissions.py`) — the frontend UI
adapts per role, but the API is the actual authority.
