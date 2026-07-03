# Deploying HEMS to PythonAnywhere (account: `hamco`)

This Flask app is self-contained: only **Flask** and **Werkzeug** are required,
and the SQLite database (`hems.db`) is created and seeded automatically the first
time the app is loaded. There is nothing to configure in a `.env` file.

Your site will be served at **https://hamco.pythonanywhere.com/**

> I can't log in to your PythonAnywhere account for you (I don't have your
> credentials), so follow the steps below. They take about 5 minutes.

---

## Option A — Deploy by cloning this git repo (recommended)

### 1. Open a Bash console
On the PythonAnywhere dashboard go to the **Consoles** tab → **Bash**.

### 2. Get the code
```bash
cd ~
git clone https://github.com/adnaanyuusof/eventmanagementsysytem.git
```
The app then lives at `/home/hamco/eventmanagementsysytem/hems`.

> If you clone a specific branch, add `-b claude/pythonanywhere-deployment-5ofcgf`.

### 3. Create a virtualenv and install dependencies
```bash
mkvirtualenv --python=/usr/bin/python3.11 hamco-venv
pip install -r /home/hamco/eventmanagementsysytem/hems/requirements.txt
```
Keep note of the virtualenv name `hamco-venv` — you'll need it in step 5.

### 4. Create the web app
Go to the **Web** tab → **Add a new web app** → **Next** →
choose **Manual configuration** (NOT "Flask") → **Python 3.11** → **Next**.

> Choose *Manual configuration*, not the Flask option. The Flask wizard creates
> its own starter file; manual config lets us point at the existing app.

### 5. Point the web app at the code
On the **Web** tab, fill in:

| Field | Value |
|---|---|
| **Source code** | `/home/hamco/eventmanagementsysytem/hems` |
| **Working directory** | `/home/hamco/eventmanagementsysytem/hems` |
| **Virtualenv** | `hamco-venv` (type the name; it resolves to the venv you made) |

### 6. Edit the WSGI file
Still on the **Web** tab, click the **WSGI configuration file** link
(it opens `/var/www/hamco_pythonanywhere_com_wsgi.py`).
**Delete everything** in that file and paste the contents of
[`pythonanywhere_wsgi.py`](./pythonanywhere_wsgi.py) from this repo.

Confirm the `PROJECT_DIR` line reads:
```python
PROJECT_DIR = "/home/hamco/eventmanagementsysytem/hems"
```
Save the file.

### 7. (Optional but recommended) Serve static files faster
On the **Web** tab, under **Static files**, add:

| URL | Directory |
|---|---|
| `/static/` | `/home/hamco/eventmanagementsysytem/hems/static` |

### 8. Reload
Click the green **Reload** button at the top of the **Web** tab, then visit
**https://hamco.pythonanywhere.com/**

---

## Option B — Deploy by uploading the ZIP

1. **Files** tab → **Upload a file** → upload your `hmco.zip`.
2. Open a **Bash** console and unzip it:
   ```bash
   cd ~
   unzip hmco.zip          # creates ~/hems
   ```
   The app now lives at `/home/hamco/hems`.
3. Follow steps **3–8** above, but everywhere it says
   `/home/hamco/eventmanagementsysytem/hems`, use `/home/hamco/hems` instead
   (including the `PROJECT_DIR` line in the WSGI file).

---

## First login

The database seeds a default administrator:

- **Email:** `admin@hamco.local`
- **Password:** `ChangeMe123!`

**Change this password immediately** after your first login.

---

## Updating the site later

```bash
workon hamco-venv
cd ~/eventmanagementsysytem
git pull
pip install -r hems/requirements.txt   # only if requirements changed
```
Then click **Reload** on the **Web** tab.

> `git pull` does **not** touch your `hems.db`, so your data is preserved across
> updates. To wipe and re-seed from scratch, delete `hems/hems.db` and reload.

---

## Troubleshooting

- **Something went wrong / 502:** open the **Error log** link on the **Web**
  tab — the traceback is at the bottom.
- **`ModuleNotFoundError: No module named 'flask'`:** the **Virtualenv** field on
  the Web tab is empty or wrong. Set it to `hamco-venv` and reload.
- **`ModuleNotFoundError: No module named 'app'`:** the `PROJECT_DIR` path in the
  WSGI file doesn't match where the code actually is. Fix it and reload.
- **CSS/logo missing:** add the static-files mapping from step 7 and reload.
- **Free accounts** can run one web app and the DB lives on your normal file
  storage — no extra database service is needed for this SQLite app.
